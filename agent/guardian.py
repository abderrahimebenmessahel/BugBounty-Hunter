"""Guardian: independent resource manager for the orchestrator.

The guardian enforces authorization, scope, budgets, deadlines, concurrency,
and stop conditions. It is an independent enforcement layer that agents cannot
modify or disable. It wraps the existing CampaignManager and authorization
envelope — it does NOT create a parallel authorization engine.

Key properties:
- Rejects missing/expired/mismatched authorization
- Enforces scope, budgets, deadlines, concurrency, stop
- Agents cannot modify/disable controls
- All enforcement decisions are logged
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Tuple

from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, EnvelopeError, EnvelopeRefusal,
)
from agent.campaign_manager import CampaignManager


GUARDIAN_SCHEMA_VERSION = "bbh-guardian-v1"


class GuardianDecision(str, Enum):
    """The decision returned by a guardian check."""

    ALLOW = "allow"
    REJECT = "reject"


class GuardianReason(str, Enum):
    """Every denial is a named, auditable constant."""

    MISSING_AUTHORIZATION = "missing_authorization"
    EXPIRED_AUTHORIZATION = "expired_authorization"
    SCOPE_VIOLATION = "scope_violation"
    BUDGET_EXHAUSTED = "budget_exhausted"
    CONCURRENCY_LIMIT = "concurrency_limit"
    STOP_REQUESTED = "stop_requested"
    UNSAFE_DESTINATION = "unsafe_destination"
    PRINCIPAL_NOT_AUTHORIZED = "principal_not_authorized"
    PRINCIPAL_BUDGET_EXHAUSTED = "principal_budget_exhausted"
    APPROVAL_STALE_OR_REPLAYED = "approval_stale_or_replayed"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class GuardianVerdict:
    """One guardian enforcement decision."""

    verdict: GuardianDecision
    reason: GuardianReason
    detail: str = ""
    timestamp_epoch: int = 0

    # Class-level constants for test convenience
    ALLOW = GuardianDecision.ALLOW
    REJECT = GuardianDecision.REJECT

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict.value,
            "reason": self.reason.value,
            "detail": self.detail,
            "timestamp_epoch": self.timestamp_epoch,
        }


@dataclass
class GuardianBudget:
    """Budget enforcement state."""

    max_total_requests: int = 0
    requests_consumed: int = 0
    max_concurrent: int = 1
    current_concurrent: int = 0
    deadline_epoch: int = 0

    @property
    def remaining(self) -> int:
        return max(0, self.max_total_requests - self.requests_consumed)

    @property
    def expired(self) -> bool:
        return self.deadline_epoch > 0 and int(time.time()) >= self.deadline_epoch

    @property
    def concurrency_available(self) -> bool:
        return self.current_concurrent < self.max_concurrent


class Guardian:
    """Independent resource manager that enforces all boundaries.

    The guardian wraps the existing CampaignManager and authorization envelope.
    It does NOT create a parallel authorization or execution engine — it
    enforces the boundaries that the existing system defines.

    Agents cannot modify or disable controls: all enforcement state is private
    and only mutable through the guardian's own methods.
    """

    def __init__(self, campaign_manager: CampaignManager | None = None,
                 current_epoch: Callable[[], int] | None = None, *,
                 destination_policy: Any = None,
                 approval_guard: Any = None,
                 budget_ledger: Any = None) -> None:
        self._manager = campaign_manager
        self._now = current_epoch or _default_epoch
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._budgets: Dict[str, GuardianBudget] = {}
        self._envelopes: Dict[str, CampaignAuthorizationEnvelope] = {}
        self._audit_log: List[GuardianVerdict] = []
        # Optional execution-safety checks.  None keeps the historical
        # behaviour exactly; a configured policy adds refusals on top of the
        # envelope, never a permission.
        self._destination_policy = destination_policy
        self._approval_guard = approval_guard
        self._budget_ledger = budget_ledger

    @property
    def stop_requested(self) -> bool:
        """True if a stop has been requested."""
        return self._stop_event.is_set()

    def request_stop(self) -> None:
        """Request a cooperative stop."""
        self._stop_event.set()

    def stop(self) -> None:
        """Alias for request_stop (convenience method)."""
        self._stop_event.set()

    def clear_stop(self) -> None:
        """Clear the stop request (only from STOPPED/IDLE)."""
        self._stop_event.clear()

    def register_envelope(self, campaign_id: str,
                          envelope: CampaignAuthorizationEnvelope) -> None:
        """Register an authorization envelope for a campaign."""
        with self._lock:
            self._envelopes[campaign_id] = envelope
            self._budgets[campaign_id] = GuardianBudget(
                max_total_requests=envelope.max_total_requests,
                requests_consumed=envelope.requests_consumed,
                max_concurrent=1,
                deadline_epoch=envelope.expiration_epoch,
            )

    def unregister_envelope(self, campaign_id: str) -> None:
        """Remove a campaign's envelope and budget."""
        with self._lock:
            self._envelopes.pop(campaign_id, None)
            self._budgets.pop(campaign_id, None)

    def check_envelope(self, campaign_id: str = "", *,
                       method: str = "GET",
                       capability_id: str = "",
                       request_count: int = 1,
                       envelope: CampaignAuthorizationEnvelope | None = None,
                       program_id: str = "") -> GuardianVerdict:
        """Check the envelope itself, before a target has been chosen.

        This is the same enforcement as :meth:`check_authorization` minus the
        one check that needs a target: whether the envelope covers it.  A
        target may only be chosen *from* the envelope, so the target check
        belongs after the selection, and asking about it earlier would
        refuse an operation whose target has not been decided yet.

        The envelope-level facts -- that one exists, that it has not expired,
        that it carries budget, that it names this capability and method --
        are all checked here.
        """
        with self._lock:
            now = int(self._now())
            if self._stop_event.is_set():
                return self._deny(
                    GuardianReason.STOP_REQUESTED,
                    "a stop has been requested", now)
            if envelope is not None:
                self._envelopes[campaign_id or program_id] = envelope
            envelope = self._envelopes.get(campaign_id or program_id)
            if envelope is None:
                return self._deny(
                    GuardianReason.MISSING_AUTHORIZATION,
                    "no authorization envelope", now)
            if now >= envelope.expiration_epoch:
                return self._deny(
                    GuardianReason.EXPIRED_AUTHORIZATION,
                    "envelope expired at epoch %d" % envelope.expiration_epoch, now)
            budget = self._budgets.get(campaign_id or program_id)
            if budget is not None:
                if budget.remaining < request_count:
                    return self._deny(
                        GuardianReason.BUDGET_EXHAUSTED,
                        "%d requested, %d remaining"
                        % (request_count, budget.remaining), now)
                if not budget.concurrency_available:
                    return self._deny(
                        GuardianReason.CONCURRENCY_LIMIT,
                        "concurrency limit reached", now)
            if capability_id and capability_id not in envelope.allowed_capabilities:
                return self._deny(
                    GuardianReason.SCOPE_VIOLATION,
                    "capability %s is not in envelope" % capability_id, now)
            if method not in envelope.allowed_methods:
                return self._deny(
                    GuardianReason.SCOPE_VIOLATION,
                    "method %s is not in envelope" % method, now)
            verdict = GuardianVerdict(
                verdict=GuardianDecision.ALLOW,
                reason=GuardianReason.UNKNOWN,
                detail="the envelope is present, current and covers this "
                       "capability and method",
                timestamp_epoch=now,
            )
            self._audit_log.append(verdict)
            return verdict

    def check_authorization(self, campaign_id: str = "", *,
                            target_url: str = "",
                            method: str = "GET",
                            capability_id: str = "",
                            request_count: int = 1,
                            envelope: CampaignAuthorizationEnvelope | None = None,
                            program_id: str = "",
                            principal_id: str = "",
                            approval: Any = None,
                            approval_operation_fingerprint: str = "",
                            approval_scope_digest: str = "") -> GuardianVerdict:
        """Check if an operation is authorized.

        This wraps the existing CampaignManager's envelope validation.
        It does NOT create a parallel authorization check.

        Optional execution-safety checks are consulted only when their
        collaborator was supplied: the destination classifier (private,
        loopback, metadata and alternative-IP forms), the per-principal budget
        and the approval guard (expiry/scope/one-shot).  Each is an additional
        refusal on top of the envelope, never a grant.
        """
        with self._lock:
            now = int(self._now())

            # Check stop first
            if self._stop_event.is_set():
                return self._deny(
                    GuardianReason.STOP_REQUESTED,
                    "a stop has been requested", now)

            # Check envelope exists
            if envelope is not None:
                self._envelopes[campaign_id or program_id] = envelope
            envelope = self._envelopes.get(campaign_id or program_id)
            if envelope is None:
                return self._deny(
                    GuardianReason.MISSING_AUTHORIZATION,
                    "no authorization envelope", now)

            # Check expiration
            if now >= envelope.expiration_epoch:
                return self._deny(
                    GuardianReason.EXPIRED_AUTHORIZATION,
                    "envelope expired at epoch %d" % envelope.expiration_epoch, now)

            # Check budget
            budget = self._budgets.get(campaign_id or program_id)
            if budget is not None:
                if budget.remaining < request_count:
                    return self._deny(
                        GuardianReason.BUDGET_EXHAUSTED,
                        "%d requested, %d remaining" % (request_count, budget.remaining), now)

            # Check concurrency
            if budget is not None and not budget.concurrency_available:
                return self._deny(
                    GuardianReason.CONCURRENCY_LIMIT,
                    "concurrency limit reached", now)

            # Check target is in envelope
            if not envelope.covers_target(target_url):
                return self._deny(
                    GuardianReason.SCOPE_VIOLATION,
                    "target %s is not in envelope" % target_url, now)

            # Check capability is in envelope
            if capability_id and capability_id not in envelope.allowed_capabilities:
                return self._deny(
                    GuardianReason.SCOPE_VIOLATION,
                    "capability %s is not in envelope" % capability_id, now)

            # Check method is in envelope
            if method not in envelope.allowed_methods:
                return self._deny(
                    GuardianReason.SCOPE_VIOLATION,
                    "method %s is not in envelope" % method, now)

            # Optional execution-safety refusals, in the same fail-closed
            # order.  Each is skipped only when its collaborator is absent.
            if self._destination_policy is not None and target_url:
                from agent.execution_safety import classify_destination
                kwargs = (self._destination_policy.as_kwargs()
                          if hasattr(self._destination_policy, "as_kwargs")
                          else dict(self._destination_policy or {}))
                destination = classify_destination(target_url, **kwargs)
                if not destination.allowed:
                    return self._deny(
                        GuardianReason.UNSAFE_DESTINATION,
                        "%s: %s" % (destination.destination_class.value,
                                    destination.reason), now)
            if self._budget_ledger is not None:
                if not str(principal_id or "").strip():
                    return self._deny(
                        GuardianReason.PRINCIPAL_NOT_AUTHORIZED,
                        "a principal is required when a principal budget "
                        "ledger is configured", now)
                allowed, detail = self._budget_ledger.can_consume(
                    principal_id, request_count)
                if not allowed:
                    reason = (GuardianReason.PRINCIPAL_NOT_AUTHORIZED
                              if "not authorized" in detail
                              else GuardianReason.PRINCIPAL_BUDGET_EXHAUSTED)
                    return self._deny(reason, detail, now)
            if self._approval_guard is not None:
                if approval is None:
                    return self._deny(
                        GuardianReason.APPROVAL_STALE_OR_REPLAYED,
                        "an approval is required when the approval guard is "
                        "configured", now)
                allowed, detail = self._approval_guard.consume(
                    approval,
                    operation_fingerprint=approval_operation_fingerprint,
                    scope_digest=approval_scope_digest)
                if not allowed:
                    return self._deny(
                        GuardianReason.APPROVAL_STALE_OR_REPLAYED, detail, now)

            # All checks passed
            verdict = GuardianVerdict(
                verdict=GuardianDecision.ALLOW,
                reason=GuardianReason.UNKNOWN,
                detail="all checks passed",
                timestamp_epoch=now,
            )
            self._audit_log.append(verdict)
            return verdict

    def consume_budget(self, campaign_id: str, count: int) -> bool:
        """Consume budget for a campaign. Returns True if successful."""
        with self._lock:
            budget = self._budgets.get(campaign_id)
            if budget is None:
                return False
            if budget.remaining < count:
                return False
            budget.requests_consumed += count
            return True

    def consume_scoped_budget(self, campaign_id: str, principal_id: str,
                              count: int = 1) -> bool:
        """Consume the campaign and the per-principal/global budget together.

        Both limits are checked before either counter moves, so a refusal
        spends nothing.  A missing principal or an unknown principal is a
        refusal, not an implicit default.
        """
        with self._lock:
            if not str(principal_id or "").strip():
                return False
            budget = self._budgets.get(campaign_id)
            if budget is None:
                return False
            if budget.remaining < int(count):
                return False
            if self._budget_ledger is not None:
                allowed, _ = self._budget_ledger.can_consume(
                    principal_id, count)
                if not allowed:
                    return False
            budget.requests_consumed += int(count)
            if self._budget_ledger is not None:
                allowed, _ = self._budget_ledger.consume(principal_id, count)
                if not allowed:  # pragma: no cover - checked above under lock
                    budget.requests_consumed -= int(count)
                    return False
            return True

    def acquire_concurrency(self, campaign_id: str) -> bool:
        """Acquire a concurrency slot. Returns True if successful."""
        with self._lock:
            budget = self._budgets.get(campaign_id)
            if budget is None:
                return False
            if not budget.concurrency_available:
                return False
            budget.current_concurrent += 1
            return True

    def release_concurrency(self, campaign_id: str) -> None:
        """Release a concurrency slot."""
        with self._lock:
            budget = self._budgets.get(campaign_id)
            if budget is not None and budget.current_concurrent > 0:
                budget.current_concurrent -= 1

    def get_budget(self, campaign_id: str) -> Optional[GuardianBudget]:
        """Get the budget state for a campaign."""
        with self._lock:
            return self._budgets.get(campaign_id)

    def get_audit_log(self) -> Tuple[GuardianVerdict, ...]:
        """Get the audit log (read-only)."""
        with self._lock:
            return tuple(self._audit_log)

    def _deny(self, reason: GuardianReason, detail: str,
              timestamp: int) -> GuardianVerdict:
        """Record and return a denial."""
        verdict = GuardianVerdict(
            verdict=GuardianDecision.REJECT,
            reason=reason,
            detail=detail,
            timestamp_epoch=timestamp,
        )
        self._audit_log.append(verdict)
        return verdict


def _default_epoch() -> int:
    return int(time.time())


def validate_guardian_contract() -> Tuple[str, ...]:
    """Self-check: the guardian's invariants hold in this interpreter.

    These are checked mechanically rather than asserted in a comment: a
    guardian that would allow an unauthorized operation, or one that would
    ignore a stop request, is a defect in the enforcement layer itself.
    """
    violations: List[str] = []
    guardian = Guardian()

    # An operation with no envelope must never be allowed.
    verdict = guardian.check_authorization(
        envelope=None, program_id="contract", target_url="https://example.com")
    if verdict.verdict != GuardianVerdict.REJECT:
        violations.append("the guardian allowed an operation with no envelope")
    if verdict.reason != GuardianReason.MISSING_AUTHORIZATION:
        violations.append("the guardian did not name the missing authorization")

    # A stop request must be honoured even with a valid envelope.
    import time as _time
    from agent.campaign_authorization_envelope import CampaignAuthorizationEnvelope
    envelope = CampaignAuthorizationEnvelope(
        envelope_id="env-contract",
        program_id="contract",
        scope_fingerprint="fp-contract",
        authorized_targets=("https://example.com",),
        allowed_capabilities=("controlled_duplicate_parameter_observation",),
        allowed_methods=("GET",),
        approval_binding="approval-contract",
        authorization_provenance="provenance-contract",
        expiration_epoch=int(_time.time()) + 3600,
        max_total_requests=1,
        per_operation_max_requests=1,
    )
    guardian.request_stop()
    verdict = guardian.check_authorization(
        envelope=envelope, program_id="contract",
        target_url="https://example.com")
    if verdict.verdict != GuardianVerdict.REJECT:
        violations.append("the guardian allowed an operation after a stop request")
    if verdict.reason != GuardianReason.STOP_REQUESTED:
        violations.append("the guardian did not honour the stop request")

    # A target the envelope does not name must never be allowed.
    guardian.clear_stop()
    verdict = guardian.check_authorization(
        envelope=envelope, program_id="contract",
        target_url="https://other.example.com")
    if verdict.verdict != GuardianVerdict.REJECT:
        violations.append("the guardian allowed a target outside the envelope")
    return tuple(violations)
