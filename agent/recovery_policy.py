"""Bounded recovery policy: what may be retried, and by how much.

``SolverBot`` already diagnoses a failed run and reports ``is_retryable``,
``requires_operator_approval`` and ``can_auto_apply`` -- but nothing consumed
that diagnosis.  It was emitted into the journal as an event payload and read
by no one, so an operator watching a run fail saw a symptom with no
explanation of whether a retry was safe or whether the next step was theirs.

This module turns a diagnosis into a decision.  It classifies a failure into
the required families, states a **retry budget** for each, and escalates
everything it cannot safely retry to an operator request.  It has exactly one
entry point and produces one immutable decision.

WHAT IT WILL NOT DO.

* **It will not repair an authorization, scope, approval or envelope failure by
  weakening policy.**  Those are never retryable: retrying would ask a live
  runner to re-attempt something the gates refused.
* **It will not retry indefinitely, and it will not retry a non-idempotent
  action.**  Every class carries a hard attempt ceiling and a cooldown.
* **It will not change target scope, invent a credential, or bypass an
  approval.**  There is no code path here that can do any of those things.
* **It does not execute anything.**  It decides; the existing supervisor and
  orchestrator remain the only things that act.

The classification is deliberately *conservative*: an unrecognised failure is
``UNKNOWN`` and is never retried automatically.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping, Optional, Sequence, Tuple

__all__ = [
    "RecoveryClass", "RecoveryAction", "RecoveryDecision", "RecoveryPolicy",
    "decide_recovery",
]

RECOVERY_SCHEMA_VERSION = "bbh-recovery-policy-v1"


class RecoveryClass(str, Enum):
    """The failure families a decision may be made about."""

    TRANSIENT_INFRASTRUCTURE = "transient_infrastructure"
    PROVIDER_UNAVAILABLE = "provider_unavailable"
    RATE_LIMITED = "rate_limited"
    INVALID_CONFIGURATION = "invalid_configuration"
    AUTHENTICATION_FAILURE = "authentication_failure"
    OUTPUT_VALIDATION_FAILURE = "output_validation_failure"
    DEPENDENCY_OR_STATE_INCONSISTENCY = "dependency_or_state_inconsistency"
    STORAGE_OR_PERSISTENCE_FAILURE = "storage_or_persistence_failure"
    POLICY_REFUSAL = "policy_refusal"
    UNKNOWN = "unknown"


class RecoveryAction(str, Enum):
    """What the policy permits for a decision."""

    RETRY = "retry"                      # the existing supervisor may retry
    ESCALATE_TO_OPERATOR = "escalate"   # a typed operator request is required
    STOP = "stop"                       # stop the work safely, no retry


# The retry budget per class.  A class absent from this table is never retried.
# The bounds are deliberately small: this is not a place where optimism is safe.
_BUDGETS: Mapping[RecoveryClass, Tuple[int, float]] = {
    RecoveryClass.TRANSIENT_INFRASTRUCTURE: (3, 5.0),      # 3 attempts, 5s cooldown
    RecoveryClass.PROVIDER_UNAVAILABLE: (2, 30.0),         # 2 attempts, 30s
    RecoveryClass.RATE_LIMITED: (1, 60.0),                 # 1 retry, 60s
    RecoveryClass.STORAGE_OR_PERSISTENCE_FAILURE: (1, 5.0),
    RecoveryClass.OUTPUT_VALIDATION_FAILURE: (1, 5.0),
}

# A class that must never be retried, whatever a diagnosis says.  A policy
# refusal is the gates refusing; retrying it is asking the same refused
# question again, which can only be answered the same way.
_NEVER_RETRY = frozenset({
    RecoveryClass.POLICY_REFUSAL,
    RecoveryClass.AUTHENTICATION_FAILURE,
    RecoveryClass.INVALID_CONFIGURATION,
    RecoveryClass.DEPENDENCY_OR_STATE_INCONSISTENCY,
    RecoveryClass.UNKNOWN,
})

# The solver bot's own fault vocabulary, mapped to this policy's families.
_FROM_FAULT_TYPE: Mapping[str, RecoveryClass] = {
    "transient_network": RecoveryClass.TRANSIENT_INFRASTRUCTURE,
    "authorization_failure": RecoveryClass.POLICY_REFUSAL,
    "scope_violation": RecoveryClass.POLICY_REFUSAL,
    "envelope_expired": RecoveryClass.POLICY_REFUSAL,
    "envelope_tampered": RecoveryClass.POLICY_REFUSAL,
    "budget_exhausted": RecoveryClass.POLICY_REFUSAL,
    "approval_missing": RecoveryClass.POLICY_REFUSAL,
    "gate_failure": RecoveryClass.POLICY_REFUSAL,
    "integrity_failure": RecoveryClass.POLICY_REFUSAL,
    "campaign_blocked": RecoveryClass.POLICY_REFUSAL,
    "campaign_paused": RecoveryClass.POLICY_REFUSAL,
    "unknown": RecoveryClass.UNKNOWN,
}

# Terminal outcomes that are, by construction, not a fault to retry.
_FROM_OUTCOME: Mapping[str, RecoveryClass] = {
    "budget_exhausted": RecoveryClass.POLICY_REFUSAL,
    "stopped": RecoveryClass.POLICY_REFUSAL,
    "blocked": RecoveryClass.POLICY_REFUSAL,
    "error": RecoveryClass.UNKNOWN,
}


@dataclass(frozen=True)
class RecoveryDecision:
    """One immutable decision: the class, the action, and the evidence for it."""

    recovery_class: RecoveryClass
    action: RecoveryAction
    attempts_allowed: int = 0
    cooldown_seconds: float = 0.0
    rationale: str = ""
    operator_request_category: str = ""
    operator_request_prompt: str = ""
    # What the decision is based on, so a replay can show the same reasoning.
    basis: Tuple[str, ...] = ()

    @property
    def may_retry(self) -> bool:
        return self.action == RecoveryAction.RETRY and self.attempts_allowed > 0

    @property
    def needs_operator(self) -> bool:
        return self.action == RecoveryAction.ESCALATE_TO_OPERATOR

    def to_dict(self) -> dict:
        return {
            "schema_version": RECOVERY_SCHEMA_VERSION,
            "recovery_class": self.recovery_class.value,
            "action": self.action.value,
            "attempts_allowed": self.attempts_allowed,
            "cooldown_seconds": self.cooldown_seconds,
            "rationale": self.rationale,
            "operator_request_category": self.operator_request_category,
            "operator_request_prompt": self.operator_request_prompt,
            "basis": list(self.basis),
            "authorization_implied": False,
            "boundary": "STOP",
        }


_OPERATOR_PROMPTS: Mapping[RecoveryClass, Tuple[str, str]] = {
    RecoveryClass.AUTHENTICATION_FAILURE: (
        "credential_expired",
        "The provider rejected the supplied credential.  Supply a valid one, "
        "or correct the provider configuration that names it."),
    RecoveryClass.INVALID_CONFIGURATION: (
        "configuration_required",
        "The run's configuration is incomplete or invalid.  Supply the "
        "missing value; it is treated as a non-secret operator instruction."),
    RecoveryClass.POLICY_REFUSAL: (
        "policy_blocked",
        "A scope, authorization, approval, envelope or budget gate refused. "
        "This is not retryable; the gate itself explains what is missing."),
    RecoveryClass.DEPENDENCY_OR_STATE_INCONSISTENCY: (
        "state_inconsistent",
        "The run's durable state does not match its task.  Restart the run, "
        "or supply the decision that resolves the inconsistency."),
    RecoveryClass.UNKNOWN: (
        "unclassified_failure",
        "The failure could not be classified.  No automatic retry is "
        "permitted; inspect the diagnostics and choose the next step."),
    RecoveryClass.OUTPUT_VALIDATION_FAILURE: (
        "output_rejected",
        "A produced output failed validation.  The run cannot continue on "
        "it; choose whether to retry with different parameters."),
}


class RecoveryPolicy:
    """Turns a diagnosis into what the runtime may do about it."""

    def decide(self, *, diagnosis: Any = None, terminal_outcome: str = "",
               reason: str = "", attempts_already_made: int = 0,
               ) -> RecoveryDecision:
        """Decide what to do about a failure.

        ``diagnosis`` is the ``FaultDiagnosis`` the existing solver bot
        produced.  ``attempts_already_made`` is the number of retries this run
        has already spent for this failure, so a budget is a *budget* rather
        than a licence to retry forever.
        """
        recovery_class, basis = self._classify(diagnosis, terminal_outcome, reason)
        attempts, cooldown = _BUDGETS.get(recovery_class, (0, 0.0))

        if recovery_class in _NEVER_RETRY:
            return self._decision(
                recovery_class, RecoveryAction.ESCALATE_TO_OPERATOR,
                attempts_allowed=0, cooldown_seconds=0.0,
                rationale=("this failure class is never retried automatically: "
                           + _classes_reason(recovery_class)),
                basis=basis)

        remaining = max(0, attempts - int(attempts_already_made))
        if remaining <= 0:
            return self._decision(
                recovery_class, RecoveryAction.ESCALATE_TO_OPERATOR,
                attempts_allowed=0, cooldown_seconds=0.0,
                rationale=("the retry budget for this class is exhausted "
                           "(%d of %d used)" % (attempts_already_made, attempts)),
                basis=basis)

        return self._decision(
            recovery_class, RecoveryAction.RETRY,
            attempts_allowed=remaining, cooldown_seconds=cooldown,
            rationale=("a bounded retry is permitted: %d more attempt(s) after "
                       "%.1fs" % (remaining, cooldown)),
            basis=basis)

    def _classify(self, diagnosis: Any, terminal_outcome: str,
                  reason: str) -> Tuple[RecoveryClass, Tuple[str, ...]]:
        """Most authoritative signal first: diagnosis, then reason, then outcome.

        A solver-bot diagnosis names the fault directly, so it wins.  A reason
        string (typically an exception message) is specific and comes next;
        the terminal outcome is the coarsest signal and is consulted last.
        Ordering matters: an outcome of ``error`` says nothing about *why*, so
        consulting it before the reason mapped every exception to ``UNKNOWN``
        and made the whole budget unreachable.
        """
        basis: list = []
        raw_fault = getattr(diagnosis, "fault_type", None) if diagnosis else None
        # ``.value`` not ``str()``: for a (str, Enum) member ``str()`` renders
        # "FaultType.X", which no table key matches, and every diagnosis would
        # then fall through to UNKNOWN -- a silent misclassification.
        fault_type = str(getattr(raw_fault, "value", raw_fault) or "")
        if fault_type:
            basis.append("solver_bot.fault_type=" + fault_type)
            mapped = _FROM_FAULT_TYPE.get(fault_type)
            if mapped is not None:
                return mapped, tuple(basis)
            # A fault type this policy does not recognise is never guessed at.
            return RecoveryClass.UNKNOWN, tuple(basis)

        if (reason or "").strip():
            basis.append("reason=" + _bounded(reason))
            return self._from_reason(reason), tuple(basis)

        outcome = str(terminal_outcome or "")
        if outcome:
            basis.append("terminal_outcome=" + outcome)
            mapped = _FROM_OUTCOME.get(outcome)
            if mapped is not None:
                return mapped, tuple(basis)

        return RecoveryClass.UNKNOWN, tuple(basis or ["no signal supplied"])

    @staticmethod
    def _from_reason(reason: str) -> RecoveryClass:
        text = (reason or "").lower()
        rules = (
            ("timed out", RecoveryClass.TRANSIENT_INFRASTRUCTURE),
            ("timeout", RecoveryClass.TRANSIENT_INFRASTRUCTURE),
            ("connection", RecoveryClass.TRANSIENT_INFRASTRUCTURE),
            ("temporarily unavailable", RecoveryClass.TRANSIENT_INFRASTRUCTURE),
            ("rate limit", RecoveryClass.RATE_LIMITED),
            ("too many requests", RecoveryClass.RATE_LIMITED),
            ("429", RecoveryClass.RATE_LIMITED),
            ("provider", RecoveryClass.PROVIDER_UNAVAILABLE),
            ("api key not found", RecoveryClass.INVALID_CONFIGURATION),
            ("not configured", RecoveryClass.INVALID_CONFIGURATION),
            ("configuration", RecoveryClass.INVALID_CONFIGURATION),
            ("unauthorized", RecoveryClass.AUTHENTICATION_FAILURE),
            ("invalid api key", RecoveryClass.AUTHENTICATION_FAILURE),
            ("authentication", RecoveryClass.AUTHENTICATION_FAILURE),
            ("credential", RecoveryClass.AUTHENTICATION_FAILURE),
            ("could not be parsed", RecoveryClass.OUTPUT_VALIDATION_FAILURE),
            ("malformed", RecoveryClass.OUTPUT_VALIDATION_FAILURE),
            ("failed validation", RecoveryClass.OUTPUT_VALIDATION_FAILURE),
            ("disk", RecoveryClass.STORAGE_OR_PERSISTENCE_FAILURE),
            ("read-only file system", RecoveryClass.STORAGE_OR_PERSISTENCE_FAILURE),
            ("could not be written", RecoveryClass.STORAGE_OR_PERSISTENCE_FAILURE),
            ("permission denied", RecoveryClass.STORAGE_OR_PERSISTENCE_FAILURE),
            ("inconsistent", RecoveryClass.DEPENDENCY_OR_STATE_INCONSISTENCY),
            ("not found", RecoveryClass.DEPENDENCY_OR_STATE_INCONSISTENCY),
            # A policy refusal is the gates refusing.  Retrying it asks the
            # same question again, so it must never be classified retryable.
            ("scope violation", RecoveryClass.POLICY_REFUSAL),
            ("out of scope", RecoveryClass.POLICY_REFUSAL),
            ("authorization", RecoveryClass.POLICY_REFUSAL),
            ("approval", RecoveryClass.POLICY_REFUSAL),
            ("envelope", RecoveryClass.POLICY_REFUSAL),
            ("budget", RecoveryClass.POLICY_REFUSAL),
        )
        for needle, mapped in rules:
            if needle in text:
                return mapped
        return RecoveryClass.UNKNOWN

    def _decision(self, recovery_class: RecoveryClass, action: RecoveryAction,
                  *, attempts_allowed: int, cooldown_seconds: float,
                  rationale: str, basis: Tuple[str, ...]) -> RecoveryDecision:
        category, prompt = _OPERATOR_PROMPTS.get(
            recovery_class, _OPERATOR_PROMPTS[RecoveryClass.UNKNOWN])
        return RecoveryDecision(
            recovery_class=recovery_class,
            action=action,
            attempts_allowed=attempts_allowed,
            cooldown_seconds=cooldown_seconds,
            rationale=rationale,
            operator_request_category=category,
            operator_request_prompt=prompt,
            basis=basis,
        )


def decide_recovery(*, diagnosis: Any = None, terminal_outcome: str = "",
                    reason: str = "", attempts_already_made: int = 0
                    ) -> RecoveryDecision:
    """The one function a caller needs."""
    return RecoveryPolicy().decide(
        diagnosis=diagnosis, terminal_outcome=terminal_outcome, reason=reason,
        attempts_already_made=attempts_already_made)


def _classes_reason(recovery_class: RecoveryClass) -> str:
    return {
        RecoveryClass.POLICY_REFUSAL: "a gate refused, and a retry asks the "
                                      "same question again",
        RecoveryClass.AUTHENTICATION_FAILURE:
            "retrying the same rejected credential cannot succeed",
        RecoveryClass.INVALID_CONFIGURATION:
            "the configuration is wrong, so the action cannot succeed as it stands",
        RecoveryClass.DEPENDENCY_OR_STATE_INCONSISTENCY:
            "retrying an inconsistent state would repeat work that cannot be "
            "trusted",
        RecoveryClass.UNKNOWN: "an unclassified failure is never retried "
                               "automatically",
    }.get(recovery_class, "the class permits no automatic retry")


def _bounded(value: Any, limit: int = 120) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[:limit] + "…"
