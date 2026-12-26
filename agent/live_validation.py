"""Phase 31.2/31.12/31.13/31.16: Live Validation Runner + typed evidence.

LiveValidationRunner: orchestrates ONE authorized live test through the
EXISTING gates (scope gate on the authorization terms, then the existing
controlled-execution pipeline with the REAL HttpGetEvidenceAdapter).

Phase 31.12 — Live/simulated type separation: `LiveEvidenceRecord` is a
DISTINCT frozen type from any simulated artifact. It can only be
constructed by `record_live_result()` from a verified live execution
decision + evidence result. A simulated artifact cannot be passed in
(the runner type-checks the provenance of its inputs and refuses
SIMULATED-provenance objects at the boundary).

Phase 31.13 — Audit trail: `LiveAuditRecord` captures the full
deterministic decision chain (auth/scope/approval/execution/budget/
classification) with no secrets.

Phase 31.16 — The runner is OPERATOR-DRIVEN: it requires an explicit
`LiveAuthorization` (operator-supplied) and refuses to run without one
(BLOCKED_PENDING_AUTHORIZATION). No autonomous target selection.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, Tuple
from urllib.parse import urlparse

from agent.live_authorization import CredentialPolicy, LiveAuthorization
from agent.live_scope_gate import LiveRequestDecision, validate_live_request

__all__ = [
    "LIVE_VALIDATION_SCHEMA_VERSION",
    "LiveValidationError",
    "LiveValidationStatus",
    "LiveEvidenceRecord",
    "LiveAuditRecord",
    "LiveValidationRunner",
    "BLOCKED_PENDING_AUTHORIZATION",
]

LIVE_VALIDATION_SCHEMA_VERSION = "bbh-live-validation-v1"

BLOCKED_PENDING_AUTHORIZATION = "BLOCKED_PENDING_AUTHORIZATION"


class LiveValidationError(ValueError):
    """Fail-closed live-validation rejection."""


class LiveValidationStatus(str, __import__("enum").Enum):
    """Evidence classification for a live validation attempt.

    Network failure / timeout / 404 / unexpected responses map to
    INCONCLUSIVE — never to a vulnerability class."""
    VERIFIED_LIVE = "verified_live"           # request executed + evidence captured
    INCONCLUSIVE = "inconclusive"             # transport error/timeout/insufficient
    BLOCKED_PENDING_AUTHORIZATION = "blocked_pending_authorization"
    BLOCKED_SCOPE = "blocked_scope"
    BLOCKED_APPROVAL = "blocked_approval"
    BLOCKED_BUDGET = "blocked_budget"
    BLOCKED_EMERGENCY_STOP = "blocked_emergency_stop"


@dataclass(frozen=True)
class LiveEvidenceRecord:
    """Typed LIVE evidence (Phase 31.12). Distinct from every simulated
    artifact type; constructible only through record_live_result() from
    a verified live execution decision."""
    schema_version: str
    auth_id: str
    program_id: str
    test_case_id: str
    capability: str
    target: str
    method: str
    status: str                    # LiveValidationStatus value
    request_count: int
    budget: int
    scope_decision: dict           # deterministic scope decision
    classification_rationale: str
    evidence_lines: Tuple[str, ...]   # sanitized evidence from the adapter
    provenance: str = "LIVE_REAL"  # structural constant

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "auth_id": self.auth_id,
            "program_id": self.program_id,
            "test_case_id": self.test_case_id,
            "capability": self.capability,
            "target": self.target,
            "method": self.method,
            "status": self.status,
            "request_count": self.request_count,
            "budget": self.budget,
            "scope_decision": self.scope_decision,
            "classification_rationale": self.classification_rationale,
            "evidence_lines": list(self.evidence_lines),
            "provenance": self.provenance,
        }


@dataclass(frozen=True)
class LiveAuditRecord:
    """Phase 31.13 audit record (no secrets; sanitized)."""
    schema_version: str
    auth_id: str
    program_id: str
    test_case_id: str
    target: str
    method: str
    capability: str
    authorization_reference: str
    scope_decision: str
    approval_recorded: bool
    execution_status: str
    request_count: int
    budget: int
    evidence_classification: str
    human_review_required: bool = True

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "auth_id": self.auth_id,
            "program_id": self.program_id,
            "test_case_id": self.test_case_id,
            "target": self.target,
            "method": self.method,
            "capability": self.capability,
            "authorization_reference": self.authorization_reference,
            "scope_decision": self.scope_decision,
            "approval_recorded": self.approval_recorded,
            "execution_status": self.execution_status,
            "request_count": self.request_count,
            "budget": self.budget,
            "evidence_classification": self.evidence_classification,
            "human_review_required": self.human_review_required,
        }


class LiveValidationRunner:
    """Operator-driven live validation. Requires an explicit
    LiveAuthorization; refuses BLOCKED_PENDING_AUTHORIZATION otherwise.
    Each run executes AT MOST auth.max_requests requests through the
    EXISTING controlled-execution pipeline (scope-validated adapter) and
    classifies the outcome deterministically."""

    def __init__(self, auth: LiveAuthorization, emergency_stopped: bool = False):
        if not isinstance(auth, LiveAuthorization):
            raise LiveValidationError(
                f"LiveValidationRunner requires a LiveAuthorization, got "
                f"{type(auth).__name__}")
        self.auth = auth
        self.emergency_stopped = emergency_stopped
        self.requests_made = 0

    def stop(self, rationale: str) -> None:
        """Deterministic emergency stop: prevents additional execution."""
        self.emergency_stopped = True
        self._stop_rationale = rationale

    def run(self, url: str, method: str = "GET", *,
            mission_state=None, controlled_request=None,
            evidence_executor=None,
            authenticated_execution=None,
            ) -> Tuple[str, Optional[LiveEvidenceRecord], LiveAuditRecord]:
        """Run ONE authorized live request. Returns
        (status, evidence_record | None, audit_record).

        The runner intentionally accepts neither a requests-like callback
        nor a raw network client.  A live request can reach the network only
        when it is bound to an already-approved `ControlledResearchRequest`
        and processed by the existing `ControlledEvidenceExecutor` with the
        real `HttpGetEvidenceAdapter`.  This preserves the established
        SecurityTestCase, AuthorizationGate, ScopeValidator,
        ControlledExecutionGate and provenance boundaries.
        """
        from agent.controlled_evidence import (
            ControlledEvidenceExecutor, EvidenceResultStatus)
        from agent.controlled_execution import (
            ControlledExecutionGate, ControlledOperationCategory,
            ControlledResearchRequest, ExecutionValidationResult)
        from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
        from agent.mission_control import (
            MissionProvenance, MissionState, MissionStateEnum, is_stopped)
        from ingestion.transport import ProvenanceClassification
        from scope_validator import AuthorizationResult

        if self.emergency_stopped:
            return (LiveValidationStatus.BLOCKED_EMERGENCY_STOP.value,
                    None, self._audit("emergency_stop"))
        if self.requests_made >= self.auth.max_requests:
            return (LiveValidationStatus.BLOCKED_BUDGET.value,
                    None, self._audit("budget exhausted"))

        # 31.11: a persisted mission stop is authoritative.  A fresh runner
        # cannot bypass it by merely being constructed with stop=False.
        if not isinstance(mission_state, MissionState):
            return (BLOCKED_PENDING_AUTHORIZATION, None,
                    self._audit("missing persisted live mission state"))
        if is_stopped(mission_state):
            return (LiveValidationStatus.BLOCKED_EMERGENCY_STOP.value,
                    None, self._audit("persisted emergency stop"))
        if (mission_state.plan.provenance is not MissionProvenance.LIVE_REAL
                or mission_state.state is not MissionStateEnum.EXECUTABLE):
            return (LiveValidationStatus.BLOCKED_APPROVAL.value, None,
                    self._audit("mission is not a LIVE_REAL executable mission"))
        if mission_state.plan.program_id != self.auth.program_id:
            return (LiveValidationStatus.BLOCKED_APPROVAL.value, None,
                    self._audit("mission/auth program mismatch"))

        mission_target = urlparse(mission_state.plan.target_reference)
        if mission_target.hostname != self.auth.hostname:
            return (LiveValidationStatus.BLOCKED_APPROVAL.value, None,
                    self._audit("mission target does not bind authorization hostname"))

        decision = validate_live_request(self.auth, url, method)
        if not decision.authorized:
            status = LiveValidationStatus.BLOCKED_SCOPE.value
            return (status, None, self._audit(decision.reason,
                                              scope=decision.reason))

        if (not isinstance(controlled_request, ControlledResearchRequest)
                or not isinstance(evidence_executor, ControlledEvidenceExecutor)):
            return (BLOCKED_PENDING_AUTHORIZATION, None,
                    self._audit("missing canonical controlled execution chain"))

        # Bind the authorization to the exact per-test-case request.  A
        # generic approved request is not interchangeable with a live one.
        if (controlled_request.program_id != self.auth.program_id
                or controlled_request.operation_category
                is not ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK
                or controlled_request.test_parameters.get("test_case_id")
                != self.auth.test_case_id
                or not self._request_contains_exact_url(controlled_request, url)):
            return (LiveValidationStatus.BLOCKED_APPROVAL.value, None,
                    self._audit("controlled request is not bound to live authorization"))
        if (controlled_request.provenance_token is None
                or controlled_request.provenance_token.classification
                is not ProvenanceClassification.EXECUTION_AUTHORIZED):
            return (LiveValidationStatus.BLOCKED_APPROVAL.value, None,
                    self._audit("controlled request lacks execution-authorized provenance"))
        if ControlledExecutionGate().validate(controlled_request) is not ExecutionValidationResult.VALID:
            return (LiveValidationStatus.BLOCKED_APPROVAL.value, None,
                    self._audit("ControlledExecutionGate refused request"))

        # No arbitrary adapters: every wired adapter must be one of the two
        # canonical ones — the GET adapter (the established final
        # ScopeValidator and rate limiter) or the mutation adapter (same
        # gates, plus the AuthorizedTestInput precondition).  Verify each
        # adapter's local scope before it is ever allowed to make a request.
        # An unknown adapter class is still refused, exactly as before.
        from agent.http_mutation_evidence_adapter import (
            HttpMutationEvidenceAdapter)
        adapters = evidence_executor.adapters
        known = (HttpGetEvidenceAdapter, HttpMutationEvidenceAdapter)
        if (not adapters
                or not all(isinstance(a, known) for a in adapters)):
            return (BLOCKED_PENDING_AUTHORIZATION, None,
                    self._audit("only canonical GET/mutation adapters may be "
                                "wired"))
        # The mutation channel is only reachable through a request that
        # declares it; a GET request can never run through the mutation
        # adapter and vice versa (supports_operation is the discriminator,
        # checked per adapter, as for GET).
        for adapter in adapters:
            if not adapter.supports_operation(
                    controlled_request.operation_category.value):
                return (BLOCKED_PENDING_AUTHORIZATION, None,
                        self._audit("wired adapter does not support the "
                                    "request's operation category"))
        for adapter in adapters:
            if adapter.scope_validator.validate(
                    self.auth.program_id,
                    self.auth.hostname) is not AuthorizationResult.AUTHORIZED:
                return (LiveValidationStatus.BLOCKED_SCOPE.value, None,
                        self._audit("adapter ScopeValidator does not authorize "
                                    "hostname"))

        if self.requests_made + 1 > self.auth.max_requests:
            return (LiveValidationStatus.BLOCKED_BUDGET.value,
                    None, self._audit("budget exhausted"))

        # Credential admission happens only after every pre-existing mission,
        # authorization, scope, provenance, gate, adapter, and budget check.
        # NONE retains its historical path exactly: there is no credential
        # context and no Authorization header.
        material = None
        if self.auth.credential_policy is CredentialPolicy.NONE:
            if authenticated_execution is not None:
                return (LiveValidationStatus.BLOCKED_APPROVAL.value, None,
                        self._audit("credential context supplied for CredentialPolicy.NONE"))
        elif self.auth.credential_policy is CredentialPolicy.AUTHORIZED_INPUT_ONLY:
            from agent.authenticated_execution_context import (
                AuthenticatedExecutionContext, AuthenticatedExecutionError,
                _LIVE_VALIDATION_SEAL)
            if not isinstance(authenticated_execution, AuthenticatedExecutionContext):
                return (LiveValidationStatus.BLOCKED_APPROVAL.value, None,
                        self._audit("missing authenticated execution context"))
            # Parameter substitution changes the actual transport URL, so it
            # is incompatible with a lease whose URL digest must be exact.
            if controlled_request.test_parameters.get("parameter_binding"):
                return (LiveValidationStatus.BLOCKED_APPROVAL.value, None,
                        self._audit("authenticated request cannot use parameter binding"))
            try:
                material = authenticated_execution._claim_from_live_validation(
                    program_id=self.auth.program_id,
                    mission_id=mission_state.plan.mission_id,
                    authorization_id=self.auth.auth_id,
                    request_id=controlled_request.request_id,
                    method=method,
                    url=url,
                    authorization_credential_reference=self.auth.credential_reference,
                    live_validation_seal=_LIVE_VALIDATION_SEAL,
                )
            except AuthenticatedExecutionError:
                return (LiveValidationStatus.BLOCKED_APPROVAL.value, None,
                        self._audit("authenticated execution lease refused"))
        else:
            return (LiveValidationStatus.BLOCKED_APPROVAL.value, None,
                    self._audit("unsupported credential policy"))

        # The canonical executor performs the adapter's final scope,
        # rate-limit, redirect, response-size, and provenance defenses.
        try:
            if material is None:
                result, _ = evidence_executor.collect_evidence(controlled_request)
            else:
                result, _ = evidence_executor.collect_authenticated_evidence(
                    controlled_request, authenticated_permit=material)
        except Exception as e:
            self.requests_made += 1
            return (LiveValidationStatus.INCONCLUSIVE.value, None,
                    self._audit(f"controlled execution error: {type(e).__name__}"))
        finally:
            if authenticated_execution is not None:
                # The lease owns disposal and terminal consumption, even when
                # the adapter or transport throws.
                authenticated_execution.finalize(material)

        self.requests_made += 1
        if result.status is EvidenceResultStatus.BLOCKED:
            return (LiveValidationStatus.BLOCKED_SCOPE.value, None,
                    self._audit(result.status_rationale,
                                classification=LiveValidationStatus.BLOCKED_SCOPE.value,
                                request_count=self.requests_made))
        classification = (LiveValidationStatus.VERIFIED_LIVE.value
                          if result.status is EvidenceResultStatus.COMPLETED
                          else LiveValidationStatus.INCONCLUSIVE.value)
        rationale = result.status_rationale
        evidence_lines = self._safe_evidence_lines(result.evidence_collected)

        evidence = LiveEvidenceRecord(
            schema_version=LIVE_VALIDATION_SCHEMA_VERSION,
            auth_id=self.auth.auth_id,
            program_id=self.auth.program_id,
            test_case_id=self.auth.test_case_id,
            capability=self.auth.capability,
            target=self._safe_target(url),
            method=method.upper(),
            status=classification,
            request_count=self.requests_made,
            budget=self.auth.max_requests,
            scope_decision=decision.to_dict(),
            classification_rationale=rationale,
            evidence_lines=tuple(evidence_lines),
        )
        audit = self._audit(rationale, classification=classification,
                            request_count=self.requests_made)
        return (classification, evidence, audit)

    @staticmethod
    def _request_contains_exact_url(request, url: str) -> bool:
        return any(
            ref.source_field in {"url", "endpoint", "asset"}
            and ref.source_value == url
            for ref in request.evidence_references)

    @staticmethod
    def _safe_target(url: str) -> str:
        parsed = urlparse(url)
        host = parsed.hostname or "invalid-host"
        port = f":{parsed.port}" if parsed.port else ""
        return f"{parsed.scheme}://{host}{port}{parsed.path or '/'}"

    @staticmethod
    def _safe_evidence_lines(lines) -> Tuple[str, ...]:
        allowed_prefixes = (
            "Content-Length:", "Response classification:", "Server:",
            "Content-Type:", "Content-Security-Policy:",
            "Strict-Transport-Security:", "X-Frame-Options:",
        )
        return tuple(line for line in lines
                     if isinstance(line, str) and line.startswith(allowed_prefixes))

    def _audit(self, execution_status: str, scope: str = "authorized",
               classification: str = "n/a",
               request_count: Optional[int] = None) -> LiveAuditRecord:
        return LiveAuditRecord(
            schema_version=LIVE_VALIDATION_SCHEMA_VERSION,
            auth_id=self.auth.auth_id,
            program_id=self.auth.program_id,
            test_case_id=self.auth.test_case_id,
            target=self.auth.hostname,
            method="GET",
            capability=self.auth.capability,
            authorization_reference=self.auth.authorization_reference,
            scope_decision=scope,
            approval_recorded=self.auth.human_approval_recorded,
            execution_status=execution_status,
            request_count=request_count if request_count is not None
            else self.requests_made,
            budget=self.auth.max_requests,
            evidence_classification=classification,
        )
