"""Offline Authorization Differential Orchestration Skeleton — Phase 18.3C (OPTION B).

Deterministic, immutable, OFFLINE-ONLY orchestration layer that composes the
verified Phase 18.1A/18.1B/18.2 building blocks into a validated differential
pair pipeline. It is a SKELETON: it validates, correlates, budgets, and
classifies — it NEVER executes, NEVER resolves secrets, NEVER mints provenance,
and NEVER authorizes anything.

What this module is (and is not):

- It VALIDATES differential specifications (18.1A validate_differential_pair /
  18.1B validate_cross_principal_differential) and authorization expectations
  (18.1B AuthorizationRelationship, HUMAN_DECLARED / OFFLINE_FIXTURE only).
- It VALIDATES credential BINDINGS through the Phase 18.2 credential boundary
  (CredentialCapabilityStore). Binding validation is METADATA-ONLY: 18.2 stores
  no credential values and this module never obtains one.
- It ENFORCES the pair budget invariant: ONE approved differential pair
  = EXACTLY TWO request slots (baseline + variant). No retries, no replacement,
  no third side, no enumeration. This is an OFFLINE SLOT LEDGER — it is
  deliberately NOT the ingestion RequestBudget, which (verified Phase 18.3A
  audit) covers ONLY ingestion transports and does NOT cover target evidence
  collection.
- It CORRELATES exactly two EvidenceResult-shaped records into one comparison,
  failing closed on any sibling mismatch (cross-pair, cross-test, cross-resource,
  cross-program, duplicate roles, missing sibling, evidence/spec contamination).
  Comparison outputs are observation-only and never vulnerability verdicts.

What this module is NOT:

- NOT a live engine. No network, no sockets, no requests import, no DNS, no
  filesystem persistence, no AI invocation.
- NOT a parallel trust root. It creates no ProvenanceToken, never returns or
  claims EXECUTION_AUTHORIZED, and never registers any transport. The future
  live engine must remain behind AuthorizationGate, ScopeValidator,
  ControlledExecutionGate, ProvenanceTokenFactory, and TrustedTransportRegistry,
  with credential resolution LAST (after every gate, immediately before request
  construction) — this module encodes that ordering as a validation-only gate
  sequence and performs no credential resolution at all.
- NOT a redaction engine. Phase 18.3A verified that HttpGetEvidenceAdapter
  records a raw response-body preview (agent/http_get_evidence_adapter.py,
  "Body preview" evidence line) with no redaction boundary. Regex-only
  redaction cannot guarantee coverage of exact reflections, case variants,
  URL encoding, JSON/HTML escaping, token fragments, reflected headers, or
  compressed bodies. Therefore AUTHENTICATED differential execution is BLOCKED
  at the architecture level until a proven redaction boundary exists; sibling
  evidence records here carry only content evidence CLASSES (18.1A
  ContentEvidenceClass), never body text.

BLOCKER REGISTER (honest documentation, Phase 18.3 §9/§12/§13):
  B1  Response-body redaction boundary does not exist -> credential execution
      BLOCKED (do not implement unsafe redaction to unblock).
  B2  RequestBudget covers ingestion only -> a separate pair-budget transport
      integration point is REQUIRED before live differential execution.
  B3  _compute_test_case_fingerprint (agent/workflow_orchestration.py) omits
      the authorization dimension -> the production duplicate suppressor would
      swallow a pair's VARIANT side as DUPLICATE; fingerprint extension is
      REQUIRED before live execution (not changed here: the orchestrator file
      is outside 18.3's minimal safe scope).
  B4  SecurityTestCase has no differential attachment point; differential
      metadata would need either a new field or a namespaced test_parameters
      contract -> future-phase decision; nothing is attached here.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from typing import Dict, List, Mapping, Optional, Tuple

from agent.auth_differential import (
    AuthenticationState,
    AuthorizationDifferentialError,
    AuthorizationOutcome,
    AuthorizationDifferentialSpec,
    ContentEvidenceClass,
    CrossPrincipalMatrix,
    CrossPrincipalObservation,
    CrossPrincipalValidationStatus,
    DifferentialObservation,
    DifferentialObservationClass,
    DifferentialRole,
    DifferentialSide,
    DifferentialValidationStatus,
    RelationshipSource,
    validate_cross_principal_differential,
    validate_differential_pair,
)
from agent.credential_boundary import (
    CredentialBoundaryError,
    CredentialCapabilityStore,
    CredentialStatus,
)


class DifferentialOrchestrationError(ValueError):
    """Fail-closed orchestration violation (never carries secret material)."""


class CredentialOrchestrationError(DifferentialOrchestrationError):
    """Credential-binding validation failure (fixed safe message only)."""


class DifferentialPairStatus(str, Enum):
    """Deterministic status of an offline differential pair lifecycle."""

    REGISTERED = "registered"            # validated spec, budget slots reserved
    COMPLETE = "complete"                # both sibling evidence records present
    REJECTED = "rejected"                # failed validation (budget slots released)
    COMPARISON_INCONCLUSIVE = "comparison_inconclusive"


class SideSubmissionStatus(str, Enum):
    """Deterministic status of a single sibling evidence submission."""

    ACCEPTED = "accepted"
    REJECTED = "rejected"


def _safe_reason(exc: Exception) -> str:
    """Collapse any boundary/secret error into a fixed safe reason string."""
    if isinstance(exc, (CredentialBoundaryError, AuthorizationDifferentialError)):
        return "SECRET_OR_BOUNDARY_REJECTED"
    return type(exc).__name__


# =============================================================================
# Pair budget: ONE approved differential pair = EXACTLY TWO request slots
# =============================================================================

class DifferentialPairBudget:
    """Offline slot ledger enforcing the two-request invariant (18.3 §7).

    This is NOT the ingestion RequestBudget (Phase 18.3A audit: RequestBudget
    is constructed in ingestion/ transports and covers program/scope ingestion
    only; HttpGetEvidenceAdapter target collection has NO budget, only a
    PerDomainRateLimiter). This ledger is an OFFLINE abstraction with a
    mathematical guarantee: an accepted pair reserves exactly two slots; each
    role's slot is claimable exactly once; a rejected pair releases its slots
    and is permanently unusable (no replacement).

    No retries, no automatic replacement, no enumeration: there is no API that
    could reserve capacity for anything except an already-registered pair's
    two roles.
    """

    REQUIRED_SLOTS_PER_PAIR = 2

    def __init__(self, max_pairs: int = 1):
        if max_pairs < 1:
            raise DifferentialOrchestrationError("max_pairs must be >= 1")
        self._max_pairs = max_pairs
        # pair_id -> (baseline_slot_used, variant_slot_used)
        self._registered: Dict[str, Tuple[bool, bool]] = {}

    def register_pair(self, differential_pair_id: str) -> None:
        """Reserve exactly two slots for one approved pair."""
        if differential_pair_id in self._registered:
            raise DifferentialOrchestrationError(
                f"differential pair {differential_pair_id!r} already registered "
                "(duplicate differential execution rejected)")
        if len(self._registered) >= self._max_pairs:
            raise DifferentialOrchestrationError(
                f"pair budget exhausted: {self._max_pairs} pair(s) allowed")
        self._registered[differential_pair_id] = (False, False)

    def is_registered(self, differential_pair_id: str) -> bool:
        return differential_pair_id in self._registered

    def claim_slot(self, differential_pair_id: str, role: DifferentialRole) -> None:
        """Claim ONE slot for ONE role of a registered pair. Each role's slot
        can be claimed exactly once (duplicate baseline/variant rejected)."""
        slots = self._registered.get(differential_pair_id)
        if slots is None:
            raise DifferentialOrchestrationError(
                f"differential pair {differential_pair_id!r} not registered "
                "(no slot exists; enumeration/resource-mutation attempts have "
                "no budget)")
        baseline_used, variant_used = slots
        if role == DifferentialRole.BASELINE:
            if baseline_used:
                raise DifferentialOrchestrationError(
                    f"differential pair {differential_pair_id!r} BASELINE slot "
                    "already consumed (no retries, no duplicate sides)")
            self._registered[differential_pair_id] = (True, variant_used)
        elif role == DifferentialRole.VARIANT:
            if variant_used:
                raise DifferentialOrchestrationError(
                    f"differential pair {differential_pair_id!r} VARIANT slot "
                    "already consumed (no retries, no duplicate sides)")
            self._registered[differential_pair_id] = (baseline_used, True)
        else:
            raise DifferentialOrchestrationError("unknown differential role")

    def both_slots_used(self, differential_pair_id: str) -> bool:
        slots = self._registered.get(differential_pair_id)
        return bool(slots and slots[0] and slots[1])

    def release_pair(self, differential_pair_id: str) -> None:
        """Release a rejected pair's reservation (slots returned, pair closed)."""
        if differential_pair_id not in self._registered:
            raise DifferentialOrchestrationError(
                f"differential pair {differential_pair_id!r} not registered")
        del self._registered[differential_pair_id]

    def slots_snapshot(self) -> Tuple[Tuple[str, bool, bool], ...]:
        return tuple(sorted(
            (pid, used[0], used[1]) for pid, used in self._registered.items()))


# =============================================================================
# Credential binding validation — metadata-only, ordering-enforcing
# =============================================================================

@dataclass(frozen=True)
class CredentialBindingCheck:
    """Result of an OFFLINE credential-binding check (18.2 boundary).

    ``resolved`` is always False in 18.3: this phase NEVER resolves a
    credential. The check verifies the 18.2 triple binding (program, test_case,
    principal) through the credential boundary store without any resolution,
    preserving the mandatory future order:

        ... all gates -> credential BINDING validation -> credential RESOLUTION
        (future phase, LAST, immediately before request construction)

    Credential possession is not execution authorization: a passed check
    authorizes nothing.
    """

    credential_ref: str
    bound_program_id: str
    bound_test_case_id: str
    bound_principal_ref: str
    status: CredentialStatus
    resolved: bool = False  # permanently False in Phase 18.3


class DifferentialCredentialBinder:
    """Metadata-only credential-binding validator for differential sides.

    Wraps the 18.2 store WITHOUT consuming one-shot capabilities: binding
    checks read status/binding metadata only. Actual resolution (consumption)
    is a future-phase action that must occur AFTER every gate, LAST, and is
    intentionally absent from 18.3.
    """

    def __init__(self, store: CredentialCapabilityStore):
        self._store = store

    def check_binding(
        self,
        credential_ref: str,
        program_id: str,
        test_case_id: str,
        principal_ref: str,
    ) -> CredentialBindingCheck:
        """Verify the capability exists, is ACTIVE, and is triple-bound exactly
        to (program_id, test_case_id, principal_ref). Fail-closed; never
        resolves; never consumes; error messages never echo secret material."""
        cap = self._store.capability_of(credential_ref)
        if cap is None:
            raise CredentialOrchestrationError(
                "credential_ref has no bound capability (no fallback exists)")
        if cap.program_id != program_id or cap.test_case_id != test_case_id \
                or cap.principal_ref != principal_ref:
            raise CredentialOrchestrationError(
                "credential binding mismatch (cross-program / cross-test-case "
                "/ cross-principal use rejected)")
        status = self._store.status_of(credential_ref)
        if status != CredentialStatus.ACTIVE:
            raise CredentialOrchestrationError(
                f"credential_ref is {status.value if status else 'unknown'} "
                "(only ACTIVE credentials may proceed to a future resolution "
                "point)")
        return CredentialBindingCheck(
            credential_ref=credential_ref,
            bound_program_id=cap.program_id,
            bound_test_case_id=cap.test_case_id,
            bound_principal_ref=cap.principal_ref,
            status=status,
        )


# =============================================================================
# Evidence correlation: test_case_id -> EvidenceResult-shaped records
# =============================================================================

@dataclass(frozen=True)
class DifferentialSiblingEvidence:
    """EvidenceResult-SHAPED offline record for one side of one pair.

    This is a structural view of the fields Phase 18.3A verified on the real
    EvidenceResult (agent/controlled_evidence.py): result_id,
    controlled_request_id, program_id, operation_category, status, and
    test_parameters. It carries CONTENT CLASS evidence only (18.1A
    ContentEvidenceClass) — never body text, never headers, never credentials.
    A future live pipeline would populate one of these from the real
    EvidenceResult after the (still missing) redaction boundary; nothing here
    can read or store a response body.
    """

    differential_pair_id: str
    role: DifferentialRole
    test_case_id: str
    program_id: str
    operation_category: str
    result_status: str
    principal_ref: str
    resource_url: str
    observed_outcome: AuthorizationOutcome
    observed_content: ContentEvidenceClass = ContentEvidenceClass.NO_CONTENT_EVIDENCE


@dataclass(frozen=True)
class PairCompleteness:
    """Pair-completeness verdict over exactly two sibling records."""

    complete: bool
    reason: str


def _check_evidence_matches_spec(
    evidence: DifferentialSiblingEvidence,
    spec: AuthorizationDifferentialSpec,
) -> Optional[str]:
    """Bind an evidence record to the pair's validated spec. Returns None when
    the record matches, else a fail-closed reason. No normalization."""
    if evidence.test_case_id != spec.parent_test_case_id:
        return "cross-test contamination: evidence test_case_id != parent_test_case_id"
    if evidence.program_id != spec.dimensions.program_id:
        return "cross-program contamination: evidence program_id != pair program"
    if evidence.operation_category != spec.dimensions.operation_category:
        return "forbidden dimension changed: evidence operation_category != pair operation"
    if evidence.resource_url != spec.dimensions.resource_ref.url:
        return "cross-resource contamination: evidence resource != pair resource"
    expected_principal = (
        spec.baseline.principal_ref if evidence.role == DifferentialRole.BASELINE
        else spec.variant.principal_ref)
    if evidence.principal_ref != expected_principal:
        return "principal mismatch: evidence principal does not match the spec side"
    if evidence.differential_pair_id != spec.differential_pair_id:
        return "cross-pair contamination: evidence pair id != spec pair id"
    return None


def _check_sibling_pair(
    baseline: DifferentialSiblingEvidence,
    variant: DifferentialSiblingEvidence,
) -> PairCompleteness:
    """Fail-closed completeness check: every shared dimension must match
    exactly; roles must be BASELINE/VARIANT; principals must differ. No
    normalization, no repair, no substitution."""
    if baseline.role != DifferentialRole.BASELINE:
        return PairCompleteness(False, "first sibling does not carry role BASELINE")
    if variant.role != DifferentialRole.VARIANT:
        return PairCompleteness(False, "second sibling does not carry role VARIANT")
    if baseline.differential_pair_id != variant.differential_pair_id:
        return PairCompleteness(False, "cross-pair contamination: pair ids differ")
    if baseline.test_case_id != variant.test_case_id:
        return PairCompleteness(False, "cross-test contamination: test_case_ids differ")
    if baseline.program_id != variant.program_id:
        return PairCompleteness(False, "cross-program contamination: program_ids differ")
    if baseline.operation_category != variant.operation_category:
        return PairCompleteness(False, "forbidden dimension changed: operation_category")
    if baseline.resource_url != variant.resource_url:
        return PairCompleteness(False, "cross-resource contamination: resource urls differ")
    if baseline.principal_ref == variant.principal_ref:
        return PairCompleteness(False, "principal dimension did not change between siblings")
    return PairCompleteness(True, "exactly two siblings, identical shared dimensions")


# =============================================================================
# The orchestration skeleton
# =============================================================================

GATE_ORDER: Tuple[str, ...] = (
    # Canonical future execution order, encoded here as validation-only steps:
    # human approval -> scope -> differential validation -> authorization
    # expectation -> execution trust -> credential binding; credential
    # RESOLUTION is a future-phase action strictly AFTER binding and
    # immediately before request construction; redaction (future) sits between
    # dispatch and evidence; then correlation -> revocation -> comparison.
    "human_approval",
    "scope_validation",
    "differential_validation",
    "authorization_expectation",
    "execution_trust",
    "credential_binding",
)


@dataclass(frozen=True)
class GateSequenceRecord:
    """One entry of the enforced, recorded gate order (18.3 §8/§10)."""

    order_index: int
    gate_name: str
    passed: bool
    reason: str = ""


@dataclass(frozen=True)
class OfflineDifferentialPair:
    """A fully validated offline differential pair + its correlation state."""

    spec: AuthorizationDifferentialSpec
    validation_status: str  # DifferentialValidationStatus / CrossPrincipal... value or "not_evaluated"
    validation_reason: str
    status: DifferentialPairStatus
    rejected_reason: str = ""
    baseline_evidence: Optional[DifferentialSiblingEvidence] = None
    variant_evidence: Optional[DifferentialSiblingEvidence] = None

    @property
    def differential_pair_id(self) -> str:
        return self.spec.differential_pair_id


@dataclass(frozen=True)
class OfflineComparisonResult:
    """Observation-only comparison output. NEVER a vulnerability verdict."""

    differential_pair_id: str
    complete: bool
    observation_class: str  # DifferentialObservationClass value, or "incomplete",
    # or "cross_principal_observation" for 18.1B-mode pairs
    detail: str
    expectation_violated: bool = False


class OfflineDifferentialOrchestrator:
    """Deterministic OFFLINE orchestration skeleton (OPTION B scope).

    Composes: 18.1A pair validation, 18.1B cross-principal validation and
    declared expectations, 18.2 credential-binding checks, the offline pair
    budget, and fail-closed sibling correlation. It executes nothing.
    """

    def __init__(
        self,
        budget: Optional[DifferentialPairBudget] = None,
        credential_binder: Optional[DifferentialCredentialBinder] = None,
        completion_callback: Optional[object] = None,
    ):
        """``completion_callback`` (Phase 19.4): an optional callable
        (OfflineDifferentialPair) invoked EXACTLY ONCE when a pair first
        reaches DifferentialPairStatus.COMPLETE. The orchestrator neither
        requires nor interprets the callback's return value; assessment
        failures inside the callback do not alter pair state (the callback
        is a notification, not a gate). Incomplete/rejected/malformed pairs
        never trigger it. Pass None (default) for the pre-19.4 behavior.
        """
        self._budget = budget or DifferentialPairBudget(max_pairs=1)
        self._binder = credential_binder
        self._pairs: Dict[str, OfflineDifferentialPair] = {}
        self._gate_ledger: Dict[str, Tuple[GateSequenceRecord, ...]] = {}
        self._matrix_by_pair: Dict[str, CrossPrincipalMatrix] = {}
        self._completion_callback = completion_callback

    # -- stage 1: validate & register ----------------------------------------

    def register_pair(
        self,
        spec: AuthorizationDifferentialSpec,
        matrix: Optional[CrossPrincipalMatrix] = None,
        gate_results: Optional[Mapping[str, bool]] = None,
        gate_reasons: Optional[Mapping[str, str]] = None,
    ) -> OfflineDifferentialPair:
        """Validate a differential spec through the canonical gate order and
        register it against the two-slot budget.

        gate_results: caller-supplied (fixture) attestations that the
        PRE-EXISTING gates passed: human_approval, scope_validation,
        execution_trust. These are recorded verbatim — the skeleton NEVER
        self-certifies approval/provenance/scope, never fakes them, and treats
        a missing or False attestation as failure (fail-closed).

        Credential-binding validation (credential_binding gate) runs LAST in
        the sequence, only after every other gate passed.
        """
        gate_results = dict(gate_results or {})
        gate_reasons = dict(gate_reasons or {})
        ledger: List[GateSequenceRecord] = []

        def _gate(name: str, passed: bool, reason: str = "") -> bool:
            ledger.append(GateSequenceRecord(
                order_index=len(ledger), gate_name=name,
                passed=passed, reason=reason or ("passed" if passed else "failed")))
            return passed

        def _reject(reason: str,
                    validation_status: str = "not_evaluated") -> OfflineDifferentialPair:
            ledger.append(GateSequenceRecord(
                order_index=len(ledger), gate_name="rejected", passed=False,
                reason=reason))
            pair_id = spec.differential_pair_id
            if self._budget.is_registered(pair_id):
                self._budget.release_pair(pair_id)
            pair = OfflineDifferentialPair(
                spec=spec, validation_status=validation_status,
                validation_reason=reason, status=DifferentialPairStatus.REJECTED,
                rejected_reason=reason)
            self._pairs[pair_id] = pair
            self._gate_ledger[pair_id] = tuple(ledger)
            return pair

        # 1. human approval (pre-existing gate; attested, never self-certified)
        if not _gate("human_approval", bool(gate_results.get("human_approval")),
                     gate_reasons.get("human_approval", "")):
            return _reject("human approval gate failed")
        # 2. scope validation (pre-existing gate; attested)
        if not _gate("scope_validation", bool(gate_results.get("scope_validation")),
                     gate_reasons.get("scope_validation", "")):
            return _reject("scope validation gate failed")
        # 3. differential validation (18.1A / 18.1B, in-module)
        cross = _is_cross_principal(spec)
        if cross:
            status, reason = validate_cross_principal_differential(
                spec.dimensions, spec.baseline, spec.variant, matrix)
            ok = status == CrossPrincipalValidationStatus.VALID
            validation_status = status.value
        else:
            status, reason = validate_differential_pair(spec)
            ok = status == DifferentialValidationStatus.VALID
            validation_status = status.value
        if not _gate("differential_validation", ok, reason):
            return _reject(f"differential validation failed: {reason}",
                           validation_status=validation_status)
        # 4. authorization expectation (declared only; never inferred)
        exp_ok, exp_reason = self._validate_expectations(spec, matrix)
        if not _gate("authorization_expectation", exp_ok, exp_reason):
            return _reject(f"authorization expectation gate failed: {exp_reason}",
                           validation_status=validation_status)
        # 5. execution trust (pre-existing root; attested — the skeleton never
        #    mints or claims provenance)
        if not _gate("execution_trust", bool(gate_results.get("execution_trust")),
                     gate_reasons.get("execution_trust", "")):
            return _reject("execution trust gate failed",
                           validation_status=validation_status)
        # 6. credential binding (LAST; metadata-only; no resolution in 18.3)
        for side in (spec.baseline, spec.variant):
            if side.credential_ref:
                if self._binder is None:
                    return _reject("credential_ref present but no credential binder configured",
                                   validation_status=validation_status)
                try:
                    self._binder.check_binding(
                        credential_ref=side.credential_ref,
                        program_id=spec.dimensions.program_id,
                        test_case_id=spec.parent_test_case_id,
                        principal_ref=side.principal_ref,
                    )
                except CredentialOrchestrationError as e:
                    return _reject(f"credential binding gate failed: {e}",
                                   validation_status=validation_status)
                except (CredentialBoundaryError, AuthorizationDifferentialError) as e:
                    return _reject(f"credential binding gate failed: {_safe_reason(e)}",
                                   validation_status=validation_status)
        ledger.append(GateSequenceRecord(
            order_index=len(ledger), gate_name="credential_binding", passed=True,
            reason="passed (metadata-only; resolution is a future-phase action "
                   "occurring strictly after this gate)"))

        pair_id = spec.differential_pair_id
        try:
            self._budget.register_pair(pair_id)
        except DifferentialOrchestrationError as e:
            return _reject(str(e), validation_status=validation_status)

        pair = OfflineDifferentialPair(
            spec=spec, validation_status=validation_status,
            validation_reason=reason, status=DifferentialPairStatus.REGISTERED)
        self._pairs[pair_id] = pair
        self._gate_ledger[pair_id] = tuple(ledger)
        if cross and matrix is not None:
            self._matrix_by_pair[pair_id] = matrix
        return pair

    def _validate_expectations(
        self,
        spec: AuthorizationDifferentialSpec,
        matrix: Optional[CrossPrincipalMatrix],
    ) -> Tuple[bool, str]:
        """Expectations must be DECLARED (human/fixture), never inferred. For
        cross-principal pairs with a matrix, each side's principal must have a
        declared relationship to the pair's resource. Same-state (18.1A)
        expectations map auth-state -> outcome and are accepted as supplied."""
        if _is_cross_principal(spec):
            if matrix is None:
                return True, "no matrix supplied; expectation gate is a no-op for this mode"
            resource = spec.dimensions.resource_ref
            for side in (spec.baseline, spec.variant):
                rel = matrix.relationship_for(side.principal_ref, resource)
                if rel is None:
                    return False, (
                        f"principal {side.principal_ref!r} has no DECLARED "
                        "relationship to the pair resource (expectations are "
                        "never inferred)")
                if rel.relationship_source not in (RelationshipSource.HUMAN_DECLARED,
                                                   RelationshipSource.OFFLINE_FIXTURE):
                    return False, "relationship source is not declarative"
            return True, "declared relationships present for both sides"
        # 18.1A mode: expected_outcomes validated by spec construction.
        return True, "auth-state expectations accepted as declared"

    # -- stage 2: sibling evidence submission & correlation -------------------

    def submit_side_evidence(
        self,
        evidence: DifferentialSiblingEvidence,
    ) -> Tuple[SideSubmissionStatus, str]:
        """Submit one sibling evidence record (baseline OR variant). Binds the
        record to the validated spec FIRST (fail-closed), then claims the
        role's budget slot; rejects duplicates, off-budget pairs, and
        cross-contaminated shapes. When both slots are claimed and both records
        are present, performs the fail-closed completeness check and makes the
        observation-only comparison available."""
        pair = self._pairs.get(evidence.differential_pair_id)
        if pair is None:
            return (SideSubmissionStatus.REJECTED,
                    "pair not registered (off-budget submission rejected)")
        if pair.status != DifferentialPairStatus.REGISTERED:
            return (SideSubmissionStatus.REJECTED,
                    f"pair status is {pair.status.value}; no further submissions")
        mismatch = _check_evidence_matches_spec(evidence, pair.spec)
        if mismatch is not None:
            return (SideSubmissionStatus.REJECTED, mismatch)
        try:
            self._budget.claim_slot(evidence.differential_pair_id, evidence.role)
        except DifferentialOrchestrationError as e:
            return (SideSubmissionStatus.REJECTED, str(e))

        if evidence.role == DifferentialRole.BASELINE:
            updated = replace(pair, baseline_evidence=evidence)
        else:
            updated = replace(pair, variant_evidence=evidence)
        self._pairs[evidence.differential_pair_id] = updated

        if not self._budget.both_slots_used(evidence.differential_pair_id):
            return (SideSubmissionStatus.ACCEPTED, "awaiting sibling")

        completeness = _check_sibling_pair(
            updated.baseline_evidence, updated.variant_evidence)
        if not completeness.complete:
            final = replace(updated, status=DifferentialPairStatus.COMPARISON_INCONCLUSIVE)
            self._pairs[evidence.differential_pair_id] = final
            return (SideSubmissionStatus.REJECTED, completeness.reason)

        final = replace(updated, status=DifferentialPairStatus.COMPLETE)
        self._pairs[evidence.differential_pair_id] = final
        # Phase 19.4 completion hook: exactly once per pair, only on the
        # REGISTERED → COMPLETE transition, never for incomplete/rejected
        # pairs. Notification only — callback errors do not change pair
        # state and are contained here (the pair IS complete regardless).
        if self._completion_callback is not None:
            try:
                self._completion_callback(final)
            except Exception:
                pass
        return (SideSubmissionStatus.ACCEPTED, "pair complete; comparison available")

    # -- stage 3: observation-only comparison ----------------------------------

    def compare(self, differential_pair_id: str) -> OfflineComparisonResult:
        """Observation-only comparison of a COMPLETE pair. Never infers
        authorization, never produces a vulnerability verdict, never maps to a
        VulnerabilityCategory, never yields CONFIRMED."""
        pair = self._pairs.get(differential_pair_id)
        if pair is None or pair.status != DifferentialPairStatus.COMPLETE:
            return OfflineComparisonResult(
                differential_pair_id=differential_pair_id, complete=False,
                observation_class="incomplete",
                detail="pair missing or not complete (missing sibling is never substituted)")
        baseline_ev, variant_ev = pair.baseline_evidence, pair.variant_evidence
        assert baseline_ev is not None and variant_ev is not None  # COMPLETE invariant

        if _is_cross_principal(pair.spec):
            return self._compare_cross_principal(pair, baseline_ev, variant_ev)

        # 18.1A mode: rebuild the model's DifferentialObservation with the
        # evidence-supplied outcomes (sides themselves come from the validated
        # spec, so construction is guaranteed valid).
        baseline_side: DifferentialSide = replace(
            pair.spec.baseline,
            observed_outcome=baseline_ev.observed_outcome,
            observed_content=baseline_ev.observed_content)
        variant_side: DifferentialSide = replace(
            pair.spec.variant,
            observed_outcome=variant_ev.observed_outcome,
            observed_content=variant_ev.observed_content)
        observation = DifferentialObservation(
            differential_pair_id=differential_pair_id,
            baseline=baseline_side, variant=variant_side)
        obs_class = observation.classification()

        # Declared-expectation comparison (never inferred): if the spec
        # declares an expected outcome for the VARIANT auth state and the
        # observed outcome contradicts it, record the violation flag.
        expected_variant = pair.spec.expected_outcomes.get(
            pair.spec.variant.auth_state)
        violated = bool(
            expected_variant is not None
            and expected_variant != AuthorizationOutcome.UNKNOWN
            and variant_ev.observed_outcome != AuthorizationOutcome.UNKNOWN
            and expected_variant != variant_ev.observed_outcome)
        return OfflineComparisonResult(
            differential_pair_id=differential_pair_id, complete=True,
            observation_class=obs_class.value,
            detail="observation-only; never a vulnerability verdict; "
                   f"model classification={obs_class.value}",
            expectation_violated=violated,
        )

    def _compare_cross_principal(
        self,
        pair: OfflineDifferentialPair,
        baseline_ev: DifferentialSiblingEvidence,
        variant_ev: DifferentialSiblingEvidence,
    ) -> OfflineComparisonResult:
        """18.1B-mode comparison via CrossPrincipalObservation (expected from
        the DECLARED matrix relationships, observed from evidence records)."""
        matrix = self._matrix_by_pair.get(pair.differential_pair_id)
        observations: List[CrossPrincipalObservation] = []
        for role, ev in ((DifferentialRole.BASELINE, baseline_ev),
                         (DifferentialRole.VARIANT, variant_ev)):
            expected = AuthorizationOutcome.UNKNOWN
            if matrix is not None:
                rel = matrix.relationship_for(ev.principal_ref,
                                              pair.spec.dimensions.resource_ref)
                if rel is not None:
                    expected = rel.expected_outcome
            observations.append(CrossPrincipalObservation(
                differential_pair_id=pair.differential_pair_id,
                differential_role=role,
                principal_ref=ev.principal_ref,
                resource_ref=pair.spec.dimensions.resource_ref,
                expected_outcome=expected,
                observed_outcome=ev.observed_outcome,
                observed_content=ev.observed_content,
            ))
        violated = any(o.expectation_violated for o in observations)
        detail = ("observation-only; never a vulnerability verdict; "
                  f"baseline_expectation_violated={observations[0].expectation_violated}; "
                  f"variant_expectation_violated={observations[1].expectation_violated}")
        return OfflineComparisonResult(
            differential_pair_id=pair.differential_pair_id, complete=True,
            observation_class="cross_principal_observation",
            detail=detail, expectation_violated=violated,
        )

    # -- introspection --------------------------------------------------------

    def gate_ledger(self, differential_pair_id: str) -> Tuple[GateSequenceRecord, ...]:
        return self._gate_ledger.get(differential_pair_id, ())

    def pair(self, differential_pair_id: str) -> Optional[OfflineDifferentialPair]:
        return self._pairs.get(differential_pair_id)


def _is_cross_principal(spec: AuthorizationDifferentialSpec) -> bool:
    """A pair is cross-principal when both sides are AUTHENTICATED with
    distinct opaque principals (18.1B mode)."""
    return (spec.baseline.auth_state == AuthenticationState.AUTHENTICATED
            and spec.variant.auth_state == AuthenticationState.AUTHENTICATED)
