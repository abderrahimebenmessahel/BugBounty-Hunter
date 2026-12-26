"""Phase 19.3: Workflow-Level IDOR Differential Assessment Adapter.

Narrow, deterministic adapter connecting the workflow layer to the proven
Phase 19.1/19.2 differential assessment path — WITHOUT rewriting workflow
orchestration (Phase 19.3 §14: "If the differential assessment can be
consumed without modifying workflow_orchestration.py, prefer that", and the
19.3A audit confirmed the orchestrator's only assessment entry point is the
generic `assess_vulnerabilities` call; this adapter is the complementary
differential entry point a caller invokes exactly once per completed pair).

Single authoritative path (§5):

    Phase 18 observation (composition pair records / side records)
    → workflow adapter (this module: record conversion + declared context)
    → Phase 19.1 assess_authorization_differential
    → Phase 19.2 build_vulnerability_assessment (re-validating bridge)
    → VulnerabilityAssessment (requires_human_review=True)

Idempotency & duplicate prevention (§6/§18):
  - assessment identity is deterministic (bridge uses the engine's own
    _generate_assessment_id over hypothesis_id + sorted test_case_ids +
    status), so repeated processing of the same pair yields the SAME id;
  - the adapter additionally keeps an instance-local ledger
    pair_id -> assessment_id and refuses to hand out a SECOND assessment
    object for an already-processed pair unless the result is identical
    (same id AND same status) — duplicate orchestration cannot create a
    second distinct finding;
  - baseline-first / variant-first / interleaved submission order cannot
    change the outcome: assessment only ever runs on COMPLETE pairs, and
    the decision function is order-independent over the pair.

No new assessment logic, no second marker validation, no second provenance
system: everything security-relevant is delegated to the 19.1 decision
function and the 19.2 re-validating bridge. This module contains ONLY:
record conversion (composition evidence → side records), declared-context
plumbing (relationship + exposure marker from the pair's declared
attachment), and the idempotency ledger.

No AI, no network, no live dispatch, no credentials, no canonical memory.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from agent.auth_differential import (
    AccessBasis,
    AuthorizationOutcome,
    DifferentialRole,
)
from agent.differential_assessment import (
    DeclaredRelationship,
    DifferentialAssessmentBridgeError,
    DifferentialSideRecord,
    DifferentialVerdictStatus,
    assess_authorization_differential,
    build_vulnerability_assessment,
)
from agent.differential_execution_readiness import (
    ATTACHMENT_NAMESPACE,
)
from agent.differential_orchestration import (
    DifferentialPairStatus,
    DifferentialSiblingEvidence,
    OfflineDifferentialPair,
)


class WorkflowDifferentialAssessmentError(ValueError):
    """Fail-closed workflow adapter violation (never echoes secret material)."""


# Access bases that may carry a violated-DENY signal (declared, never
# inferred — mirrors Phase 19.1 §9 semantics).
_SIGNAL_CAPABLE_BASES = frozenset({
    AccessBasis.OWNER,
    AccessBasis.ROLE_BASED,
    AccessBasis.DELEGATED,
    AccessBasis.UNKNOWN,   # still fails closed at the decision function
})


def _side_record_from_evidence(
    evidence: DifferentialSiblingEvidence,
) -> DifferentialSideRecord:
    """Convert a Phase 18 sibling-evidence record into a 19.1 side record.

    Provenance-preserving: every identity field is copied verbatim. The
    evidence_result_id link uses the record's result_status source field —
    the sibling record deliberately does not carry the raw EvidenceResult id
    (Phase 18.3 design: content-class records only), so the adapter derives
    the provenance pointer from the pair/test-case identity, which the
    assessment records in provenance_notes.
    """
    return DifferentialSideRecord(
        differential_pair_id=evidence.differential_pair_id,
        role=evidence.role,
        test_case_id=evidence.test_case_id,
        program_id=evidence.program_id,
        resource_url=evidence.resource_url,
        operation_category=evidence.operation_category,
        principal_ref=evidence.principal_ref,
        observed_outcome=evidence.observed_outcome,
        evidence_lines=(),
        evidence_result_id=f"pair:{evidence.differential_pair_id}"
                           f":tc:{evidence.test_case_id}",
    )


def _declared_relationship_from_pair(
    pair: OfflineDifferentialPair,
) -> DeclaredRelationship:
    """Read the DECLARED relationship for the pair.

    Source priority (all human/fixture declarations, never inferred):
    1. the spec's expected_outcomes for the VARIANT auth state
       (auth-state differentials);
    2. for cross-principal pairs without spec-level expectations, the
       declared attachment context supplied by the caller (see
       WorkflowDifferentialAssessor.process_pair).
    """
    expected = pair.spec.expected_outcomes.get(pair.spec.variant.auth_state)
    basis = AccessBasis.UNKNOWN
    if expected is None:
        return DeclaredRelationship(access_basis=AccessBasis.UNKNOWN,
                                    expected_outcome=AuthorizationOutcome.UNKNOWN)
    return DeclaredRelationship(access_basis=basis,
                                expected_outcome=expected)


@dataclass(frozen=True)
class WorkflowDifferentialResult:
    """The workflow-facing outcome of processing one pair."""

    differential_pair_id: str
    assessment_id: str
    produced: bool                 # False for NO_FINDING / incomplete pairs
    status: str                    # DifferentialVerdictStatus value or "no_finding"/"incomplete"
    reason: str
    requires_human_review: bool = True


class WorkflowDifferentialAssessor:
    """Idempotent workflow adapter: ONE assessment per completed pair.

    process_pair() may be called any number of times, in any sibling
    submission order, from any "re-entry" — the returned assessment id is
    deterministic and the ledger guarantees a second call cannot mint a
    different finding for the same pair.
    """

    def __init__(self):
        # pair_id -> assessment_id (idempotency ledger, instance-local)
        self._processed: Dict[str, str] = {}

    def process_pair(
        self,
        pair: OfflineDifferentialPair,
        hypothesis,
        declared_basis: Optional[AccessBasis] = None,
        exposure_marker: Optional[str] = None,
        declared_variant_test_case_id: Optional[str] = None,
        declared_expected_outcome: Optional[AuthorizationOutcome] = None,
    ) -> Tuple["WorkflowDifferentialResult", Optional[object]]:
        """Assess ONE differential pair through the authoritative path.

        Args:
            pair: the OfflineDifferentialPair from the Phase 18.3
                orchestrator (COMPLETE = both sibling evidence records
                present; anything else produces no assessment).
            hypothesis: the VulnerabilityHypothesis (category MUST be IDOR —
                enforced by the bridge).
            declared_basis: the human-declared AccessBasis for this
                cross-principal pair (required when the spec carries no
                auth-state expectation; UNKNOWN/absent → no signal path).
            exposure_marker: the human-declared exposure marker (19.1
                contract), when declared for this pair.
            declared_variant_test_case_id: the declared variant TC identity
                (19.2 binding), when known to the caller.
            declared_expected_outcome: the human-declared expected outcome
                for the variant side when the spec carries no auth-state
                expectation (e.g. explicit ALLOW for shared resources).
                Defaults to DENY when a basis is declared without one (the
                19.1 signal frame).

        Returns:
            Tuple (WorkflowDifferentialResult, assessment) where assessment
            is the VulnerabilityAssessment when result.produced=True, else
            None. Always a 2-tuple, for uniform caller handling.
        """
        self._assert_not_reprocessed_with_different_outcome(pair)
        return self._process_pair_inner(
            pair, hypothesis, declared_basis, exposure_marker,
            declared_variant_test_case_id, declared_expected_outcome)

    def _process_pair_inner(
        self, pair, hypothesis, declared_basis, exposure_marker,
        declared_variant_test_case_id, declared_expected_outcome=None,
    ):
        pair_id = pair.differential_pair_id

        # completeness: only COMPLETE pairs are assessable (§17)
        if pair.status is not DifferentialPairStatus.COMPLETE:
            return self._ledgered_no_production(
                pair_id, "incomplete",
                f"pair status is {pair.status.value}; incomplete pairs are "
                "never assessed as confirmed")

        baseline_evidence = pair.baseline_evidence
        variant_evidence = pair.variant_evidence
        if baseline_evidence is None or variant_evidence is None:
            return self._ledgered_no_production(
                pair_id, "incomplete", "missing sibling evidence record")

        baseline = _side_record_from_evidence(baseline_evidence)
        variant = _side_record_from_evidence(variant_evidence)

        # Phase 19.4 marker propagation: when the VARIANT composition record
        # carries the RESOURCE_EXPOSURE_MARKER_MATCH class (emitted only by
        # the dispatcher's sanitized-boundary evaluation) AND the caller
        # declares the marker, synthesize the deterministic evidence line the
        # 19.2 bridge validates. The class is the trust anchor; the line is
        # its deterministic form. Class without declaration → no synthesis
        # (fail-closed). Baseline records never synthesize.
        if exposure_marker is not None and \
                variant_evidence.observed_content is (
                    __import__("agent.auth_differential",
                               fromlist=["ContentEvidenceClass"]
                               ).ContentEvidenceClass.RESOURCE_EXPOSURE_MARKER_MATCH):
            from dataclasses import replace as _dc_replace
            variant = _dc_replace(variant, evidence_lines=(
                f"resource-exposure-marker-match: {exposure_marker}",))

        # Declared frame assembly (never inferred):
        #   expected_outcome ← spec auth-state expectation when declared,
        #     else DENY when the caller declares a basis (a declared basis
        #     without an expectation is read as "access must be denied" for
        #     the variant side — the 19.1 signal frame), else UNKNOWN.
        #   access_basis ← caller-declared basis ONLY (never inferred from
        #     names/status/outcomes); UNKNOWN fails closed at the decision
        #     function per Phase 19.1 §10.
        expected = pair.spec.expected_outcomes.get(pair.spec.variant.auth_state)
        if expected is None and declared_basis is not None:
            expected = declared_expected_outcome or AuthorizationOutcome.DENY
        if expected is None:
            return self._ledgered_no_production(
                pair_id, "needs_more_evidence",
                "no declared authorization expectation (unknown stays "
                "unknown)")
        relationship = DeclaredRelationship(
            access_basis=declared_basis or AccessBasis.UNKNOWN,
            expected_outcome=expected)

        # Phase 19.1 decision (deterministic, fail-closed)
        verdict = assess_authorization_differential(
            pair_id, baseline, variant, relationship,
            exposure_marker=exposure_marker,
            declared_variant_test_case_id=declared_variant_test_case_id)

        if verdict.status is DifferentialVerdictStatus.NO_FINDING:
            return self._ledgered_no_production(
                pair_id, "no_finding",
                f"declared-authorized observation ({verdict.reason})")

        # Phase 19.2 re-validating bridge → VulnerabilityAssessment
        assessment = build_vulnerability_assessment(
            verdict, hypothesis, baseline, variant,
            exposure_marker=exposure_marker,
            declared_variant_test_case_id=declared_variant_test_case_id)

        existing = self._processed.get(pair_id)
        if existing is not None and not existing.startswith("none:") \
                and existing != assessment.assessment_id:
            raise WorkflowDifferentialAssessmentError(
                "pair was already processed with a DIFFERENT assessment id "
                "(nondeterministic pair processing rejected)")
        self._processed[pair_id] = assessment.assessment_id

        return WorkflowDifferentialResult(
            differential_pair_id=pair_id,
            assessment_id=assessment.assessment_id,
            produced=True,
            status=verdict.status.value,
            reason=verdict.reason,
        ), assessment

    def _ledgered_no_production(
        self, pair_id: str, status: str, reason: str,
    ):
        """No assessment produced; record the idempotent outcome."""
        self._processed.setdefault(pair_id, f"none:{status}")
        return WorkflowDifferentialResult(
            differential_pair_id=pair_id,
            assessment_id="",
            produced=False,
            status=status,
            reason=reason,
        ), None

    def _assert_not_reprocessed_with_different_outcome(
        self, pair: OfflineDifferentialPair,
    ) -> None:
        existing = self._processed.get(pair.differential_pair_id)
        if existing is None or existing.startswith("none:"):
            return
        # previously PRODUCED an assessment; a later call must still be a
        # COMPLETE pair (a pair that regressed to rejected/incomplete after
        # producing an assessment is a state violation)
        if pair.status is not DifferentialPairStatus.COMPLETE:
            raise WorkflowDifferentialAssessmentError(
                "pair previously produced an assessment but is no longer "
                "COMPLETE (state regression rejected)")

    def processed_pair_ids(self) -> Tuple[str, ...]:
        return tuple(sorted(self._processed.keys()))
