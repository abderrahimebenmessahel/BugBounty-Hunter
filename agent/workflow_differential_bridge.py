"""Phase 20 (B6): Production Workflow Integration — additive bridge for
recording differential assessments on the REAL ResearchWorkflow WITHOUT
modifying workflow_orchestration.py.

Phase 19.3/19.4 established the differential assessment path and the
completion hook at the OFFLINE orchestration layer. The remaining question
was whether the production workflow state machine can consume it safely.

Source audit (Phase 20A) resolution:
- ResearchWorkflow is a frozen dataclass; the orchestrator's own update
  mechanism is `_with_workflow_updates` → ``dataclasses.replace``. So a
  differential assessment can be attached ADDITIVELY by replacing the
  workflow object with ``vulnerability_assessments`` extended — the same
  immutable-update convention every production transition already uses.
- The workflow already stores per-hypothesis assessments in
  ``vulnerability_assessments: Dict[hypothesis_id, VulnerabilityAssessment]``.
  This bridge records a differential assessment under the DIFFERENTIAL
  hypothesis id ONLY, with these fail-closed rules:

    1. the pair must be COMPLETE (incomplete pairs never assess);
    2. the workflow's program must match the pair's program;
    3. the hypothesis must belong to the same program and be category IDOR;
    4. the workflow must not already carry a DIFFERENT assessment for the
       same hypothesis id (duplicate/idempotency guard — the deterministic
       assessment id makes same-id re-recording idempotent);
    5. the workflow state must be one of the assessment-capable states
       (EVIDENCE_COLLECTED / ASSESSED / COMPLETED) — no bypass of any gate:
       this bridge NEVER executes, never calls the dispatcher, never touches
       approval/scope/provenance; it only records an already-produced,
       already-revalidated assessment object.

- No callback architecture is introduced: the caller invokes ``record``
  exactly once per completed pair (the Phase 19.4 orchestrator hook is the
  notification point; this module is the recording point). No generic
  plugin system, no signal bus, no convenience machinery.
- No change to existing category semantics: the generic
  ``assess_vulnerabilities`` path is untouched; IDOR stays non-confirmable
  in the default ConfirmationTrustPolicy.
"""

from __future__ import annotations

from dataclasses import replace as _dc_replace
from typing import Optional, Tuple

from agent.auth_differential import AccessBasis
from agent.differential_orchestration import (
    DifferentialPairStatus,
    OfflineDifferentialPair,
)
from agent.vulnerability_assessment import VulnerabilityAssessment
from agent.workflow_differential_assessment import (
    WorkflowDifferentialAssessmentError,
    WorkflowDifferentialAssessor,
    WorkflowDifferentialResult,
)


class WorkflowDifferentialBridgeError(WorkflowDifferentialAssessmentError):
    """Fail-closed workflow-bridge violation (never echoes secret material)."""


# The only workflow states from which recording is acceptable. Recording from
# earlier states would imply an assessment produced before evidence existed.
_RECORDABLE_STATES = frozenset({"evidence_collected", "assessed", "completed"})


class WorkflowDifferentialBridge:
    """Record Phase 19 differential assessments onto the production workflow."""

    def __init__(self, assessor: Optional[WorkflowDifferentialAssessor] = None):
        self._assessor = assessor or WorkflowDifferentialAssessor()

    @property
    def assessor(self) -> WorkflowDifferentialAssessor:
        return self._assessor

    def record(
        self,
        workflow,
        pair: OfflineDifferentialPair,
        hypothesis,
        declared_basis: Optional[AccessBasis] = None,
        exposure_marker: Optional[str] = None,
        declared_variant_test_case_id: Optional[str] = None,
        declared_expected_outcome=None,
    ) -> Tuple[object, Optional[WorkflowDifferentialResult]]:
        """Assess one COMPLETE pair through the authoritative Phase 19 path and
        return an updated workflow carrying the assessment (additive replace).

        Fail-closed order:
          - workflow shape + program identity;
          - workflow state must be assessment-capable;
          - hypothesis category/program binding;
          - existing-assessment conflict check (idempotency);
          - THEN the Phase 19.3 assessor (completeness, deterministic verdict,
            re-validating bridge) and the immutable workflow update.
        """
        from agent.vulnerability_intelligence import VulnerabilityCategory

        # 1. workflow shape + identity
        program_id = getattr(workflow, "program_id", None)
        if not isinstance(program_id, str) or not program_id:
            raise WorkflowDifferentialBridgeError(
                "workflow carries no program_id")
        state = getattr(getattr(workflow, "state", None), "value", None)
        if state is None:
            raise WorkflowDifferentialBridgeError(
                "workflow carries no readable state")
        if state not in _RECORDABLE_STATES:
            raise WorkflowDifferentialBridgeError(
                f"workflow state {state!r} cannot record differential "
                "assessments (assessment-capable states only)")
        if pair.differential_pair_id is None or pair.spec is None:
            raise WorkflowDifferentialBridgeError(
                "pair must be a registered OfflineDifferentialPair")

        # 2. program coherence (workflow ↔ pair ↔ hypothesis)
        pair_program = pair.spec.dimensions.program_id
        if pair_program != program_id:
            raise WorkflowDifferentialBridgeError(
                "cross-program recording rejected (pair program != workflow program)")
        hyp_program = getattr(hypothesis, "program_id", None)
        if hyp_program != program_id:
            raise WorkflowDifferentialBridgeError(
                "cross-program recording rejected (hypothesis program != workflow program)")
        if getattr(hypothesis, "category", None) is not VulnerabilityCategory.IDOR:
            raise WorkflowDifferentialBridgeError(
                "bridge records IDOR differential assessments only")

        # 3. idempotency against the workflow's existing assessments
        existing = dict(getattr(workflow, "vulnerability_assessments", {}) or {})
        hypothesis_id = hypothesis.hypothesis_id
        prior = existing.get(hypothesis_id)

        result, assessment = self._assessor.process_pair(
            pair, hypothesis,
            declared_basis=declared_basis,
            exposure_marker=exposure_marker,
            declared_variant_test_case_id=declared_variant_test_case_id,
            declared_expected_outcome=declared_expected_outcome,
        )

        if not result.produced:
            # No assessment: return the workflow unchanged (same object).
            return workflow, result

        assert isinstance(assessment, VulnerabilityAssessment)
        if prior is not None:
            if prior.assessment_id == assessment.assessment_id:
                # identical deterministic re-recording — idempotent no-op
                return workflow, result
            raise WorkflowDifferentialBridgeError(
                "workflow already carries a DIFFERENT assessment for this "
                "hypothesis id (duplicate/contradictory recording rejected)")

        # 4. additive immutable update (the orchestrator's own convention)
        updated = {**existing, hypothesis_id: assessment}
        new_workflow = _dc_replace(
            workflow, vulnerability_assessments=updated,
            execution_history=list(workflow.execution_history) + [
                "differential_assessment_recorded"],
        )
        return new_workflow, result
