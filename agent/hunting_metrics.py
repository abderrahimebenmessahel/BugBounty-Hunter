"""Phase 29.6: Hunting Metrics — pure counter/projection layer.

Deterministic, restart-stable counters derived ONLY from existing
structured workflow fields. No mutation, no raw free-text evidence, no
secrets, no speculative metrics: a counter the workflow cannot support
is reported as None (unavailable), never estimated.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Optional

__all__ = [
    "METRICS_SCHEMA_VERSION",
    "MetricsError",
    "HuntingMetrics",
    "metrics_from_workflow",
]

METRICS_SCHEMA_VERSION = "bbh-hunting-metrics-v1"


class MetricsError(ValueError):
    """Fail-closed metrics rejection."""


@dataclass(frozen=True)
class HuntingMetrics:
    """Frozen counter projection over one workflow. Counters only."""
    schema_version: str
    program_id: str
    workflow_state: str

    # Evidence/discovery
    source_facts: int                      # SOURCE_FACT http_body refs
    discovered_parameters: int
    # Test cases
    test_cases_total: int
    test_cases_valid: int
    test_cases_pending: int
    # Approval
    tc_decisions_approved: int
    tc_decisions_rejected: int
    # Execution
    executions_attempted: int              # evidence results recorded
    executions_completed: int
    executions_blocked: int
    executions_failed: int
    executions_duplicate: int
    # Intelligence
    evidence_insights: int
    hypotheses: int
    assessments_total: int
    assessments_potential: int
    assessments_confirmed: int
    assessments_needs_more_evidence: int
    assessments_rejected: int
    assessments_inconclusive: int

    # Optional plan-derived counters (None = not supplied)
    candidates_generated: Optional[int] = None
    candidates_by_category: Optional[Dict[str, int]] = None
    candidates_by_route: Optional[Dict[str, int]] = None

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "program_id": self.program_id,
            "workflow_state": self.workflow_state,
            "source_facts": self.source_facts,
            "discovered_parameters": self.discovered_parameters,
            "test_cases_total": self.test_cases_total,
            "test_cases_valid": self.test_cases_valid,
            "test_cases_pending": self.test_cases_pending,
            "tc_decisions_approved": self.tc_decisions_approved,
            "tc_decisions_rejected": self.tc_decisions_rejected,
            "executions_attempted": self.executions_attempted,
            "executions_completed": self.executions_completed,
            "executions_blocked": self.executions_blocked,
            "executions_failed": self.executions_failed,
            "executions_duplicate": self.executions_duplicate,
            "evidence_insights": self.evidence_insights,
            "hypotheses": self.hypotheses,
            "assessments_total": self.assessments_total,
            "assessments_potential": self.assessments_potential,
            "assessments_confirmed": self.assessments_confirmed,
            "assessments_needs_more_evidence":
                self.assessments_needs_more_evidence,
            "assessments_rejected": self.assessments_rejected,
            "assessments_inconclusive": self.assessments_inconclusive,
            "candidates_generated": self.candidates_generated,
            "candidates_by_category": self.candidates_by_category,
            "candidates_by_route": self.candidates_by_route,
        }

    def to_markdown(self) -> str:
        """Deterministic rendering (sorted keys for dict counters)."""
        d = self.to_dict()
        lines = [f"# Hunting Metrics ({self.program_id})",
                 f"- workflow_state: {self.workflow_state}"]
        for key in sorted(d):
            if key in ("schema_version", "program_id", "workflow_state"):
                continue
            value = d[key]
            if isinstance(value, dict):
                rendered = ", ".join(f"{k}={v}" for k, v in sorted(value.items()))
                lines.append(f"- {key}: {rendered if rendered else 'none'}")
            else:
                lines.append(f"- {key}: {value}")
        return "\n".join(lines)


def metrics_from_workflow(workflow,
                          hunting_plan=None) -> HuntingMetrics:
    """Project deterministic counters from existing workflow fields.

    hunting_plan: optional HuntingPlan (29.2/29.5 output) — when
    supplied, plan-derived counters are included; otherwise they are
    None (honest unavailability).
    """
    from agent.workflow_orchestration import ResearchWorkflow
    from agent.controlled_evidence import EvidenceResultStatus

    if not isinstance(workflow, ResearchWorkflow):
        raise MetricsError(
            f"metrics_from_workflow requires a ResearchWorkflow, got "
            f"{type(workflow).__name__}")

    source_facts = sum(
        1 for ref in (workflow.bootstrap_evidence_references or [])
        if getattr(ref, "source_field", None) == "http_body")

    discovered = sum(
        len(pdr.discovered_parameters)
        for pid, pdr in (workflow.parameter_discovery_results or {}).items()
        if pid == workflow.program_id)

    tcs = list(workflow.security_test_cases or [])
    tc_valid = sum(1 for tc in tcs
                   if tc.validation_status.value == "valid")
    tc_pending = sum(1 for tc in tcs
                     if tc.validation_status.value == "pending")

    approved = rejected = 0
    for decision in (workflow.test_case_decisions or {}).values():
        if decision.decision.value == "approved":
            approved += 1
        elif decision.decision.value == "rejected":
            rejected += 1

    attempted = len(workflow.test_case_evidence_results or {})
    results = list((workflow.test_case_evidence_results or {}).values())
    # The workflow-level single execution (e.g., the bootstrap GET) is
    # also an execution attempt with a status.
    workflow_er = getattr(workflow, "evidence_result", None)
    if workflow_er is not None:
        attempted += 1
        results.append(workflow_er)
    completed = sum(1 for er in results
                    if er.status == EvidenceResultStatus.COMPLETED)
    blocked = sum(1 for er in results
                  if er.status == EvidenceResultStatus.BLOCKED)
    failed = sum(1 for er in results
                 if er.status == EvidenceResultStatus.FAILED)
    duplicate = sum(1 for er in results
                    if er.status == EvidenceResultStatus.DUPLICATE)

    assessments = workflow.vulnerability_assessments or {}
    by_status: Dict[str, int] = {}
    for a in assessments.values():
        by_status[a.status.value] = by_status.get(a.status.value, 0) + 1

    candidates_generated = None
    by_category = None
    by_route = None
    if hunting_plan is not None:
        candidates_generated = len(hunting_plan.candidates)
        by_category = {}
        by_route = {}
        for c in hunting_plan.candidates:
            by_category[c.category] = by_category.get(c.category, 0) + 1
            by_route[c.execution_route] = by_route.get(c.execution_route, 0) + 1

    return HuntingMetrics(
        schema_version=METRICS_SCHEMA_VERSION,
        program_id=workflow.program_id,
        workflow_state=workflow.state.value,
        source_facts=source_facts,
        discovered_parameters=discovered,
        test_cases_total=len(tcs),
        test_cases_valid=tc_valid,
        test_cases_pending=tc_pending,
        tc_decisions_approved=approved,
        tc_decisions_rejected=rejected,
        executions_attempted=attempted,
        executions_completed=completed,
        executions_blocked=blocked,
        executions_failed=failed,
        executions_duplicate=duplicate,
        evidence_insights=len(workflow.evidence_insights or []),
        hypotheses=len(workflow.hypotheses or []),
        assessments_total=len(assessments),
        assessments_potential=by_status.get("potential", 0),
        assessments_confirmed=by_status.get("confirmed", 0),
        assessments_needs_more_evidence=by_status.get(
            "needs_more_evidence", 0),
        assessments_rejected=by_status.get("rejected", 0),
        assessments_inconclusive=by_status.get("inconclusive", 0),
        candidates_generated=candidates_generated,
        candidates_by_category=by_category,
        candidates_by_route=by_route,
    )
