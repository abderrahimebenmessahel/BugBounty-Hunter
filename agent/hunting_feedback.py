"""Phase 29.5: Evidence Feedback / Replanning for the Hunting Loop.

Deterministic replanning for the human-approved hunting loop. The
architecture reuses — and never replaces — the EXISTING feedback
mechanisms:

- Evidence feedback: the orchestrator's EXISTING replan_from_evidence
  (COMPLETED → ANALYZED; processes only NEW evidence insights) and the
  deterministic planner re-derivation.
- Historical yield: the EXISTING CandidatePrioritizer
  ._score_historical_yield inside Discovery Intelligence (drives
  parameter prioritization from prior assessment statuses). This module
  adds NO second scoring system and NO AI ranking.

What this module adds (pure, deterministic, bounded):

- replan_hunting_candidates(workflow): re-derive the HuntingPlan from
  the workflow's CURRENT evidence and suppress candidates whose
  conversion already exists in the workflow. Candidate identity is
  content-based, so identical evidence yields identical candidate IDs —
  no uncontrolled duplication is possible; suppression is computed from
  ACTUAL workflow history (converted test cases carry the deterministic
  hypothesis id `hunting-{candidate_id}`), not from a parallel database.

- feedback_record(plan, workflow): a structured, deterministic record
  of each candidate's lifecycle state (new / already_converted),
  derived ONLY from existing workflow fields.

No execution. No approval. No confirmation. No scoring.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Tuple

from agent.hunting_planner import (
    HuntingCandidate, HuntingPlan, plan_hunting_candidates)

__all__ = [
    "FEEDBACK_SCHEMA_VERSION",
    "FeedbackError",
    "CandidateLifecycle",
    "FeedbackRecord",
    "replan_hunting_candidates",
    "feedback_record",
]

FEEDBACK_SCHEMA_VERSION = "bbh-hunting-feedback-v1"


class FeedbackError(ValueError):
    """Fail-closed feedback rejection."""


@dataclass(frozen=True)
class CandidateLifecycle:
    """One candidate's feedback state (derived from workflow history)."""
    candidate_id: str
    category: str
    capability: str
    status: str  # "new" | "already_converted"

    def to_dict(self) -> dict:
        return {
            "candidate_id": self.candidate_id,
            "category": self.category,
            "capability": self.capability,
            "status": self.status,
        }


@dataclass(frozen=True)
class FeedbackRecord:
    """Deterministic feedback record for a replanning cycle."""
    schema_version: str
    program_id: str
    total_candidates: int
    new_candidates: int
    already_converted: int
    lifecycles: Tuple[CandidateLifecycle, ...]

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "program_id": self.program_id,
            "total_candidates": self.total_candidates,
            "new_candidates": self.new_candidates,
            "already_converted": self.already_converted,
            "lifecycles": [lc.to_dict() for lc in self.lifecycles],
        }


def _converted_hypothesis_ids(workflow) -> set:
    """Hypothesis ids derived from converted hunting candidates —
    recovered from ACTUAL workflow history. Both conversion paths (the
    existing-generator parameter path AND the observation path) stamp
    the deterministic `hunting-{candidate_id}` hypothesis id; ordinary
    generator hypothesis ids never carry that prefix."""
    converted = set()
    for tc in getattr(workflow, "security_test_cases", None) or []:
        hyp_id = getattr(tc, "hypothesis_id", "")
        if isinstance(hyp_id, str) and hyp_id.startswith("hunting-"):
            converted.add(hyp_id)
    return converted


def _candidate_hypothesis_id(candidate: HuntingCandidate) -> str:
    """Same deterministic derivation the 29.4 integration uses
    (hypothesis_id = f"hunting-{candidate.candidate_id}") — recovered
    here WITHOUT importing the private helper."""
    return f"hunting-{candidate.candidate_id}"


def replan_hunting_candidates(workflow) -> HuntingPlan:
    """Deterministic replanning: re-derive candidates from CURRENT
    evidence and suppress already-converted candidates.

    Reuses plan_hunting_candidates (the deterministic planner); the
    suppression reads ACTUAL workflow history. No execution, no
    approval, no scoring.
    """
    from agent.workflow_orchestration import ResearchWorkflow
    if not isinstance(workflow, ResearchWorkflow):
        raise FeedbackError(
            f"replan_hunting_candidates requires a ResearchWorkflow, got "
            f"{type(workflow).__name__}")
    if not workflow.program_id or not workflow.program_id.strip():
        raise FeedbackError("workflow.program_id is required")

    plan = plan_hunting_candidates(workflow)
    converted = _converted_hypothesis_ids(workflow)
    survivors = tuple(
        c for c in plan.candidates
        if _candidate_hypothesis_id(c) not in converted)
    return HuntingPlan(
        schema_version=plan.schema_version,
        program_id=plan.program_id,
        candidates=survivors,
    )


def feedback_record(plan: HuntingPlan, workflow) -> FeedbackRecord:
    """Deterministic lifecycle record for a plan against a workflow."""
    from agent.workflow_orchestration import ResearchWorkflow
    if not isinstance(plan, HuntingPlan) or not isinstance(workflow, ResearchWorkflow):
        raise FeedbackError(
            "feedback_record requires (HuntingPlan, ResearchWorkflow)")
    if plan.program_id != workflow.program_id:
        raise FeedbackError(
            f"plan program {plan.program_id!r} != workflow program "
            f"{workflow.program_id!r}; cross-program feedback rejected")
    converted = _converted_hypothesis_ids(workflow)
    lifecycles = []
    for c in plan.candidates:
        status = ("already_converted"
                  if _candidate_hypothesis_id(c) in converted else "new")
        lifecycles.append(CandidateLifecycle(
            candidate_id=c.candidate_id, category=c.category,
            capability=c.capability, status=status))
    return FeedbackRecord(
        schema_version=FEEDBACK_SCHEMA_VERSION,
        program_id=workflow.program_id,
        total_candidates=len(lifecycles),
        new_candidates=sum(1 for lc in lifecycles if lc.status == "new"),
        already_converted=sum(1 for lc in lifecycles
                              if lc.status == "already_converted"),
        lifecycles=tuple(lifecycles),
    )
