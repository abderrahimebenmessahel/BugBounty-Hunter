"""Phase 35 deterministic acquisition planning; deliberately non-executable."""
from __future__ import annotations
import hashlib
from dataclasses import dataclass
from enum import Enum
from typing import Tuple

from agent.capability_aware_test_construction import AcquisitionRequirement, TestIntent, TrustedArtifact

PHASE35_SCHEMA_VERSION = "bbh-evidence-acquisition-v1"

class RequirementState(str, Enum):
    SATISFIED = "satisfied"
    MISSING = "missing"
    INVALID = "invalid"
    BLOCKED = "blocked"
    SUPERSEDED = "superseded"

@dataclass(frozen=True)
class ResolvedRequirement:
    """A program/candidate-bound resolution; artifacts never acquire trust here."""
    requirement: AcquisitionRequirement
    program_id: str
    capability: str
    state: RequirementState
    artifact_id: str | None
    reason: str

    def to_dict(self):
        return {"requirement_id": self.requirement.requirement_id, "program_id": self.program_id,
                "capability": self.capability, "requirement_type": self.requirement.kind.value,
                "state": self.state.value, "artifact_id": self.artifact_id, "reason": self.reason,
                "source_binding": self.requirement.source_binding}

def resolve_requirements(intent: TestIntent, artifacts: Tuple[TrustedArtifact, ...] = ()) -> Tuple[ResolvedRequirement, ...]:
    """Pure exact-kind/program/binding resolution.  Invalid artifacts do not satisfy."""
    if not isinstance(intent, TestIntent):
        raise TypeError("intent must be a TestIntent")
    results = []
    for req in intent.requirements:
        matches = [a for a in artifacts if a.kind is req.kind and a.source_binding == req.source_binding]
        valid = [a for a in matches if a.program_id == intent.program_id and a.artifact_id and a.immutable_reference]
        if valid:
            results.append(ResolvedRequirement(req, intent.program_id, intent.capability.value, RequirementState.SATISFIED, valid[0].artifact_id, "exact trusted artifact reference supplied"))
        elif matches:
            results.append(ResolvedRequirement(req, intent.program_id, intent.capability.value, RequirementState.INVALID, None, "artifact program or immutable reference mismatch"))
        else:
            results.append(ResolvedRequirement(req, intent.program_id, intent.capability.value, RequirementState.MISSING, None, "no exact trusted artifact reference supplied"))
    return tuple(results)

@dataclass(frozen=True)
class AcquisitionTask:
    task_id: str
    program_id: str
    candidate_binding: str
    capability: str
    requirement_id: str
    reason: str
    evidence_references: Tuple[str, ...]
    prerequisites: Tuple[str, ...]
    invalidation_conditions: Tuple[str, ...]
    human_action_required: bool = True
    execution_authorized: bool = False

    def to_dict(self):
        return {"task_id": self.task_id, "program_id": self.program_id,
                "candidate_binding": self.candidate_binding, "capability": self.capability,
                "requirement_id": self.requirement_id, "reason": self.reason,
                "evidence_references": list(self.evidence_references),
                "prerequisites": list(self.prerequisites),
                "invalidation_conditions": list(self.invalidation_conditions),
                "human_action_required": self.human_action_required,
                "execution_authorized": self.execution_authorized}

@dataclass(frozen=True)
class AcquisitionPlan:
    schema_version: str
    program_id: str
    candidate_binding: str
    tasks: Tuple[AcquisitionTask, ...]
    priority_explanation: Tuple[str, ...]

    def to_dict(self):
        return {"schema_version": self.schema_version, "program_id": self.program_id,
                "candidate_binding": self.candidate_binding,
                "tasks": [task.to_dict() for task in self.tasks],
                "priority_explanation": list(self.priority_explanation)}

def _task_id(program_id: str, binding: str, requirement_id: str) -> str:
    payload = "|".join((PHASE35_SCHEMA_VERSION, program_id, binding, requirement_id))
    return "acq-" + hashlib.sha256(payload.encode()).hexdigest()[:16]

def plan_acquisition(intent: TestIntent, evidence_references: Tuple[str, ...] = (),
                     invalidation_conditions: Tuple[str, ...] = ("candidate identity changes", "program scope changes")) -> AcquisitionPlan:
    """Convert unsatisfied requirements to ordered human-action tasks; no I/O."""
    if not isinstance(intent, TestIntent):
        raise TypeError("intent must be a TestIntent")
    unique = {item.requirement_id: item for item in intent.missing_requirements}
    requirements = tuple(unique[key] for key in sorted(unique))
    tasks = tuple(AcquisitionTask(_task_id(intent.program_id, intent.source_binding, req.requirement_id),
                                  intent.program_id, intent.source_binding, intent.capability.value,
                                  req.requirement_id, req.reason, tuple(sorted(evidence_references)), (),
                                  tuple(sorted(invalidation_conditions))) for req in requirements)
    return AcquisitionPlan(PHASE35_SCHEMA_VERSION, intent.program_id, intent.source_binding, tasks,
                           ("missing prerequisites first", f"priority={len(tasks)} unresolved requirements", "human action required", "execution_authorized=false"))

def plan_next_research_need(intent: TestIntent, assessment_status: str,
                            evidence_references: Tuple[str, ...] = ()) -> AcquisitionPlan:
    """NEEDS_MORE_EVIDENCE reuses the same deterministic unmet-requirement plan."""
    if assessment_status != "needs_more_evidence":
        return AcquisitionPlan(PHASE35_SCHEMA_VERSION, intent.program_id, intent.source_binding, (),
                               ("assessment does not request additional evidence",))
    return plan_acquisition(intent, evidence_references)
