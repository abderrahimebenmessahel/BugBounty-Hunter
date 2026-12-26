"""Phase 30.7 core: High-Value candidate DTO + unified planner.

`HighValueCandidate` extends the Phase 29.2 candidate contract to the
Phase 30 high-value capability classes (MASS_ASSIGNMENT, BOPLA,
PARAMETER_POLLUTION, BUSINESS_LOGIC, RACE_CONDITION, PRIVILEGE_ESCALATION,
BLIND_SSRF, GRAPHQL_MUTATION).

HARD BOUNDARIES (structurally enforced):
- Planner output NEVER executes. The only permitted path remains:
  derivation → candidate → approval packet → human approval →
  SecurityTestCase conversion (existing model) → authorization →
  controlled execution → evidence → deterministic assessment →
  human review.
- POTENTIAL ceiling: NO Phase 30 category is in any CONFIRMABLE set;
  candidates carry no status/severity/score fields.
- Deterministic candidate IDs (content digest; documented components).
- Provenance provenance_class distinguishes SIMULATED/OFFLINE from
  LIVE/REAL at the TYPE level (separate enum members; SIMULATED can
  never be widened to LIVE by any code path — the conversion functions
  accept only the OFFLINE class in Phase 30).
- Program isolation fail-closed (same pattern as 29.2).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Tuple

__all__ = [
    "HV_SCHEMA_VERSION",
    "EvidenceProvenance",
    "HighValueCapability",
    "HighValueCandidate",
    "HighValuePlan",
    "hv_candidate_id",
]

HV_SCHEMA_VERSION = "bbh-highvalue-v1"


class EvidenceProvenance(str, Enum):
    """Typed provenance for evidence/observations. SIMULATED/OFFLINE and
    LIVE/REAL are SEPARATE enum members: no code path widens a SIMULATED
    observation into LIVE (Phase 30 has no live path at all)."""
    SIMULATED_OFFLINE = "simulated_offline"
    LIVE_REAL = "live_real"


class HighValueCapability(str, Enum):
    """Phase 30 high-value capability classes (candidate metadata)."""
    MASS_ASSIGNMENT = "mass_assignment"
    BOPLA = "bopla"
    PARAMETER_POLLUTION = "parameter_pollution"
    BUSINESS_LOGIC = "business_logic"
    RACE_CONDITION = "race_condition"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    BLIND_SSRF = "blind_ssrf"
    GRAPHQL_MUTATION = "graphql_mutation"


@dataclass(frozen=True)
class HighValueCandidate:
    """Frozen high-value candidate. Same invariants as the Phase 29.2
    HuntingCandidate: no status/severity/score; no approval/execution/
    confirmation state; structured references only; deterministic ID."""
    candidate_id: str
    program_id: str
    capability: HighValueCapability
    target_reference: str
    evidence_references: Tuple[str, ...]
    reason: str
    required_authorization: str      # existing RequiredAuthorization VALUE
    authorization_details: Tuple[str, ...]
    execution_route: str             # existing-route terminology
    expected_request_count: Optional[int]
    invalidation_conditions: Tuple[str, ...]
    provenance_class: EvidenceProvenance   # SIMULATED_OFFLINE in Phase 30
    human_approval_required: bool = True   # structural constant

    @property
    def category(self) -> str:
        """For high-value candidates the capability IS the category
        (existing metrics/hunting code reads `.category`)."""
        return self.capability.value

    def to_dict(self) -> dict:
        return {
            "candidate_id": self.candidate_id,
            "program_id": self.program_id,
            "capability": self.capability.value,
            "target_reference": self.target_reference,
            "evidence_references": list(self.evidence_references),
            "reason": self.reason,
            "required_authorization": self.required_authorization,
            "authorization_details": list(self.authorization_details),
            "execution_route": self.execution_route,
            "expected_request_count": self.expected_request_count,
            "invalidation_conditions": list(self.invalidation_conditions),
            "provenance_class": self.provenance_class.value,
            "human_approval_required": self.human_approval_required,
        }


@dataclass(frozen=True)
class HighValuePlan:
    """Frozen aggregated plan over all Phase 30 capabilities."""
    schema_version: str
    program_id: str
    candidates: Tuple[HighValueCandidate, ...]

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "program_id": self.program_id,
            "candidates": [c.to_dict() for c in self.candidates],
        }


def hv_candidate_id(program_id: str, capability: HighValueCapability,
                    evidence_identity: str, target_reference: str) -> str:
    """Deterministic content digest (documented components, in order):
    "hv-v1"|program_id|capability|evidence_identity|target_reference →
    "hv-" + sha256(...)[:16]. No randomness/time."""
    canonical = "|".join([
        "hv-v1", program_id, capability.value, evidence_identity,
        target_reference,
    ])
    return "hv-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def plan_high_value_candidates(workflow,
                               introspection_artifact: Optional[dict] = None,
                               privilege_observations: Optional[list] = None,
                               ) -> HighValuePlan:
    """UNIFIED Phase 30.7 planner: aggregate deterministic candidates
    from ALL high-value capability engines:

    - 30.1 Mass Assignment/BOPLA (recorded body properties)
    - 30.2 Parameter Pollution + Business Logic (recorded URL/body anomalies)
    - 30.3 Race Condition opportunities (bounded; SIMULATED schedule)
    - 30.4 Privilege Escalation Differential (human-declared observations)
    - 30.5 Blind/OAST SSRF candidates (URL-shaped parameters)
    - 30.6 GraphQL Mutation candidates (human-supplied introspection)

    The planner NEVER executes. Provenance is SIMULATED_OFFLINE for
    Phase 30. Candidates are deduplicated by candidate_id and ordered
    deterministically (capability, target_reference, candidate_id).
    """
    from agent.workflow_orchestration import ResearchWorkflow
    from agent.mass_assignment_engine import plan_mass_assignment_candidates
    from agent.parameter_pollution_engine import (
        plan_parameter_pollution_candidates)
    from agent.race_condition_engine import plan_race_condition_candidates
    from agent.privilege_differential_engine import (
        plan_privilege_escalation_candidates)
    from agent.blind_ssrf_engine import plan_blind_ssrf_candidates
    from agent.graphql_mutation_engine import plan_graphql_mutation_candidates

    if not isinstance(workflow, ResearchWorkflow):
        raise ValueError(
            f"plan_high_value_candidates requires a ResearchWorkflow, got "
            f"{type(workflow).__name__}")

    candidates: List[HighValueCandidate] = []
    candidates.extend(plan_mass_assignment_candidates(workflow).candidates)
    candidates.extend(
        plan_parameter_pollution_candidates(workflow).candidates)
    candidates.extend(plan_race_condition_candidates(workflow).candidates)
    candidates.extend(plan_privilege_escalation_candidates(
        workflow, privilege_observations or []).candidates)
    candidates.extend(plan_blind_ssrf_candidates(workflow).candidates)
    candidates.extend(plan_graphql_mutation_candidates(
        workflow, introspection_artifact or {},
        evidence_ref="bootstrap_evidence").candidates)

    # Deterministic dedup + ordering across engines.
    seen = set()
    unique: List[HighValueCandidate] = []
    for c in candidates:
        if c.candidate_id not in seen:
            seen.add(c.candidate_id)
            unique.append(c)
    unique.sort(key=lambda c: (c.capability.value, c.target_reference,
                               c.candidate_id))
    return HighValuePlan(
        schema_version=HV_SCHEMA_VERSION,
        program_id=workflow.program_id,
        candidates=tuple(unique),
    )
