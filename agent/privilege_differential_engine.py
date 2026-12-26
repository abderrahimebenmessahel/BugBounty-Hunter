"""Phase 30.4: Privilege Escalation Differential Engine.

Extends the EXISTING differential architecture (auth_differential.py:
PrincipalRef / ResourceRef / DifferentialDimensions / DifferentialRole /
DifferentialObservation) toward privilege-escalation differential
analysis. This module REUSES those frozen types — it does not create a
second differential system.

CORE SEMANTIC (preserved exactly): "response differs" is EVIDENCE, not
proof. A difference observation is classified deterministically into
existing DifferentialObservationClass-style categories and NEVER yields
a confirmation. Privilege escalation is NOT in any CONFIRMABLE set.

No fabricated identities: principals come from human-declared synthetic
roles (offline tests) or the existing HumanSuppliedCredentialSource
boundary (future live missions). No credential values in any artifact.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Tuple

from agent.auth_differential import (
    AuthenticationState, AuthorizationOutcome, DifferentialObservation,
    DifferentialRole)
from agent.highvalue_planner import (
    EvidenceProvenance, HighValueCapability, HighValueCandidate,
    HighValuePlan, hv_candidate_id)

__all__ = [
    "PRIVDIFF_SCHEMA_VERSION",
    "PrivilegeDifferentialError",
    "PrivilegeEscalationObservation",
    "classify_privilege_observation",
    "plan_privilege_escalation_candidates",
]

PRIVDIFF_SCHEMA_VERSION = "bbh-privdiff-v1"


class PrivilegeDifferentialError(ValueError):
    """Fail-closed privilege-differential rejection."""


@dataclass(frozen=True)
class PrivilegeEscalationObservation:
    """Deterministic classification of ONE privilege differential pair.

    A difference is evidence, not proof. The class is derived from the
    EXISTING AuthorizationOutcome pair semantics."""
    observation_id: str
    low_role: str              # DifferentialRole value
    high_role: str
    low_outcome: str           # AuthorizationOutcome value
    high_outcome: str
    classification: str        # expected_difference | unexpected_similarity | ambiguous
    reason: str

    def to_dict(self) -> dict:
        return {
            "observation_id": self.observation_id,
            "low_role": self.low_role,
            "high_role": self.high_role,
            "low_outcome": self.low_outcome,
            "high_outcome": self.high_outcome,
            "classification": self.classification,
            "reason": self.reason,
        }


def classify_privilege_observation(
    baseline_role: DifferentialRole, variant_role: DifferentialRole,
    baseline_outcome: AuthorizationOutcome,
    variant_outcome: AuthorizationOutcome,
    evidence_reference: str,
) -> PrivilegeEscalationObservation:
    """Deterministically classify a baseline-vs-variant differential pair
    (reusing the EXISTING BASELINE/VARIANT role semantics).

    - expected_difference: baseline DENIED, variant ALLOWED → normal RBAC
      for a higher-privilege variant.
    - unexpected_similarity: baseline ALLOWED where the variant's
      higher-privilege view also ALLOWED → POTENTIAL privilege-escalation
      EVIDENCE (never a confirmation).
    - ambiguous: anything else → NEEDS_MORE_EVIDENCE semantics."""
    observation_id = hv_candidate_id(
        "privdiff", HighValueCapability.PRIVILEGE_ESCALATION,
        f"{baseline_role.value}:{variant_role.value}:"
        f"{baseline_outcome.value}:{variant_outcome.value}",
        evidence_reference)
    if (baseline_outcome == AuthorizationOutcome.DENY
            and variant_outcome == AuthorizationOutcome.ALLOW):
        classification = "expected_difference"
        reason = ("baseline principal DENIED where higher-privilege "
                  "variant ALLOWED — expected RBAC behavior")
    elif (baseline_outcome == AuthorizationOutcome.ALLOW
          and variant_outcome == AuthorizationOutcome.ALLOW):
        classification = "unexpected_similarity"
        reason = ("baseline principal ALLOWED identically to the "
                  "higher-privilege variant — POTENTIAL "
                  "privilege-escalation evidence; a difference/evidence "
                  "is NOT a confirmed vulnerability and requires human "
                  "review")
    else:
        classification = "ambiguous"
        reason = ("ambiguous outcome pair (partial/unknown); "
                  "NEEDS_MORE_EVIDENCE semantics")
    return PrivilegeEscalationObservation(
        observation_id=observation_id,
        low_role=baseline_role.value, high_role=variant_role.value,
        low_outcome=baseline_outcome.value,
        high_outcome=variant_outcome.value,
        classification=classification, reason=reason,
    )


def plan_privilege_escalation_candidates(
    workflow, observations: List[PrivilegeEscalationObservation],
) -> HighValuePlan:
    """Derive privilege-escalation candidates from human-declared
    differential observations (synthetic principals offline).

    The observations are supplied by the operator/analysis layer — the
    engine NEVER fabricates identities, credentials, or outcomes. Only
    unexpected_similarity observations become candidates."""
    from agent.workflow_orchestration import ResearchWorkflow
    if not isinstance(workflow, ResearchWorkflow):
        raise PrivilegeDifferentialError(
            f"plan_privilege_escalation_candidates requires a "
            f"ResearchWorkflow, got {type(workflow).__name__}")
    if not observations:
        return HighValuePlan(
            schema_version=PRIVDIFF_SCHEMA_VERSION,
            program_id=workflow.program_id, candidates=())
    for obs in observations:
        if not isinstance(obs, PrivilegeEscalationObservation):
            raise PrivilegeDifferentialError(
                f"observations must be PrivilegeEscalationObservation, got "
                f"{type(obs).__name__}")

    candidates: List[HighValueCandidate] = []
    for obs in observations:
        if obs.classification != "unexpected_similarity":
            continue
        candidates.append(HighValueCandidate(
            candidate_id=hv_candidate_id(
                workflow.program_id,
                HighValueCapability.PRIVILEGE_ESCALATION,
                obs.observation_id, f"privdiff:{obs.low_role}:{obs.high_role}"),
            program_id=workflow.program_id,
            capability=HighValueCapability.PRIVILEGE_ESCALATION,
            target_reference=f"privdiff:{obs.low_role}->{obs.high_role}",
            evidence_references=(f"privdiff:{obs.observation_id}",),
            reason=(
                f"privilege-escalation differential observation: "
                f"{obs.reason}. Response difference is EVIDENCE, not a "
                "confirmed authorization vulnerability"),
            required_authorization="test_accounts_pair",
            authorization_details=(
                "requires the EXISTING differential surface (two "
                "human-declared synthetic principals offline / "
                "HumanSuppliedCredentialSource in a live mission); "
                "credentials never enter artifacts",),
            execution_route="differential_dispatch",
            expected_request_count=2,
            invalidation_conditions=(
                "invalid if the differential observation is no longer "
                "supported by recorded evidence",
                "invalid while the existing differential authorization "
                "(ScopeDerivedTargetAuthorization) is not explicitly "
                "enabled by the human",
                "a response difference alone can never confirm a "
                "vulnerability; POTENTIAL/NEEDS_MORE_EVIDENCE ceiling",
            ),
            provenance_class=EvidenceProvenance.SIMULATED_OFFLINE,
        ))

    candidates.sort(key=lambda c: (c.target_reference, c.candidate_id))
    return HighValuePlan(
        schema_version=PRIVDIFF_SCHEMA_VERSION,
        program_id=workflow.program_id,
        candidates=tuple(candidates),
    )
