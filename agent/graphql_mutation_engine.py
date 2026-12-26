"""Phase 30.6: Controlled GraphQL Mutation Capability (ARCHITECTURE).

STRUCTURALLY SEPARATE from GraphQL introspection (agent/
graphql_introspection.py): introspection result is knowledge/discovery
ONLY. This module analyzes mutation CANDIDATES from an ALREADY-COLLECTED
introspection artifact when a human supplies one, and represents the
mutation-test path — but:

- mutation candidates are NOT authorization evidence;
- a mutation candidate is NOT a confirmation;
- a SIMULATED mutation response is NOT live evidence;
- mutation execution requires: human-registered AuthorizedTestInput
  (graphql-mutation category) + human per-TC approval + authorization +
  scope validation + bounded execution — the EXISTING gates;
- NO mutation is generated, sent, or executed in Phase 30 (offline
  deterministic fixtures only).

No arbitrary mutation generation: the analysis derives mutation
candidate metadata (field name, argument names, mutation type) from the
human-supplied introspection artifact deterministically; test values
would come only from human-registered inputs at conversion time.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from agent.highvalue_planner import (
    EvidenceProvenance, HighValueCapability, HighValueCandidate,
    HighValuePlan, hv_candidate_id)

__all__ = [
    "GQL_MUTATION_SCHEMA_VERSION",
    "GraphQLMutationError",
    "MutationCandidateInfo",
    "analyze_mutation_candidates",
    "plan_graphql_mutation_candidates",
]

GQL_MUTATION_SCHEMA_VERSION = "bbh-gql-mutation-v1"

_MAX_MUTATIONS = 50
_MAX_DEPTH = 4

# Mutation fields whose names suggest authorization/ownership/state
# sensitivity (structural, name-based — NOT confirmation).
_SENSITIVE_MUTATION_TOKENS = (
    "delete", "remove", "update", "create", "role", "admin", "permission",
    "user", "account", "owner", "transfer", "password", "email", "balance",
    "payment", "approve", "verify",
)


class GraphQLMutationError(ValueError):
    """Fail-closed GraphQL-mutation derivation rejection."""


@dataclass(frozen=True)
class MutationCandidateInfo:
    """One mutation field derived from a human-supplied introspection
    artifact (metadata only — never executable content)."""
    field_name: str
    argument_names: Tuple[str, ...]
    sensitive: bool
    reason_category: str

    def to_dict(self) -> dict:
        return {
            "field_name": self.field_name,
            "argument_names": list(self.argument_names),
            "sensitive": self.sensitive,
            "reason_category": self.reason_category,
        }


def _mutation_fields_from_introspection(artifact: dict) -> List[dict]:
    """Deterministically extract mutation fields from a
    human-supplied introspection JSON artifact (schema key shape:
    {"data": {"__schema": {"mutationType": {"fields": [...]}}}} — the
    standard introspection shape). Malformed artifacts contribute
    nothing."""
    try:
        fields = (artifact.get("data", {}).get("__schema", {})
                  .get("mutationType", {}).get("fields", []))
    except AttributeError:
        return []
    if not isinstance(fields, list):
        return []
    return fields


def analyze_mutation_candidates(artifact: dict) -> Tuple[MutationCandidateInfo, ...]:
    """Deterministic mutation-candidate metadata extraction."""
    out: List[MutationCandidateInfo] = []
    for field in _mutation_fields_from_introspection(artifact)[:_MAX_MUTATIONS]:
        if not isinstance(field, dict):
            continue
        name = field.get("name")
        if not isinstance(name, str) or not name:
            continue
        args: List[str] = []
        for arg in field.get("args", []) or []:
            if isinstance(arg, dict) and isinstance(arg.get("name"), str):
                args.append(arg["name"])
        low = name.lower()
        sensitive = any(t in low for t in _SENSITIVE_MUTATION_TOKENS)
        category = ("sensitive_mutation" if sensitive
                    else "mutation_available")
        out.append(MutationCandidateInfo(
            field_name=name, argument_names=tuple(args),
            sensitive=sensitive, reason_category=category,
        ))
        if len(out) >= _MAX_MUTATIONS:
            break
    return tuple(out)


def plan_graphql_mutation_candidates(workflow, artifact: dict,
                                     evidence_ref: str,
                                     ) -> HighValuePlan:
    """Derive GraphQL-mutation candidates from a HUMAN-SUPPLIED
    introspection artifact. The artifact is decision-support metadata:
    it NEVER authorizes anything and NEVER constitutes evidence of a
    vulnerability. Candidates require the existing human approval +
    authorized-input mechanisms for any execution; provenance is
    SIMULATED_OFFLINE in Phase 30."""
    from agent.workflow_orchestration import ResearchWorkflow
    if not isinstance(workflow, ResearchWorkflow):
        raise GraphQLMutationError(
            f"plan_graphql_mutation_candidates requires a ResearchWorkflow,"
            f" got {type(workflow).__name__}")
    if not isinstance(artifact, dict):
        raise GraphQLMutationError(
            "introspection artifact must be a dict (human-supplied)")

    candidates: List[HighValueCandidate] = []
    for info in analyze_mutation_candidates(artifact):
        if not info.sensitive:
            continue
        candidates.append(HighValueCandidate(
            candidate_id=hv_candidate_id(
                workflow.program_id, HighValueCapability.GRAPHQL_MUTATION,
                f"mutation:{info.field_name}", evidence_ref),
            program_id=workflow.program_id,
            capability=HighValueCapability.GRAPHQL_MUTATION,
            target_reference=f"graphql_mutation:{info.field_name}",
            evidence_references=(f"introspection:{evidence_ref}",),
            reason=(
                f"sensitive mutation field {info.field_name!r} present in "
                f"the human-supplied introspection artifact (arguments: "
                f"{', '.join(info.argument_names) if info.argument_names else 'none'}). "
                "Introspection is schema knowledge ONLY — it is NOT "
                "authorization evidence and a mutation candidate is NOT a "
                "vulnerability confirmation"),
            required_authorization="authorized_test_input",
            authorization_details=(
                "mutation execution requires a human-registered "
                "graphql-mutation AuthorizedTestInput, explicit human "
                "per-TC approval, authorization, scope validation, and "
                "bounded execution through the existing gates",),
            execution_route="graphql_mutation_authorized_input",
            expected_request_count=None,  # not determinable offline
            invalidation_conditions=(
                "invalid while no human-registered graphql-mutation "
                "AuthorizedTestInput exists",
                "introspection results can never be treated as "
                "authorization evidence",
                "a mutation candidate can never be treated as a "
                "confirmation; POTENTIAL/NEEDS_MORE_EVIDENCE ceiling",
                "simulated responses can never be treated as live "
                "evidence",
            ),
            provenance_class=EvidenceProvenance.SIMULATED_OFFLINE,
        ))

    candidates.sort(key=lambda c: (c.target_reference, c.candidate_id))
    return HighValuePlan(
        schema_version=GQL_MUTATION_SCHEMA_VERSION,
        program_id=workflow.program_id,
        candidates=tuple(candidates),
    )
