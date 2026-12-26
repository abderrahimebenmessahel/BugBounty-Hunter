"""Phase 40 deterministic, offline research-intelligence core.

This is deliberately a correlation and planning layer.  It only consumes
already-recorded graph observations and produces descriptive, non-executable
research objects.  It does not make requests, resolve names, mint authority,
or turn a hypothesis into a finding.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
from itertools import product
from typing import Tuple

from agent.attack_surface_intelligence import AttackSurfaceGraph, ResearchHypothesis, SurfaceObservation
from agent.capability_aware_test_construction import Capability
from agent.highvalue_planner import EvidenceProvenance, HighValueCandidate, HighValueCapability, hv_candidate_id


PHASE40_SCHEMA_VERSION = "bbh-research-intelligence-core-v1"


class EvidenceStrength(str, Enum):
    INSUFFICIENT = "insufficient"
    WEAK = "weak"
    CORRELATED = "correlated"
    SUPPORTED = "supported"
    DIRECT = "direct"


class HypothesisState(str, Enum):
    NEW = "new"
    SUPPORTED = "supported"
    READY_FOR_RESEARCH = "ready_for_research"
    TEST_READY = "test_ready"
    SUPPORTED_BY_TEST = "supported_by_test"
    NEEDS_MORE_EVIDENCE = "needs_more_evidence"
    REJECTED = "rejected"
    SUPERSEDED = "superseded"


class ResearchCost(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    BLOCKED = "blocked"


@dataclass(frozen=True)
class ResearchCorrelation:
    correlation_id: str
    program_id: str
    capability: Capability
    pattern: str
    node_identities: Tuple[str, ...]
    evidence_references: Tuple[str, ...]
    reason: str

    def to_dict(self) -> dict:
        return {"correlation_id": self.correlation_id, "program_id": self.program_id,
                "capability": self.capability.value, "pattern": self.pattern,
                "node_identities": list(self.node_identities),
                "evidence_references": list(self.evidence_references), "reason": self.reason}


@dataclass(frozen=True)
class ResearchOpportunity:
    """Read-only queue item; ``execution_authorized`` is intentionally fixed false."""
    opportunity_id: str
    program_id: str
    hypothesis_id: str
    candidate_binding: str | None
    capability: Capability
    evidence_strength: EvidenceStrength
    priority: Tuple[int, int, int, int]
    priority_explanation: Tuple[str, ...]
    research_cost: ResearchCost
    missing_requirements: Tuple[str, ...]
    next_best_action: str | None
    status: HypothesisState
    execution_authorized: bool = False

    def to_dict(self) -> dict:
        return {"opportunity_id": self.opportunity_id, "program_id": self.program_id,
                "hypothesis_id": self.hypothesis_id, "candidate_binding": self.candidate_binding,
                "capability": self.capability.value, "evidence_strength": self.evidence_strength.value,
                "priority": list(self.priority), "priority_explanation": list(self.priority_explanation),
                "research_cost": self.research_cost.value, "missing_requirements": list(self.missing_requirements),
                "next_best_action": self.next_best_action, "status": self.status.value,
                "execution_authorized": False}


# These patterns are relationships between typed, trusted graph observations,
# not request templates or payload recipes.
PATTERN_LIBRARY = (
    ("object_principal_differential", Capability.IDOR_BOLA,
     ("object_identifier", "principal_pair", "resource_relationship")),
    ("privilege_differential", Capability.PRIVILEGE_DIFFERENTIAL,
     ("principal_pair", "resource_relationship", "authorization_context")),
    ("mutation_field_semantics", Capability.MASS_ASSIGNMENT,
     ("mutation_input", "field_semantics", "baseline_behavior")),
    ("duplicate_parameter", Capability.PARAMETER_POLLUTION,
     ("parameter", "duplicate_parameter_semantics", "request_representation")),
    ("workflow_authorization", Capability.BUSINESS_LOGIC,
     ("workflow_state", "state_transition", "authorization_context", "baseline_behavior")),
    ("bounded_race", Capability.RACE_CONDITION,
     ("state_transition", "race_configuration", "race_budget")),
    ("server_side_fetch", Capability.BLIND_SSRF,
     ("callback_input", "server_side_fetch_semantics", "callback_identity")),
    ("graphql_mutation", Capability.GRAPHQL_MUTATION,
     ("graphql_schema_context", "graphql_mutation", "graphql_input_definition")),
    # The schema-document pattern: an OpenAPI/Swagger document the application
    # itself served under an authorized credential.  It is a single-node pattern
    # because the document is the whole evidence parcel; the endpoints it lists
    # feed the IDOR/BOLA patterns rather than firing a correlation here.
    ("openapi_schema", Capability.API_SCHEMA,
     ("openapi_schema_document",)),
    # The authenticated read of one program-documented endpoint under the
    # operator's own credential.  Single-node like the schema pattern: the
    # observation is the whole evidence parcel.  It establishes what one
    # endpoint does for the caller, which is the substrate the IDOR/BOLA
    # patterns reason about when a resource identifier is later observed to
    # select caller-scoped content.
    ("authenticated_resource_authorization", Capability.IDOR_BOLA,
     ("endpoint_authorization_shape",)),
)


def _digest(*parts: str) -> str:
    return sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


def _nodes_for_types(graph: AttackSurfaceGraph, required: Tuple[str, ...]) -> Tuple[SurfaceObservation, ...] | None:
    selected = []
    for node_type in required:
        matches = sorted((n for n in graph.nodes if n.node_type == node_type), key=lambda n: n.identity)
        if not matches:
            return None
        selected.append(matches[0])
    return tuple(selected)


def correlate(graph: AttackSurfaceGraph) -> Tuple[ResearchCorrelation, ...]:
    """Return only complete evidence-bound pattern correlations in stable order."""
    correlations = []
    for name, capability, required in PATTERN_LIBRARY:
        nodes = _nodes_for_types(graph, required)
        if nodes is None:
            continue
        identities = tuple(n.identity for n in nodes)
        evidence = tuple(sorted({n.evidence_reference for n in nodes}))
        if not evidence:
            continue
        identifier = "corr-" + _digest(PHASE40_SCHEMA_VERSION, graph.program_id, capability.value, name, *identities, *evidence)
        correlations.append(ResearchCorrelation(identifier, graph.program_id, capability, name,
                                                 identities, evidence,
                                                 "all required trusted graph observations are present"))
    return tuple(sorted(correlations, key=lambda item: (item.capability.value, item.correlation_id)))


def hypotheses_from_correlations(correlations: Tuple[ResearchCorrelation, ...]) -> Tuple[ResearchHypothesis, ...]:
    """A correlation becomes a supported research hypothesis, never a finding."""
    result = []
    for item in correlations:
        identifier = "hyp-" + _digest(PHASE40_SCHEMA_VERSION, item.program_id, item.correlation_id)
        result.append(ResearchHypothesis(identifier, item.program_id, item.capability,
                                         item.evidence_references, HypothesisState.SUPPORTED.value))
    return tuple(sorted(result, key=lambda item: item.hypothesis_id))


_ALLOWED_TRANSITIONS = {
    HypothesisState.NEW: {HypothesisState.SUPPORTED, HypothesisState.REJECTED},
    HypothesisState.SUPPORTED: {HypothesisState.READY_FOR_RESEARCH, HypothesisState.NEEDS_MORE_EVIDENCE,
                                HypothesisState.REJECTED, HypothesisState.SUPERSEDED},
    HypothesisState.READY_FOR_RESEARCH: {HypothesisState.TEST_READY, HypothesisState.NEEDS_MORE_EVIDENCE,
                                         HypothesisState.REJECTED, HypothesisState.SUPERSEDED},
    HypothesisState.TEST_READY: {HypothesisState.SUPPORTED_BY_TEST, HypothesisState.NEEDS_MORE_EVIDENCE,
                                 HypothesisState.REJECTED, HypothesisState.SUPERSEDED},
    HypothesisState.NEEDS_MORE_EVIDENCE: {HypothesisState.READY_FOR_RESEARCH, HypothesisState.SUPERSEDED},
    HypothesisState.SUPPORTED_BY_TEST: set(), HypothesisState.REJECTED: set(), HypothesisState.SUPERSEDED: set(),
}


def transition_hypothesis(hypothesis: ResearchHypothesis, next_state: HypothesisState) -> ResearchHypothesis:
    current = HypothesisState(hypothesis.status)
    if next_state not in _ALLOWED_TRANSITIONS[current]:
        raise ValueError("invalid hypothesis lifecycle transition")
    return ResearchHypothesis(hypothesis.hypothesis_id, hypothesis.program_id, hypothesis.capability,
                              hypothesis.supporting_evidence, next_state.value)


def candidate_from_hypothesis(hypothesis: ResearchHypothesis, target_reference: str) -> HighValueCandidate | None:
    """Create a potential high-value candidate only for capabilities the legacy DTO represents."""
    mapping = {
        Capability.MASS_ASSIGNMENT: HighValueCapability.MASS_ASSIGNMENT,
        Capability.BOPLA: HighValueCapability.BOPLA,
        Capability.PARAMETER_POLLUTION: HighValueCapability.PARAMETER_POLLUTION,
        Capability.BUSINESS_LOGIC: HighValueCapability.BUSINESS_LOGIC,
        Capability.RACE_CONDITION: HighValueCapability.RACE_CONDITION,
        Capability.PRIVILEGE_DIFFERENTIAL: HighValueCapability.PRIVILEGE_ESCALATION,
        Capability.BLIND_SSRF: HighValueCapability.BLIND_SSRF,
        Capability.GRAPHQL_MUTATION: HighValueCapability.GRAPHQL_MUTATION,
    }
    high_capability = mapping.get(hypothesis.capability)
    if high_capability is None or not target_reference or not hypothesis.supporting_evidence:
        return None
    evidence_identity = ",".join(sorted(hypothesis.supporting_evidence))
    candidate_id = hv_candidate_id(hypothesis.program_id, high_capability, evidence_identity, target_reference)
    return HighValueCandidate(candidate_id, hypothesis.program_id, high_capability, target_reference,
                              tuple(sorted(hypothesis.supporting_evidence)),
                              "evidence-bound Phase 40 research hypothesis", "human_approval_required",
                              ("no authority is created by research intelligence",),
                              "existing_phase31_route_requires_separate_authorization", None,
                              ("source evidence invalidates", "scope changes", "semantic artifact invalidates"),
                              EvidenceProvenance.SIMULATED_OFFLINE)


def _strength(hypothesis: ResearchHypothesis) -> EvidenceStrength:
    return EvidenceStrength.SUPPORTED if len(set(hypothesis.supporting_evidence)) >= 3 else EvidenceStrength.CORRELATED


def _next_action(missing: Tuple[str, ...]) -> str | None:
    return "acquire trusted " + missing[0] if missing else None


def build_opportunities(hypotheses: Tuple[ResearchHypothesis, ...],
                        missing_requirements: Tuple[str, ...] = (),
                        candidate_bindings: Tuple[Tuple[str, str], ...] = ()) -> Tuple[ResearchOpportunity, ...]:
    """Explainable, finite queue.  Requirements are references supplied by Phase 35, never inferred."""
    bindings = dict(candidate_bindings)
    items = []
    gaps = tuple(sorted(set(missing_requirements)))
    for hypothesis in hypotheses:
        strength = _strength(hypothesis)
        cost = ResearchCost.BLOCKED if gaps else ResearchCost.LOW
        priority = (0 if strength is EvidenceStrength.SUPPORTED else 1, len(gaps), 0 if bindings.get(hypothesis.hypothesis_id) else 1,
                    len(hypothesis.supporting_evidence) * -1)
        identifier = "opp-" + _digest(PHASE40_SCHEMA_VERSION, hypothesis.program_id, hypothesis.hypothesis_id, *gaps)
        state = HypothesisState.NEEDS_MORE_EVIDENCE if gaps else HypothesisState.READY_FOR_RESEARCH
        items.append(ResearchOpportunity(identifier, hypothesis.program_id, hypothesis.hypothesis_id,
                        bindings.get(hypothesis.hypothesis_id), hypothesis.capability, strength, priority,
                        ("evidence_strength=" + strength.value, "missing_requirements=" + str(len(gaps)),
                         "candidate_binding=" + ("present" if bindings.get(hypothesis.hypothesis_id) else "not_representable")),
                        cost, gaps, _next_action(gaps), state))
    return tuple(sorted(items, key=lambda item: (item.priority, item.capability.value, item.hypothesis_id)))


# ---------------------------------------------------------------------------
# Provenance-bound reasoning over the semantic surface (Grand Integration Phase)
# ---------------------------------------------------------------------------

# A pattern fires only when every required node is either a trusted semantic,
# or a node type that retained evidence can legitimately establish as a
# structural fact.  A hypothesis never becomes valid merely because a pattern
# matched: the structural allowance is closed and every node carries the
# program/scope/snapshot/source-result identity of the evidence behind it.
#
# ``parameter``              - an observed query key (presence only)
# ``request_representation`` - the observed representation of one controlled
#                              request/response.  Observed representation is
#                              explicitly NOT observed server behaviour, so the
#                              duplicate_parameter pattern still requires
#                              duplicate_parameter_semantics from an authorized
#                              operation (spec section 11).
_STRUCTURAL_ALLOWANCE = frozenset({
    "parameter", "request_representation", "application_surface",
    "application_endpoint_surface", "browser_application_surface",
})


@dataclass(frozen=True)
class SemanticCorrelation:
    """A pattern correlation whose every node is traceable to exact evidence."""

    correlation_id: str
    program_id: str
    scope_fingerprint: str
    snapshot_id: str
    capability: Capability
    pattern: str
    node_identities: Tuple[str, ...]
    evidence_references: Tuple[str, ...]
    node_provenance: Tuple[Tuple[str, str, str], ...]
    reason: str

    def to_dict(self) -> dict:
        return {"correlation_id": self.correlation_id, "program_id": self.program_id,
                "scope_fingerprint": self.scope_fingerprint, "snapshot_id": self.snapshot_id,
                "capability": self.capability.value, "pattern": self.pattern,
                "node_identities": list(self.node_identities),
                "evidence_references": list(self.evidence_references),
                "node_provenance": [list(item) for item in self.node_provenance],
                "reason": self.reason}


def _semantic_nodes_for_types(graph, required: Tuple[str, ...]):
    """Select one provenance-bound node per required type, or None if absent.

    ``graph`` is a ``SemanticSurfaceGraph``; node types are matched by the
    exact strings ``PATTERN_LIBRARY`` declares.

    Selection is *anchored*, not merely type-matched.  A node that carries a
    ``semantic_anchor`` names the exact node it concerns; pairing it with a
    different node of the required type -- which a plain type match plus
    identity sort does whenever the subject is not the first node of its type
    -- correlates a semantic about one parameter with another (spec section
    11).  Anchored slots are therefore resolved to the node they name, and a
    combination no anchor set can satisfy yields no selection at all: no
    correlation rather than a wrong one.
    """
    constrained, slot_of = [], {}
    for slot, node_type in enumerate(required):
        matches = sorted((n for n in graph.observations if n.node_type == node_type),
                         key=lambda n: n.identity)
        if not matches:
            return None
        for node in matches:
            slot_of[node.identity] = slot
        constrained.append(matches)

    # A candidate whose anchor names a node no required type supplies can never
    # be part of a consistent combination; if every candidate of a type is such
    # an orphan the pattern cannot be satisfied on this surface at all.
    resolvable = set(slot_of)
    for matches in constrained:
        orphans = [n for n in matches
                   if n.semantic_anchor and n.semantic_anchor not in resolvable]
        if orphans and len(orphans) == len(matches):
            return None

    first = tuple(matches[0] for matches in constrained)
    anchor_types = [slot for slot, matches in enumerate(constrained)
                    if any(n.semantic_anchor for n in matches)]
    for combo in _anchored_combinations(constrained, anchor_types, slot_of, first):
        identities = frozenset(n.identity for n in combo)
        if all(not n.semantic_anchor or n.semantic_anchor in identities for n in combo):
            return combo
    return None


def _anchored_combinations(constrained, anchor_types, slot_of, first):
    """Visit anchored slot assignments in identity order; unanchored slots fixed.

    ``itertools.product`` over the anchored pools alone keeps the search
    bounded: an unanchored node carries no subject and cannot make or break
    anchor consistency, so it contributes only its identity-first candidate.
    A slot already claimed by one anchor target is not offered to another, so
    two anchored nodes demanding the same slot reject the combination instead
    of silently sharing it.
    """
    if not anchor_types:
        yield first
        return
    pools = [constrained[slot] for slot in anchor_types]
    for selection in product(*pools):
        combo = list(first)
        taken = set()
        viable = True
        for node in selection:
            slot = slot_of.get(node.semantic_anchor)
            if slot is None or slot in taken:
                viable = False
                break
            taken.add(slot)
            combo[slot] = next(n for n in constrained[slot]
                               if n.identity == node.semantic_anchor)
        if viable:
            yield tuple(combo)


def correlate_semantic(graph) -> Tuple[SemanticCorrelation, ...]:
    """Correlate trusted semantics on the provenance-bound surface.

    Differs from :func:`correlate` in three ways: every node must be a trusted
    semantic or a closed structural allowance; scope and snapshot identity are
    carried on the correlation; and per-node provenance is retained so a
    downstream hypothesis can answer *which exact evidence supported it*.
    """
    correlations = []
    for name, capability, required in PATTERN_LIBRARY:
        nodes = _semantic_nodes_for_types(graph, required)
        if nodes is None:
            continue
        if any((n.semantic_status.value != "trusted_semantic"
                and n.node_type not in _STRUCTURAL_ALLOWANCE) for n in nodes):
            continue
        if any((n.scope_fingerprint != graph.scope_fingerprint
                or n.snapshot_id != graph.snapshot_id) for n in nodes):
            continue
        identities = tuple(n.identity for n in nodes)
        evidence = tuple(sorted({n.source_reference_id for n in nodes}))
        if not evidence:
            continue
        provenance = tuple((n.identity, n.source_reference_id, n.source_result_digest) for n in nodes)
        identifier = "scorr-" + _digest(PHASE40_SCHEMA_VERSION, graph.program_id,
                                        graph.scope_fingerprint, graph.snapshot_id,
                                        capability.value, name, *identities, *evidence)
        correlations.append(SemanticCorrelation(
            identifier, graph.program_id, graph.scope_fingerprint, graph.snapshot_id,
            capability, name, identities, evidence, provenance,
            "all required trusted graph observations are present under one pinned scope and snapshot"))
    return tuple(sorted(correlations, key=lambda item: (item.capability.value, item.correlation_id)))


def hypotheses_from_semantic_correlations(
        correlations: Tuple[SemanticCorrelation, ...]) -> Tuple[ResearchHypothesis, ...]:
    """A semantic correlation becomes a traceable research hypothesis, never a finding.

    ``supporting_evidence`` carries the node identities and evidence references
    jointly, so the hypothesis answers *which semantic observations caused it*
    as well as *which exact evidence backed those observations*.
    """
    result = []
    for item in correlations:
        supports = tuple(sorted(set(item.evidence_references
                                    + tuple("semantic:" + i for i in item.node_identities))))
        identifier = "shyp-" + _digest(PHASE40_SCHEMA_VERSION, item.program_id,
                                       item.scope_fingerprint, item.correlation_id)
        result.append(ResearchHypothesis(identifier, item.program_id, item.capability,
                                         supports, HypothesisState.SUPPORTED.value))
    return tuple(sorted(result, key=lambda item: item.hypothesis_id))


def missing_semantic_requirements(graph, correlations: Tuple[SemanticCorrelation, ...]
                                  ) -> Tuple[str, ...]:
    """Gap ids for patterns that are partially, but not fully, satisfied.

    A pattern with no node present on the surface is not a lead and yields no
    requirement.  A pattern with some nodes present whose remaining required
    types are gapped yields those gap ids, so its hypothesis stays in
    ``needs_more_evidence`` instead of being asserted.  Gap ids are
    content-addressed requirement references, never collection instructions.
    """
    gap_by_type = {}
    for gap in graph.gaps:
        gap_by_type.setdefault(gap.required_semantic_type, []).append(gap.gap_id)
    present_types = {o.node_type for o in graph.observations}
    missing = []
    for _name, _capability, required in PATTERN_LIBRARY:
        present = [t for t in required if t in present_types]
        absent = [t for t in required if t not in present_types]
        if present and absent:
            for node_type in absent:
                missing.extend(gap_by_type.get(node_type, ()))
    return tuple(sorted(set(missing)))
