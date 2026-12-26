"""Phase 41 deterministic, offline research-decision and campaign planning.

Plans are immutable inspection artifacts.  They coordinate existing research
opportunities and missing requirements but never acquire evidence, approve,
authorize, or execute anything.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import Enum
from typing import Tuple

from agent.capability_aware_test_construction import Capability
from agent.research_intelligence_core import (
    EvidenceStrength, ResearchCost, ResearchOpportunity,
    build_opportunities, correlate_semantic,
    hypotheses_from_semantic_correlations, missing_semantic_requirements,
)

SCHEMA_VERSION = "bbh-research-campaign-v1"

class DecisionState(str, Enum):
    BLOCKED = "blocked"
    READY_FOR_RESEARCH = "ready_for_research"
    RESEARCH_PLANNED = "research_planned"
    WAITING_FOR_EVIDENCE = "waiting_for_evidence"
    SUPERSEDED = "superseded"
    INVALIDATED = "invalidated"

class ActionClass(str, Enum):
    ACQUIRE_EVIDENCE = "acquire_evidence"
    RESOLVE_SEMANTIC_REQUIREMENT = "resolve_semantic_requirement"
    REASSESS_OPPORTUNITY = "reassess_opportunity"
    STOP_BLOCKED = "stop_blocked"

@dataclass(frozen=True)
class RequirementGraphNode:
    node_id: str
    program_id: str
    kind: str
    source_identity: str

@dataclass(frozen=True)
class RequirementGraphEdge:
    edge_id: str
    program_id: str
    source_node_id: str
    destination_node_id: str
    relation: str

@dataclass(frozen=True)
class ResearchRequirementGraph:
    program_id: str
    nodes: Tuple[RequirementGraphNode, ...]
    edges: Tuple[RequirementGraphEdge, ...]
    fingerprint: str

@dataclass(frozen=True)
class ResearchDecision:
    decision_id: str
    program_id: str
    opportunity_id: str
    candidate_binding: str | None
    capability: Capability
    hypothesis_id: str
    supporting_evidence_ids: Tuple[str, ...]
    semantic_references: Tuple[str, ...]
    blockers: Tuple[str, ...]
    evidence_strength: EvidenceStrength
    research_cost: ResearchCost
    expected_information_gain: int
    priority: Tuple[int, int, int, int]
    reason: Tuple[str, ...]
    fingerprint: str
    state: DecisionState
    execution_authorized: bool = False

    def to_dict(self) -> dict:
        return {"decision_id": self.decision_id, "program_id": self.program_id, "opportunity_id": self.opportunity_id,
                "candidate_binding": self.candidate_binding, "capability": self.capability.value, "hypothesis_id": self.hypothesis_id,
                "supporting_evidence_ids": list(self.supporting_evidence_ids), "semantic_references": list(self.semantic_references),
                "blockers": list(self.blockers), "evidence_strength": self.evidence_strength.value, "research_cost": self.research_cost.value,
                "expected_information_gain": self.expected_information_gain, "priority": list(self.priority), "reason": list(self.reason),
                "fingerprint": self.fingerprint, "state": self.state.value, "execution_authorized": False}

@dataclass(frozen=True)
class NextBestResearchAction:
    action_id: str
    program_id: str
    action_class: ActionClass
    requirement_id: str | None
    affected_opportunity_ids: Tuple[str, ...]
    information_gain: int
    reason: Tuple[str, ...]
    execution_authorized: bool = False

@dataclass(frozen=True)
class ResearchTrack:
    track_id: str
    program_id: str
    capability: Capability
    opportunity_ids: Tuple[str, ...]
    shared_requirements: Tuple[str, ...]
    state: DecisionState
    estimated_cost: ResearchCost

@dataclass(frozen=True)
class ResearchCampaignPlan:
    plan_id: str
    program_id: str
    fingerprint: str
    graph: ResearchRequirementGraph
    decisions: Tuple[ResearchDecision, ...]
    tracks: Tuple[ResearchTrack, ...]
    actions: Tuple[NextBestResearchAction, ...]
    stopping_conditions: Tuple[str, ...]
    execution_authorized: bool = False

    def to_dict(self) -> dict:
        return {"plan_id": self.plan_id, "program_id": self.program_id, "fingerprint": self.fingerprint,
                "decisions": [item.to_dict() for item in self.decisions],
                "actions": [item.__dict__ | {"action_class": item.action_class.value, "execution_authorized": False} for item in self.actions],
                "stopping_conditions": list(self.stopping_conditions), "execution_authorized": False}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)

def _fp(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]

def build_requirement_graph(program_id: str, opportunities: Tuple[ResearchOpportunity, ...]) -> ResearchRequirementGraph:
    if not program_id or any(item.program_id != program_id for item in opportunities):
        raise ValueError("cross-program or missing program opportunity")
    nodes, edges = {}, {}
    for item in opportunities:
        source = "opp:" + item.opportunity_id
        nodes[source] = RequirementGraphNode(source, program_id, "opportunity", item.opportunity_id)
        for requirement in item.missing_requirements:
            if not requirement:
                raise ValueError("malformed requirement")
            target = "req:" + requirement
            nodes[target] = RequirementGraphNode(target, program_id, "requirement", requirement)
            edge_id = "edge-" + _fp(program_id, source, target, "requires")
            edges[edge_id] = RequirementGraphEdge(edge_id, program_id, source, target, "requires")
    ordered_nodes = tuple(sorted(nodes.values(), key=lambda x: x.node_id))
    ordered_edges = tuple(sorted(edges.values(), key=lambda x: x.edge_id))
    fingerprint = _fp(SCHEMA_VERSION, program_id, *(x.node_id for x in ordered_nodes), *(x.edge_id for x in ordered_edges))
    return ResearchRequirementGraph(program_id, ordered_nodes, ordered_edges, fingerprint)

def decision_for(opportunity: ResearchOpportunity, evidence_ids: Tuple[str, ...] = (), semantic_references: Tuple[str, ...] = ()) -> ResearchDecision:
    evidence = tuple(sorted(set(evidence_ids)))
    semantics = tuple(sorted(set(semantic_references)))
    blockers = tuple(sorted(set(opportunity.missing_requirements)))
    gain = min(100, len(evidence) * 10 + len(blockers) * 15 + (20 if opportunity.candidate_binding else 0))
    state = DecisionState.WAITING_FOR_EVIDENCE if blockers else DecisionState.READY_FOR_RESEARCH
    fingerprint = _fp(SCHEMA_VERSION, opportunity.program_id, opportunity.opportunity_id, opportunity.capability.value,
                      *(evidence + semantics + blockers))
    return ResearchDecision("dec-" + fingerprint, opportunity.program_id, opportunity.opportunity_id,
        opportunity.candidate_binding, opportunity.capability, opportunity.hypothesis_id, evidence, semantics, blockers,
        opportunity.evidence_strength, opportunity.research_cost, gain, opportunity.priority,
        ("evidence=" + str(len(evidence)), "blockers=" + str(len(blockers)), "gain=" + str(gain)), fingerprint, state)

def next_actions(graph: ResearchRequirementGraph, decisions: Tuple[ResearchDecision, ...]) -> Tuple[NextBestResearchAction, ...]:
    if any(item.program_id != graph.program_id for item in decisions):
        raise ValueError("decision graph program mismatch")
    affected = {}
    for decision in decisions:
        for requirement in decision.blockers:
            affected.setdefault(requirement, []).append(decision.opportunity_id)
    actions = []
    for requirement, opportunities in affected.items():
        ids = tuple(sorted(set(opportunities)))
        gain = min(100, len(ids) * 25)
        action_id = "act-" + _fp(SCHEMA_VERSION, graph.program_id, requirement, *ids)
        action_class = ActionClass.RESOLVE_SEMANTIC_REQUIREMENT if "semantic" in requirement else ActionClass.ACQUIRE_EVIDENCE
        actions.append(NextBestResearchAction(action_id, graph.program_id, action_class, requirement, ids, gain,
                       ("unlocks_opportunities=" + str(len(ids)), "requirement=" + requirement)))
    if not actions:
        return (NextBestResearchAction("act-" + _fp(SCHEMA_VERSION, graph.program_id, "reassess"), graph.program_id,
                ActionClass.REASSESS_OPPORTUNITY, None, tuple(sorted(x.opportunity_id for x in decisions)), 0,
                ("no unresolved requirement",)),)
    return tuple(sorted(actions, key=lambda x: (-x.information_gain, x.requirement_id or "", x.action_id)))

def build_campaign(program_id: str, opportunities: Tuple[ResearchOpportunity, ...],
                   evidence_by_hypothesis: Tuple[Tuple[str, Tuple[str, ...]], ...] = (),
                   semantics_by_hypothesis: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()) -> ResearchCampaignPlan:
    graph = build_requirement_graph(program_id, opportunities)
    evidence, semantics = dict(evidence_by_hypothesis), dict(semantics_by_hypothesis)
    decisions = tuple(sorted((decision_for(x, tuple(evidence.get(x.hypothesis_id, ())), tuple(semantics.get(x.hypothesis_id, ()))) for x in opportunities), key=lambda x: (x.priority, x.decision_id)))
    tracks = tuple(ResearchTrack("trk-" + _fp(program_id, x.capability.value, x.opportunity_id), program_id, x.capability,
                  (x.opportunity_id,), x.blockers, x.state, x.research_cost) for x in decisions)
    actions = next_actions(graph, decisions)
    fingerprint = _fp(SCHEMA_VERSION, program_id, graph.fingerprint, *(x.fingerprint for x in decisions), *(x.action_id for x in actions))
    return ResearchCampaignPlan("plan-" + fingerprint, program_id, fingerprint, graph, decisions, tracks, actions,
                                ("missing trusted evidence", "approval/authorization not created", "execution_authorized=false"))


def derive_campaign_from_surface(*, program_id: str, surface) -> ResearchCampaignPlan:
    """Compose an already-derived provenance-bound semantic surface into a plan.

    Pure composition of the existing chain -- no second correlation, hypothesis
    or planning engine is involved::

        surface -> correlate_semantic -> hypotheses_from_semantic_correlations
               -> missing_semantic_requirements -> build_opportunities
               -> build_campaign

    A surface with no complete correlation yields a plan whose opportunities are
    empty and whose single next action is ``reassess_opportunity``; that is the
    honest result and is never padded.
    """
    correlations = correlate_semantic(surface)
    hypotheses = hypotheses_from_semantic_correlations(correlations)
    gaps = missing_semantic_requirements(surface, correlations)
    opportunities = build_opportunities(hypotheses, missing_requirements=gaps)
    return build_campaign(program_id, opportunities)
