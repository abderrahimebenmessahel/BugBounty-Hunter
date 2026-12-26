"""Evidence-backed vulnerability chain analysis.

A candidate chain is a *hypothesis about a path*, not a finding.  This module
represents the relevant objects as a typed graph with provenance, constructs
candidate chains transition by transition, states each transition's
preconditions and evidence, identifies missing links and contradictions,
deduplicates equivalent chains, and scores candidates with explainable
factors.

Every rule here is deterministic: no model decides a chain, a score or an
impact, and a model reading may only annotate.
"""

from __future__ import annotations

import dataclasses
import hashlib
from enum import Enum
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

CHAIN_SCHEMA_VERSION = "bbh-vuln-chain-v1"


class NodeType(str, Enum):
    ASSET = "authorized_asset"
    COMPONENT = "application_component"
    ENTRY_POINT = "entry_point"
    TRUST_BOUNDARY = "trust_boundary"
    IDENTITY = "identity_context"
    DATA_OBJECT = "data_object"
    HYPOTHESIS = "vulnerability_hypothesis"
    EVIDENCE = "evidence_artifact"
    PRECONDITION = "preconditions"
    IMPACT = "security_impact"
    VALIDATION_STEP = "validation_step"
    OPERATOR_APPROVAL = "operator_approval"
    OBSERVED = "confirmed_observation"


class EdgeType(str, Enum):
    DEPENDS_ON = "depends_on"
    REACHES = "reaches"
    READS = "reads"
    WRITES = "writes"
    TRUSTS = "trusts"
    AUTHENTICATES_AS = "authenticates_as"
    ELEVATES_TO = "elevates_privilege_to"
    DISCLOSES = "discloses"
    ENABLES = "enables"
    CONTRADICTS = "contradicts"
    SUPPORTS = "supports"
    REQUIRES_VALIDATION = "requires_validation"
    # The discovery layer's distinct-principal rule emits this shape (two
    # executed observations of the same capability on the same asset under
    # two DIFFERENT authorizations).  Omitting it from the vocabulary made
    # every such edge "not a permitted edge type" -- the one shape the live
    # campaign's differential capabilities actually produce could never be
    # validated, let alone supported.
    PRINCIPAL_DIFFERENTIAL = "principal_differential"


#: What each node type may connect to, and how.  A relationship outside this
#: table is refused rather than invented.
_PERMITTED_EDGES: Dict[str, Tuple[str, ...]] = {
    NodeType.HYPOTHESIS.value: (EdgeType.DEPENDS_ON.value,
                                EdgeType.ENABLES.value,
                                EdgeType.REQUIRES_VALIDATION.value,
                                EdgeType.SUPPORTS.value,
                                EdgeType.CONTRADICTS.value,
                                EdgeType.PRINCIPAL_DIFFERENTIAL.value),
    NodeType.ASSET.value: (EdgeType.REACHES.value, EdgeType.TRUSTS.value),
    NodeType.COMPONENT.value: (EdgeType.READS.value, EdgeType.WRITES.value,
                               EdgeType.REACHES.value),
    NodeType.ENTRY_POINT.value: (EdgeType.REACHES.value,
                                 EdgeType.AUTHENTICATES_AS.value),
    NodeType.TRUST_BOUNDARY.value: (EdgeType.ELEVATES_TO.value,
                                    EdgeType.TRUSTS.value),
    NodeType.IDENTITY.value: (EdgeType.AUTHENTICATES_AS.value,
                              EdgeType.ELEVATES_TO.value),
    NodeType.DATA_OBJECT.value: (EdgeType.DISCLOSES.value, EdgeType.READS.value),
    NodeType.PRECONDITION.value: (EdgeType.DEPENDS_ON.value,),
    NodeType.IMPACT.value: tuple(),          # an impact has no outgoing edges
    NodeType.VALIDATION_STEP.value: (EdgeType.REQUIRES_VALIDATION.value,),
    NodeType.OPERATOR_APPROVAL.value: tuple(),
    NodeType.EVIDENCE.value: (EdgeType.SUPPORTS.value,
                              EdgeType.CONTRADICTS.value),
    NodeType.OBSERVED.value: (EdgeType.SUPPORTS.value,),
}

#: The scoring factors, with their weights and how each is read.  The total
#: is a ranking aid, never a verdict: a high score never upgrades a chain
#: from hypothesis to finding.
SCORING_WEIGHTS: Dict[str, float] = {
    "evidence_strength": 3.0,
    "unsupported_assumptions": -2.0,
    "prerequisite_count": -0.25,
    "impact": 2.0,
    "demonstrated_reachability": 3.0,
    "validation_cost": -0.5,
    "offline_reproducibility": 1.0,
    "scope_relevance": 1.5,
}


class ChainError(ValueError):
    """The graph or the chain cannot be built as asked."""


@dataclasses.dataclass(frozen=True)
class Node:
    node_id: str
    node_type: str
    label: str
    provenance: str
    confidence: str = "hypothesis"      # hypothesis | observed | approved
    evidence_refs: Tuple[str, ...] = ()
    epoch: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {"schema_version": CHAIN_SCHEMA_VERSION,
                "node_id": self.node_id, "node_type": self.node_type,
                "label": self.label, "provenance": self.provenance,
                "confidence": self.confidence,
                "evidence_refs": list(self.evidence_refs),
                "epoch": self.epoch}


@dataclasses.dataclass(frozen=True)
class Edge:
    source: str
    target: str
    edge_type: str
    evidence_refs: Tuple[str, ...] = ()
    precondition: str = ""
    demonstrated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {"source": self.source, "target": self.target,
                "edge_type": self.edge_type,
                "evidence_refs": list(self.evidence_refs),
                "precondition": self.precondition,
                "demonstrated": self.demonstrated}


@dataclasses.dataclass(frozen=True)
class ChainGraph:
    """A typed graph of the relevant objects for one campaign."""

    campaign_id: str
    nodes: Tuple[Node, ...] = ()
    edges: Tuple[Edge, ...] = ()

    def node(self, node_id: str) -> Optional[Node]:
        for node in self.nodes:
            if node.node_id == node_id:
                return node
        return None

    def add_node(self, node: Node) -> None:
        if self.node(node.node_id) is not None:
            raise ChainError("duplicate node %s" % node.node_id)
        if node.node_type not in {t.value for t in NodeType}:
            raise ChainError("unknown node type %r" % node.node_type)
        object.__setattr__(self, "nodes", self.nodes + (node,))

    def add_edge(self, edge: Edge) -> None:
        if self.node(edge.source) is None or self.node(edge.target) is None:
            raise ChainError("an edge must connect existing nodes")
        permitted = _PERMITTED_EDGES.get(self.node(edge.source).node_type,
                                         ())
        if edge.edge_type not in permitted:
            raise ChainError(
                "a %s node may not have a %s edge (permitted: %s)"
                % (self.node(edge.source).node_type, edge.edge_type,
                   ", ".join(permitted) or "none"))
        object.__setattr__(self, "edges", self.edges + (edge,))

    def to_dict(self) -> Dict[str, Any]:
        return {"schema_version": CHAIN_SCHEMA_VERSION,
                "campaign_id": self.campaign_id,
                "nodes": [n.to_dict() for n in self.nodes],
                "edges": [e.to_dict() for e in self.edges]}


def make_node_id(campaign_id: str, kind: str, label: str) -> str:
    digest = hashlib.sha256(
        "|".join((campaign_id, kind, label)).encode("utf-8")).hexdigest()[:12]
    return "%s-%s-%s" % (kind, digest, _slug(label))


def _slug(value: str) -> str:
    cleaned = "".join(ch if ch.isalnum() else "-" for ch in str(value))
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "-")
    return cleaned.strip("-").lower()[:32] or "node"


# ---------------------------------------------------------------------------
# Candidate chains
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ChainTransition:
    """One hop: what it needs, what proves it, whether it is demonstrated."""

    source: str
    target: str
    edge_type: str
    precondition: str
    evidence_refs: Tuple[str, ...] = ()
    demonstrated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {"source": self.source, "target": self.target,
                "edge_type": self.edge_type,
                "precondition": self.precondition,
                "evidence_refs": list(self.evidence_refs),
                "demonstrated": self.demonstrated}


@dataclasses.dataclass(frozen=True)
class CandidateChain:
    """A path through the graph, with its uncertainty made explicit."""

    chain_id: str
    campaign_id: str
    title: str
    transitions: Tuple[ChainTransition, ...]
    impact: str
    conditions: Tuple[str, ...]           # the start conditions
    missing_links: Tuple[str, ...] = ()
    contradictions: Tuple[str, ...] = ()
    scope_blockers: Tuple[str, ...] = ()
    approval_required: bool = False
    # Hypothesis by default; a composed chain whose every transition is
    # demonstrated by retained evidence may carry status="demonstrated".
    status: str = "hypothesis"

    def to_dict(self) -> Dict[str, Any]:
        return {"schema_version": CHAIN_SCHEMA_VERSION,
                "chain_id": self.chain_id, "campaign_id": self.campaign_id,
                "title": self.title,
                "transitions": [t.to_dict() for t in self.transitions],
                "impact": self.impact, "conditions": list(self.conditions),
                "missing_links": list(self.missing_links),
                "contradictions": list(self.contradictions),
                "scope_blockers": list(self.scope_blockers),
                "approval_required": self.approval_required,
                "hops": len(self.transitions),
                "status": self.status}


def build_candidate_chain(*, graph: ChainGraph, chain_id: str, title: str,
                          transitions: Sequence[ChainTransition],
                          impact: str, conditions: Sequence[str],
                          contradictions: Sequence[str] = (),
                          scope_blockers: Sequence[str] = (),
                          approval_required: bool = False) -> CandidateChain:
    """Build a chain, refusing any transition the graph cannot support."""
    missing: List[str] = []
    for transition in transitions:
        source = graph.node(transition.source)
        target = graph.node(transition.target)
        if source is None or target is None:
            missing.append("unknown node in transition %s→%s"
                           % (transition.source, transition.target))
            continue
        permitted = _PERMITTED_EDGES.get(source.node_type, ())
        if transition.edge_type not in permitted:
            missing.append("a %s node may not %s a %s node"
                           % (source.node_type, transition.edge_type,
                              target.node_type))
        if not transition.evidence_refs and not transition.demonstrated:
            missing.append("transition %s→%s has no evidence and is not "
                           "demonstrated" % (transition.source,
                                             transition.target))
    return CandidateChain(
        chain_id=chain_id, campaign_id=graph.campaign_id, title=title,
        transitions=tuple(transitions), impact=impact,
        conditions=tuple(conditions),
        missing_links=tuple(missing),
        contradictions=tuple(contradictions),
        scope_blockers=tuple(scope_blockers),
        approval_required=approval_required)


# ---------------------------------------------------------------------------
# Deduplication and scoring
# ---------------------------------------------------------------------------


def chain_signature(chain: CandidateChain) -> str:
    """An order-independent signature: the same hops are the same chain."""
    hops = tuple(sorted((t.source, t.edge_type, t.target)
                        for t in chain.transitions))
    payload = repr(hops)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def deduplicate(chains: Sequence[CandidateChain]
                ) -> Tuple[CandidateChain, ...]:
    """Keep one chain per distinct hop set, preserving the original link."""
    seen: Dict[str, str] = {}
    out: List[CandidateChain] = []
    for chain in chains:
        signature = chain_signature(chain)
        if signature in seen:
            continue
        seen[signature] = chain.chain_id
        out.append(chain)
    return tuple(out)


def score_chain(chain: CandidateChain, *, graph: Optional[ChainGraph] = None,
                evidence_strength: float = 0.0,
                impact_weight: float = 0.0,
                offline_reproducible: bool = False,
                validation_cost: float = 0.0,
                scope_relevant: bool = True,
                unsupported_assumptions: Optional[int] = None
                ) -> Dict[str, Any]:
    """Explainable scoring: every factor, its value and its weight.

    The total is a ranking aid.  A chain remains a hypothesis regardless of
    its score, and the score is never the sole basis for prioritization.
    """
    demonstrated = sum(1 for t in chain.transitions if t.demonstrated)
    total_transitions = len(chain.transitions) or 1
    factors = {
        "evidence_strength": evidence_strength,
        "unsupported_assumptions": float(
            unsupported_assumptions if unsupported_assumptions is not None
            else len(chain.missing_links)),
        "prerequisite_count": float(len(chain.transitions)),
        "impact": impact_weight,
        "demonstrated_reachability": demonstrated / total_transitions,
        "validation_cost": validation_cost,
        "offline_reproducibility": 1.0 if offline_reproducible else 0.0,
        "scope_relevance": 1.0 if scope_relevant else 0.0,
    }
    total = sum(factors[name] * SCORING_WEIGHTS[name] for name in factors)
    return {
        "chain_id": chain.chain_id,
        "total": round(total, 3),
        "factors": {name: round(value, 3) for name, value in factors.items()},
        "weights": dict(SCORING_WEIGHTS),
        "explanation": (
            "evidence %+.2f, demonstrated reachability %.2f, impact %+.2f, "
            "scope relevance %.2f, minus unsupported assumptions %d, "
            "prerequisites %d, validation cost %.2f"
            % (evidence_strength, demonstrated / total_transitions,
               impact_weight, 1.0 if scope_relevant else 0.0,
               factors["unsupported_assumptions"],
               len(chain.transitions), validation_cost)),
        "status": chain.status,
    }


def rank_chains(chains: Sequence[CandidateChain], **kwargs) -> List[Dict[str, Any]]:
    """Rank by score, keeping the explanation beside every candidate."""
    scored = [score_chain(chain, **kwargs) for chain in chains]
    scored.sort(key=lambda row: row["total"], reverse=True)
    return scored
