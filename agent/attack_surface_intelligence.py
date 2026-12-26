"""Phase 39 immutable offline graph, signals, hypotheses, and approval readiness.

Provenance-bound semantic surface (added by the Grand Integration Phase):
the legacy ``AttackSurfaceGraph`` deliberately reduces observations to a
derived bundle id, which drops scope/snapshot/observation identity.  The
``SemanticSurfaceGraph`` below is the canonical path that retains them, so
Phase 40 reasoning can answer "under which program, scope and snapshot was
this observed?".  The legacy API is unchanged and not weakened.
"""
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
from typing import Tuple
from agent.capability_aware_test_construction import Capability
from agent.capability_native_testcase_kernel import CapabilityNativeTestCase

@dataclass(frozen=True)
class SurfaceObservation:
    program_id:str; node_type:str; identity:str; evidence_reference:str; provenance_reference:str
@dataclass(frozen=True)
class SurfaceEdge:
    program_id:str; source:str; target:str; relation:str; evidence_reference:str; provenance_reference:str
@dataclass(frozen=True)
class AttackSurfaceGraph:
    program_id:str; nodes:Tuple[SurfaceObservation,...]; edges:Tuple[SurfaceEdge,...]
    def to_dict(self): return {"program_id":self.program_id,"nodes":[x.__dict__ for x in self.nodes],"edges":[x.__dict__ for x in self.edges]}
@dataclass(frozen=True)
class SecuritySignal:
    signal_id:str; program_id:str; capability:Capability; evidence_references:Tuple[str,...]; reason:str
@dataclass(frozen=True)
class ResearchHypothesis:
    hypothesis_id:str; program_id:str; capability:Capability; supporting_evidence:Tuple[str,...]; status:str="supported"
@dataclass(frozen=True)
class ApprovalReadiness:
    fingerprint:str; status:str; reasons:Tuple[str,...]

def build_graph(program_id:str, observations:Tuple[SurfaceObservation,...], edges:Tuple[SurfaceEdge,...]=())->AttackSurfaceGraph:
    if any(x.program_id!=program_id or not x.evidence_reference or not x.provenance_reference for x in observations+edges): raise ValueError("invalid or cross-program graph input")
    nodes=tuple(sorted({(x.node_type,x.identity):x for x in observations}.values(),key=lambda x:(x.node_type,x.identity)))
    es=tuple(sorted({(x.source,x.target,x.relation):x for x in edges}.values(),key=lambda x:(x.source,x.target,x.relation)))
    return AttackSurfaceGraph(program_id,nodes,es)
def derive_signals(graph:AttackSurfaceGraph)->Tuple[SecuritySignal,...]:
    signals=[]
    for n in graph.nodes:
        mapping={"callback_input":Capability.BLIND_SSRF,"graphql_mutation":Capability.GRAPHQL_MUTATION,"object_identifier":Capability.IDOR_BOLA,"structured_input":Capability.MASS_ASSIGNMENT}
        if n.node_type in mapping:
            cap=mapping[n.node_type]; raw=f"{graph.program_id}|{cap.value}|{n.evidence_reference}"
            signals.append(SecuritySignal("sig-"+sha256(raw.encode()).hexdigest()[:16],graph.program_id,cap,(n.evidence_reference,),f"trusted {n.node_type} observation"))
    return tuple(sorted(signals,key=lambda x:x.signal_id))
def hypotheses(signals:Tuple[SecuritySignal,...])->Tuple[ResearchHypothesis,...]:
    return tuple(ResearchHypothesis("hyp-"+x.signal_id[4:],x.program_id,x.capability,x.evidence_references) for x in signals)
def approval_readiness(test:CapabilityNativeTestCase, graph:AttackSurfaceGraph)->ApprovalReadiness:
    reasons=[]
    if test.program_id!=graph.program_id: reasons.append("program mismatch")
    if not test.semantic_references or not test.evidence_references: reasons.append("missing semantic or evidence reference")
    fp=sha256((test.testcase_id+"|"+"|".join(test.semantic_references)+"|"+"|".join(test.evidence_references)).encode()).hexdigest()
    return ApprovalReadiness(fp,"ready_for_approval" if not reasons else "blocked",tuple(reasons))


# ---------------------------------------------------------------------------
# Provenance-bound semantic surface (Grand Integration Phase)
# ---------------------------------------------------------------------------

SEMANTIC_SURFACE_SCHEMA_VERSION = "bbh-semantic-surface-v1"
SEMANTIC_SURFACE_POLICY_VERSION = "structural-fact-or-trusted-semantic-v1"


class SemanticStatus(str, Enum):
    """What the evidence class legitimately establishes about a node.

    STRUCTURAL_FACT  - retained evidence establishes structure only (e.g. a
      query parameter name was observed).  Never a security semantic.
    TRUSTED_SEMANTIC - established only by an admitted trusted semantic
      artifact (Phase 44 human fixture ingestion or verified Phase 31
      controlled external evidence).  This is the sole semantic authority.
    SEMANTIC_GAP     - the required semantic is not established; it becomes
      an evidence requirement and a research question, never an assertion.
    """

    STRUCTURAL_FACT = "structural_fact"
    TRUSTED_SEMANTIC = "trusted_semantic"
    SEMANTIC_GAP = "semantic_gap"


# Node types whose presence retained evidence can establish on its own, without
# any behavioural or documentation semantics.  A structural fact is never a
# security claim; it is an observed shape of the surface.
#
# ``parameter``              - a query key observed in a retained same-origin link
# ``request_representation`` - the observed representation of one controlled
#                              request/response (method, url, status) as retained
#                              in an admitted Phase 31 record.  This records what
#                              was observed, never how the server interpreted it;
#                              see agent/trusted_semantic_producers.py and the
#                              contract entry in
#                              agent/semantic_vocabulary_contract.py.
STRUCTURAL_FACT_TYPES = frozenset({"parameter", "request_representation",
                                   "application_surface",
                                   "application_endpoint_surface",
                                   "browser_application_surface"})

# The only evidence origins a trusted semantic node may carry.  Both are
# produced solely by agent.semantic_evidence_binding from an admitted
# TrustedSemanticArtifact, so any other origin (an AI statement, a raw scrape,
# a file name) is refused at node construction.
_TRUSTED_EVIDENCE_ORIGINS = frozenset({"recorded_evidence", "trusted_test_fixture"})


def _hex16(*parts: str) -> str:
    return sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class SemanticObservation:
    """One graph node carrying the provenance the legacy node drops.

    ``source_reference_id`` resolves the full reference (source result id and
    digest, source url digest, observation index and binding digest) through
    the canonical passive summary; scope/snapshot identity is carried directly
    so it cannot be lost when the node leaves the summary.

    ``semantic_anchor`` names the identity of the node a trusted semantic is
    *about*: a duplicate-binding semantic is anchored at exactly one parameter.
    Correlation matches nodes by ``node_type``, so without the anchor the first
    node of the required type by identity sort would be paired with the
    semantic regardless of which parameter it actually concerns (spec section
    11).  Empty means the node carries no subject anchor; a structural fact is
    an observed shape and never has one.
    """

    program_id: str
    scope_fingerprint: str
    snapshot_id: str
    node_type: str
    identity: str
    semantic_status: SemanticStatus
    evidence_class: str
    derivation_rule: str
    derivation_rule_version: str
    source_reference_id: str
    source_result_digest: str
    evidence_origin: str
    semantic_anchor: str = ""

    def __post_init__(self) -> None:
        if not all((self.program_id, self.scope_fingerprint, self.snapshot_id,
                    self.node_type, self.identity, self.source_reference_id,
                    self.source_result_digest, self.evidence_origin,
                    self.derivation_rule, self.derivation_rule_version)):
            raise ValueError("semantic observation requires complete identity")
        if self.semantic_status not in SemanticStatus:
            raise ValueError("unsupported semantic status")
        # An anchor must name another node; one that points at the node itself
        # carries no subject information and would pass a self-consistency
        # check vacuously.
        if self.semantic_anchor and self.semantic_anchor == self.identity:
            raise ValueError("a semantic anchor must not name the node itself: "
                             + self.semantic_anchor)
        if self.semantic_anchor and self.semantic_status is SemanticStatus.STRUCTURAL_FACT:
            # A structural fact is an observed shape, not a semantic about a
            # subject; an anchor on one would let shape masquerade as a
            # subject-bound claim.
            raise ValueError("a structural fact carries no semantic anchor: "
                             + self.node_type)
        if (self.semantic_status is SemanticStatus.STRUCTURAL_FACT
                and self.node_type not in STRUCTURAL_FACT_TYPES):
            raise ValueError("structural fact is not establishable for this node type: " + self.node_type)
        if self.semantic_status is SemanticStatus.TRUSTED_SEMANTIC:
            # A structural fact is an observed shape, never a trusted semantic;
            # promoting one would let text masquerade as admitted evidence.
            if self.node_type in STRUCTURAL_FACT_TYPES:
                raise ValueError("a structural fact cannot be promoted to a trusted semantic: "
                                 + self.node_type)
            # Only the admitted-artifact binding route may mint a trusted
            # semantic, whatever node type it carries.  An AI statement or an
            # unadmitted observation can never reach trusted status (spec 22).
            if self.evidence_class != "trusted_semantic_artifact":
                raise ValueError("trusted semantic requires an admitted trusted source")
            if self.evidence_origin not in _TRUSTED_EVIDENCE_ORIGINS:
                raise ValueError("trusted semantic carries an untrusted evidence origin: "
                                 + self.evidence_origin)

    @property
    def is_trusted_semantic(self) -> bool:
        return self.semantic_status is SemanticStatus.TRUSTED_SEMANTIC

    def to_dict(self) -> dict:
        return {
            "program_id": self.program_id,
            "scope_fingerprint": self.scope_fingerprint,
            "snapshot_id": self.snapshot_id,
            "node_type": self.node_type,
            "identity": self.identity,
            "semantic_status": self.semantic_status.value,
            "evidence_class": self.evidence_class,
            "derivation_rule": self.derivation_rule,
            "derivation_rule_version": self.derivation_rule_version,
            "source_reference_id": self.source_reference_id,
            "source_result_digest": self.source_result_digest,
            "evidence_origin": self.evidence_origin,
            "semantic_anchor": self.semantic_anchor,
        }


@dataclass(frozen=True)
class SemanticEvidenceGap:
    """A required security semantic that the evidence class cannot establish.

    This is a research question, never a vulnerability assertion.
    """

    gap_id: str
    program_id: str
    scope_fingerprint: str
    snapshot_id: str
    category: str
    required_semantic_type: str
    subject_id: str
    reason: str
    source_references: Tuple[str, ...]
    status: str = "not_established"

    def __post_init__(self) -> None:
        if not all((self.gap_id, self.program_id, self.scope_fingerprint,
                    self.snapshot_id, self.category, self.required_semantic_type,
                    self.subject_id, self.reason)):
            raise ValueError("semantic gap requires complete identity")
        if self.status != "not_established":
            raise ValueError("a semantic gap is never asserted as established")
        if not self.source_references or sorted(set(self.source_references)) != list(self.source_references):
            raise ValueError("canonical nonempty source references required")

    def to_dict(self) -> dict:
        return {
            "gap_id": self.gap_id, "program_id": self.program_id,
            "scope_fingerprint": self.scope_fingerprint, "snapshot_id": self.snapshot_id,
            "category": self.category, "required_semantic_type": self.required_semantic_type,
            "subject_id": self.subject_id, "reason": self.reason,
            "source_references": list(self.source_references), "status": self.status,
        }


@dataclass(frozen=True)
class SemanticSurfaceGraph:
    """Provenance-bound attack surface: structural facts, trusted semantics, gaps.

    Every node and gap shares one program, scope and snapshot; the constructor
    enforces that isolation, so a graph can never mix evidence authorities.
    """

    program_id: str
    scope_fingerprint: str
    snapshot_id: str
    observations: Tuple[SemanticObservation, ...] = ()
    gaps: Tuple[SemanticEvidenceGap, ...] = ()
    source_summary_id: str = ""

    def __post_init__(self) -> None:
        if not all((self.program_id, self.scope_fingerprint, self.snapshot_id, self.source_summary_id)):
            raise ValueError("semantic surface requires pinned program, scope, snapshot and source summary")
        for item in self.observations + self.gaps:
            if (item.program_id != self.program_id or item.scope_fingerprint != self.scope_fingerprint
                    or item.snapshot_id != self.snapshot_id):
                raise ValueError("cross-program, cross-scope or cross-snapshot semantic surface input refused")

    @property
    def surface_id(self) -> str:
        return "surf-" + _hex16(
            SEMANTIC_SURFACE_SCHEMA_VERSION, self.program_id, self.scope_fingerprint,
            self.snapshot_id, self.source_summary_id,
            *[o.identity for o in sorted(self.observations, key=lambda x: (x.node_type, x.identity))],
            *[g.gap_id for g in sorted(self.gaps, key=lambda x: (x.category, x.subject_id))],
        )

    @property
    def trusted_observations(self) -> Tuple[SemanticObservation, ...]:
        return tuple(o for o in self.observations if o.is_trusted_semantic)

    @property
    def structural_observations(self) -> Tuple[SemanticObservation, ...]:
        return tuple(o for o in self.observations
                     if o.semantic_status is SemanticStatus.STRUCTURAL_FACT)

    def to_dict(self) -> dict:
        return {
            "schema_version": SEMANTIC_SURFACE_SCHEMA_VERSION,
            "policy_version": SEMANTIC_SURFACE_POLICY_VERSION,
            "surface_id": self.surface_id,
            "program_id": self.program_id,
            "scope_fingerprint": self.scope_fingerprint,
            "snapshot_id": self.snapshot_id,
            "source_summary_id": self.source_summary_id,
            "observations": [o.to_dict() for o in sorted(
                self.observations, key=lambda x: (x.node_type, x.identity))],
            "gaps": [g.to_dict() for g in sorted(
                self.gaps, key=lambda x: (x.category, x.subject_id))],
            "authorization_implied": False,
            "boundary": "STOP",
        }


def build_semantic_graph(program_id: str, scope_fingerprint: str, snapshot_id: str,
                         observations: Tuple[SemanticObservation, ...],
                         gaps: Tuple[SemanticEvidenceGap, ...] = (),
                         source_summary_id: str = "") -> SemanticSurfaceGraph:
    """Validate and isolate a provenance-bound semantic surface.

    Unlike the legacy ``build_graph``, no last-wins dedup is applied: identity
    is content-derived and each node retains its own binding, so dedup cannot
    silently drop a provenance reference.
    """
    if any(o.program_id != program_id for o in observations) or \
       any(g.program_id != program_id for g in gaps):
        raise ValueError("cross-program semantic surface input refused")
    seen = set()
    for item in observations:
        if item.identity in seen:
            raise ValueError("duplicate semantic observation identity refused")
        seen.add(item.identity)
    return SemanticSurfaceGraph(program_id, scope_fingerprint, snapshot_id,
                                observations, gaps, source_summary_id)


def derive_semantic_signals(graph: SemanticSurfaceGraph) -> Tuple[SecuritySignal, ...]:
    """Signals come only from trusted semantics; structural facts are not signals.

    A structural fact (e.g. an observed parameter name) carries no security
    semantic and therefore cannot produce a capability signal.  This is the
    boundary between STRUCTURAL_FACT and TRUSTED_SEMANTIC.
    """
    signals = []
    for node in graph.trusted_observations:
        mapping = {"callback_input": Capability.BLIND_SSRF,
                   "graphql_mutation": Capability.GRAPHQL_MUTATION,
                   "object_identifier": Capability.IDOR_BOLA,
                   "structured_input": Capability.MASS_ASSIGNMENT}
        capability = mapping.get(node.node_type)
        if capability is None:
            continue
        raw = "|".join((graph.program_id, graph.scope_fingerprint, graph.snapshot_id,
                        capability.value, node.node_type, node.identity, node.source_reference_id))
        signals.append(SecuritySignal("sig-" + sha256(raw.encode("utf-8")).hexdigest()[:16],
                                      graph.program_id, capability,
                                      (node.source_reference_id,),
                                      "trusted " + node.node_type
                                      + " observation under pinned scope and snapshot"))
    return tuple(sorted(signals, key=lambda x: x.signal_id))
