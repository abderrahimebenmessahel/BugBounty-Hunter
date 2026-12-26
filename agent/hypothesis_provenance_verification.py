"""Spec section 12: verify a hypothesis' provenance instead of trusting its fields.

A ``ResearchHypothesis`` is a descriptive object produced by
:func:`hypotheses_from_semantic_correlations`.  Downstream planning consumes it,
so the claim it makes -- *these exact observations and these exact evidence
records support this capability* -- must be mechanically re-derivable rather
than asserted.  This module recomputes the claim from the objects that produced
it and refuses anything that does not reproduce exactly.

What is verified, and why each check is load-bearing:

* **Deterministic projection.**  The hypothesis identifier is a digest over the
  schema version, program, scope fingerprint and correlation id, so a
  hypothesis that cites no real correlation -- or cites one under a different
  scope or snapshot than the surface pins -- has no matching projection and is
  refused.  This binds a hypothesis to one scope and one snapshot even though
  the object carries no scope field of its own.
* **Exact citation set.**  The supporting evidence must equal the union of the
  correlation's evidence references and its node identities, re-derived here.
  A hypothesis that adds or drops one citation is refused: an added citation
  would claim support the correlation never established, a dropped one would
  hide which evidence is load-bearing.
* **Node authority.**  Every ``semantic:<identity>`` citation must resolve to a
  node on the pinned surface, and that node must be a trusted semantic or a
  closed structural allowance.  A citation of an unobserved or untrusted node is
  refused.
* **Evidence authority.**  Every bare evidence reference must be carried by a
  node on the surface; the surface's nodes are the only record of what evidence
  this scope and snapshot actually retained.
* **Capability consistency.**  The hypothesis' capability must be the
  correlation's capability, so a hypothesis can never be re-labelled onto a
  different attack class after the fact.
* **State ceiling.**  A hypothesis arrives at verification as ``supported``
  only; anything further along the state machine has already left the evidence
  boundary this module polices.

The module is read-only and fail-closed.  It never admits evidence, creates a
hypothesis, or authorises anything; an unverifiable hypothesis is reported, not
repaired.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import Tuple

from agent.attack_surface_intelligence import SemanticSurfaceGraph
from agent.research_intelligence_core import (
    PHASE40_SCHEMA_VERSION, HypothesisState, ResearchHypothesis,
    SemanticCorrelation, _STRUCTURAL_ALLOWANCE,
)

VERIFICATION_SCHEMA_VERSION = "bbh-hypothesis-provenance-verification-v1"

# A citation may name an admitted trusted semantic, or one of the closed
# structural allowances correlation itself accepts; anything else is a node the
# evidence class cannot establish and must not be cited as support.
_ALLOWED_CITATION_TYPES = frozenset(_STRUCTURAL_ALLOWANCE)


def _digest(*parts: str) -> str:
    return sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class HypothesisProvenanceVerification:
    """The outcome of re-deriving one hypothesis' claim, never a repair."""

    hypothesis_id: str
    verified: bool
    correlation_id: str
    program_id: str
    scope_fingerprint: str
    snapshot_id: str
    unresolved_semantic_identities: Tuple[str, ...] = ()
    unresolved_evidence_references: Tuple[str, ...] = ()
    untrusted_node_types: Tuple[str, ...] = ()
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "schema_version": VERIFICATION_SCHEMA_VERSION,
            "hypothesis_id": self.hypothesis_id,
            "verified": self.verified,
            "correlation_id": self.correlation_id,
            "program_id": self.program_id,
            "scope_fingerprint": self.scope_fingerprint,
            "snapshot_id": self.snapshot_id,
            "unresolved_semantic_identities": list(self.unresolved_semantic_identities),
            "unresolved_evidence_references": list(self.unresolved_evidence_references),
            "untrusted_node_types": list(self.untrusted_node_types),
            "reason": self.reason,
        }


def _expected_supports(correlation: SemanticCorrelation) -> Tuple[str, ...]:
    """The exact citation set the projection of ``correlation`` must carry."""
    return tuple(sorted(set(correlation.evidence_references
                            + tuple("semantic:" + i for i in correlation.node_identities))))


def _fail(hypothesis: ResearchHypothesis, correlation_id: str, graph: SemanticSurfaceGraph,
           semantic=(), evidence=(), untrusted=(), reason: str = "") -> HypothesisProvenanceVerification:
    return HypothesisProvenanceVerification(
        hypothesis_id=hypothesis.hypothesis_id, verified=False,
        correlation_id=correlation_id, program_id=graph.program_id,
        scope_fingerprint=graph.scope_fingerprint, snapshot_id=graph.snapshot_id,
        unresolved_semantic_identities=tuple(sorted(set(semantic))),
        unresolved_evidence_references=tuple(sorted(set(evidence))),
        untrusted_node_types=tuple(sorted(set(untrusted))), reason=reason)


def verify_hypothesis_provenance(hypothesis: ResearchHypothesis,
                                 graph: SemanticSurfaceGraph,
                                 correlations: Tuple[SemanticCorrelation, ...]
                                 ) -> HypothesisProvenanceVerification:
    """Re-derive ``hypothesis`` from the correlations that produced it.

    ``graph`` is the pinned surface the correlations were computed on; the
    caller supplies it because the hypothesis object carries no scope or
    snapshot field of its own.  Everything the hypothesis cites must be
    explained by that surface, otherwise the claim is unverifiable.
    """
    if hypothesis.program_id != graph.program_id:
        return _fail(hypothesis, "", graph,
                     reason="cross-program hypothesis is not verifiable on this surface")

    # 1. Deterministic projection: exactly one correlation must reproduce this
    #    hypothesis identifier under the surface's pinned scope and snapshot.
    matches = tuple(c for c in correlations
                    if "shyp-" + _digest(PHASE40_SCHEMA_VERSION, c.program_id,
                                         c.scope_fingerprint, c.correlation_id)
                    == hypothesis.hypothesis_id
                    and c.scope_fingerprint == graph.scope_fingerprint
                    and c.snapshot_id == graph.snapshot_id)
    if not matches:
        return _fail(hypothesis, "", graph,
                     reason="no correlation deterministically projects this hypothesis "
                            "under the pinned scope and snapshot")
    if len(matches) > 1:
        return _fail(hypothesis, "", graph,
                     reason="projection is ambiguous: more than one correlation "
                            "reproduces this hypothesis identifier")
    correlation = matches[0]

    # 2. Exact citation set: re-derive what the projection must cite.
    expected = _expected_supports(correlation)
    if tuple(sorted(set(hypothesis.supporting_evidence))) != expected:
        return _fail(hypothesis, correlation.correlation_id, graph,
                     reason="supporting evidence does not equal the correlation's "
                            "re-derived citation set")

    # 3./4. Every citation must be explained by a node on the pinned surface.
    node_by_identity = {n.identity: n for n in graph.observations}
    carried_references = {n.source_reference_id for n in graph.observations}
    unresolved_semantic, unresolved_evidence, untrusted = [], [], []
    for citation in hypothesis.supporting_evidence:
        if citation.startswith("semantic:"):
            identity = citation[len("semantic:"):]
            node = node_by_identity.get(identity)
            if node is None:
                unresolved_semantic.append(identity)
                continue
            trusted = node.is_trusted_semantic
            if not trusted and node.node_type not in _ALLOWED_CITATION_TYPES:
                untrusted.append(node.node_type)
        elif citation not in carried_references:
            unresolved_evidence.append(citation)
    if unresolved_semantic or unresolved_evidence or untrusted:
        return _fail(hypothesis, correlation.correlation_id, graph,
                     semantic=unresolved_semantic, evidence=unresolved_evidence,
                     untrusted=untrusted,
                     reason="citations are not explained by the pinned surface")

    # 5. Capability consistency: the hypothesis may not be re-labelled.
    if hypothesis.capability is not correlation.capability:
        return _fail(hypothesis, correlation.correlation_id, graph,
                     reason="hypothesis capability differs from its correlation's capability")

    # 6. State ceiling: verification polices the evidence boundary, not the
    #    states beyond it.
    if hypothesis.status != HypothesisState.SUPPORTED.value:
        return _fail(hypothesis, correlation.correlation_id, graph,
                     reason="a hypothesis beyond the supported state is outside this "
                            "verification boundary")

    return HypothesisProvenanceVerification(
        hypothesis_id=hypothesis.hypothesis_id, verified=True,
        correlation_id=correlation.correlation_id, program_id=graph.program_id,
        scope_fingerprint=graph.scope_fingerprint, snapshot_id=graph.snapshot_id,
        reason="every citation re-derives from one pinned-scope correlation")


def verify_hypotheses(hypotheses: Tuple[ResearchHypothesis, ...],
                      graph: SemanticSurfaceGraph,
                      correlations: Tuple[SemanticCorrelation, ...]
                      ) -> Tuple[HypothesisProvenanceVerification, ...]:
    """Verify a whole projection; unverifiable entries are reported, not dropped."""
    return tuple(verify_hypothesis_provenance(h, graph, correlations)
                 for h in sorted(hypotheses, key=lambda x: x.hypothesis_id))
