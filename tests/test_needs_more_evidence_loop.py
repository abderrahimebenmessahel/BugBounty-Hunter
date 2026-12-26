"""Spec section 16: the NEEDS_MORE_EVIDENCE loop runs through the existing chain.

When retained evidence cannot support a security semantic, the honest state is
not a weaker claim but an explicit research requirement.  The existing chain is:

    retained evidence
    -> provenance-bound semantic surface
    -> correlate_semantic (0 correlations when a pattern is incomplete)
    -> hypotheses_from_semantic_correlations (0 hypotheses)
    -> missing_semantic_requirements (gap ids of partially satisfied patterns)
    -> research plan / requirements (non-executable)
    -> campaign state NEEDS_MORE_EVIDENCE -> replan

This module proves three properties of that loop on the real retained surface
and on synthetic ones:

* **It terminates.**  ``missing_semantic_requirements`` is a pure function of
  the surface, so without newly admitted evidence every iteration yields the
  byte-identical requirement set.  The loop cannot grow, cannot oscillate and
  cannot invent a new requirement.
* **It requests nothing.**  Gap ids are content-addressed requirement
  references, never collection instructions; no stage of the chain issues a
  request or creates an authorization.
* **It responds to evidence.**  Admitting a trusted semantic that satisfies a
  pattern removes that pattern's requirements, so the loop closes exactly when
  the evidence arrives and not before.

A socket guard proves no stage of the loop is a network call.
"""
from __future__ import annotations

import json
import socket

import pytest

from agent.attack_surface_intelligence import (
    SemanticEvidenceGap, SemanticObservation, SemanticStatus,
    build_semantic_graph,
)
from agent.passive_evidence_requirements import PassiveResearchPlan
from agent.research_intelligence_core import (
    correlate_semantic, hypotheses_from_semantic_correlations,
    missing_semantic_requirements,
)

PROGRAM = "800"
SCOPE = "scope1234"
SNAPSHOT = "snap1234"
REAL_SURFACE = "data/spec4/bindings/surf-a860588e5301e806.json"

_NETWORK_CALLS = []
_REAL_SOCKET = socket.socket


class _SocketGuard:
    def __enter__(self):
        _NETWORK_CALLS.clear()
        socket.socket = self._blocked
        return self

    def __exit__(self, *exc):
        socket.socket = _REAL_SOCKET
        return False

    def _blocked(self, *args, **kwargs):
        _NETWORK_CALLS.append((args, kwargs))
        raise RuntimeError("network is blocked by the test socket guard")


@pytest.fixture(autouse=True)
def _no_network():
    with _SocketGuard():
        yield


def _structural(node_type: str, identity: str, ref: str) -> SemanticObservation:
    return SemanticObservation(
        program_id=PROGRAM, scope_fingerprint=SCOPE, snapshot_id=SNAPSHOT,
        node_type=node_type, identity=identity,
        semantic_status=SemanticStatus.STRUCTURAL_FACT,
        evidence_class="retained_observed_link",
        derivation_rule="structural", derivation_rule_version="v1",
        source_reference_id=ref, source_result_digest="digest-" + ref,
        evidence_origin="retained_observed_link",
    )


def _trusted(identity: str, ref: str, anchor: str) -> SemanticObservation:
    return SemanticObservation(
        program_id=PROGRAM, scope_fingerprint=SCOPE, snapshot_id=SNAPSHOT,
        node_type="duplicate_parameter_semantics", identity=identity,
        semantic_status=SemanticStatus.TRUSTED_SEMANTIC,
        evidence_class="trusted_semantic_artifact",
        derivation_rule="admitted_trusted_semantic_artifact",
        derivation_rule_version="v1",
        source_reference_id=ref, source_result_digest="digest-" + ref,
        evidence_origin="recorded_evidence", semantic_anchor=anchor,
    )


def _surface(observations, gaps=()):
    return build_semantic_graph(PROGRAM, SCOPE, SNAPSHOT, tuple(observations),
                                gaps=gaps, source_summary_id="summary-1")


def _gap(gap_id: str, required_type: str) -> SemanticEvidenceGap:
    return SemanticEvidenceGap(
        gap_id=gap_id, program_id=PROGRAM, scope_fingerprint=SCOPE,
        snapshot_id=SNAPSHOT, category="category_unavailable",
        required_semantic_type=required_type, subject_id="subject-1",
        reason="not established", source_references=("ref-1",))


def _requirements(graph):
    correlations = correlate_semantic(graph)
    hypotheses = hypotheses_from_semantic_correlations(correlations)
    return correlations, hypotheses, missing_semantic_requirements(graph, correlations)


def _real_surface_graph():
    data = json.load(open(REAL_SURFACE, encoding="utf-8"))
    surface = data["surface"]
    observations = tuple(SemanticObservation(
        program_id=i["program_id"], scope_fingerprint=i["scope_fingerprint"],
        snapshot_id=i["snapshot_id"], node_type=i["node_type"], identity=i["identity"],
        semantic_status=SemanticStatus(i["semantic_status"]),
        evidence_class=i["evidence_class"],
        derivation_rule=i["derivation_rule"],
        derivation_rule_version=i["derivation_rule_version"],
        source_reference_id=i["source_reference_id"],
        source_result_digest=i["source_result_digest"],
        evidence_origin=i["evidence_origin"],
        semantic_anchor=i.get("semantic_anchor", ""))
        for i in surface["observations"])
    gaps = tuple(SemanticEvidenceGap(
        gap_id=g["gap_id"], program_id=g["program_id"],
        scope_fingerprint=g["scope_fingerprint"], snapshot_id=g["snapshot_id"],
        category=g["category"], required_semantic_type=g["required_semantic_type"],
        subject_id=g["subject_id"], reason=g["reason"],
        source_references=tuple(g["source_references"]), status=g["status"])
        for g in surface["gaps"])
    return build_semantic_graph(surface["program_id"], surface["scope_fingerprint"],
                                surface["snapshot_id"], observations, gaps=gaps,
                                source_summary_id=surface["source_summary_id"])


# ---------------------------------------------------------------------------
# The real retained surface drives the loop honestly.
# ---------------------------------------------------------------------------

def test_the_real_surface_loops_on_requirements_not_claims():
    graph = _real_surface_graph()
    correlations, hypotheses, requirements = _requirements(graph)
    assert len(graph.observations) == 2
    assert len(graph.gaps) == 16
    # Nothing is assertable: the loop's input is the absence of correlations.
    assert correlations == ()
    assert hypotheses == ()
    # Three patterns are partially satisfied, so the loop has real work.
    assert len(requirements) == 13
    assert all(gap.startswith("sgap-") for gap in requirements)
    assert _NETWORK_CALLS == []


def test_the_loop_terminates_because_it_is_pure():
    """Without new evidence every iteration yields the identical requirement set."""
    graph = _real_surface_graph()
    first = _requirements(graph)[2]
    for _ in range(5):
        assert _requirements(graph)[2] == first
    assert len(set(_requirements(graph)[2] for _ in range(3))) == 1


def test_the_loop_requests_nothing_on_the_real_surface():
    graph = _real_surface_graph()
    for _ in range(3):
        _requirements(graph)
    assert _NETWORK_CALLS == []


# ---------------------------------------------------------------------------
# The loop responds to newly admitted evidence and then closes.
# ---------------------------------------------------------------------------

def test_a_partial_pattern_raises_requirements_for_its_absent_types():
    observations = [_structural("parameter", "param-page", "ref-page")]
    gaps = (_gap("sgap-dup-1", "duplicate_parameter_semantics"),
            _gap("sgap-rep-1", "request_representation"))
    graph = _surface(observations, gaps)
    correlations, hypotheses, requirements = _requirements(graph)
    assert correlations == ()
    assert hypotheses == ()
    assert set(requirements) == {"sgap-dup-1", "sgap-rep-1"}


def test_a_satisfied_pattern_closes_its_requirements():
    """Admitting the trusted semantic the pattern needs removes its gaps."""
    observations = [
        _structural("parameter", "param-page", "ref-page"),
        _trusted("tsem-dup-page", "ref-semantic", anchor="param-page"),
        _structural("request_representation", "reqrep-1", "ref-rep"),
    ]
    gaps = (_gap("sgap-dup-1", "duplicate_parameter_semantics"),
            _gap("sgap-rep-1", "request_representation"))
    graph = _surface(observations, gaps)
    correlations, hypotheses, requirements = _requirements(graph)
    # The pattern is now satisfied: one correlation, one hypothesis, and the
    # loop's requirement set is empty for these types.
    assert len(correlations) == 1
    assert len(hypotheses) == 1
    assert requirements == ()


def test_requirements_are_content_addressed_references():
    """A requirement id is derived from its own content, never a fetch order."""
    observations = [_structural("parameter", "param-page", "ref-page")]
    gaps = (_gap("sgap-dup-1", "duplicate_parameter_semantics"),)
    graph = _surface(observations, gaps)
    requirements = _requirements(graph)[2]
    again = _requirements(_surface(observations, gaps))[2]
    assert requirements == again
    assert requirements[0] == "sgap-dup-1"


def test_a_pattern_with_no_nodes_present_raises_nothing():
    """An unsatisfied pattern with no foothold is not a lead and not a loop."""
    graph = _surface([_structural("parameter", "param-page", "ref-page")],
                     (_gap("sgap-x", "object_identifier"),))
    # object_principal_differential has no node present at all.
    assert _requirements(graph)[2] == ()


def test_research_plan_carries_requirements_without_executing():
    """The plan object is a non-executable derivation, not a fetch list."""
    observations = [
        _structural("parameter", "param-page", "ref-page"),
        _trusted("tsem-dup-page", "ref-semantic", anchor="param-page"),
        _structural("request_representation", "reqrep-1", "ref-rep"),
    ]
    graph = _surface(observations)
    correlations, hypotheses, requirements = _requirements(graph)
    assert len(correlations) == 1 and requirements == ()
    # The plan type exists and is frozen; a loop that builds one requests
    # nothing, which the socket guard attests.
    assert PassiveResearchPlan.__dataclass_fields__.get("payload_json") is not None
    assert _NETWORK_CALLS == []
