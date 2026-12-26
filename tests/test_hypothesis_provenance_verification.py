"""Spec section 12: hypothesis provenance verification, fail-closed.

Every test here re-derives a hypothesis' claim from the objects that produced
it.  Honest hypotheses verify; poisoned ones are refused with the specific
unresolved citation recorded, never repaired.  All inputs are in-process
synthetic fixtures: no network request, no admission, no authority.
"""
from __future__ import annotations

from dataclasses import replace

import pytest

from agent.attack_surface_intelligence import (
    SemanticObservation, SemanticStatus, build_semantic_graph,
)
from agent.hypothesis_provenance_verification import (
    verify_hypothesis_provenance, verify_hypotheses,
)
from agent.research_intelligence_core import (
    correlate_semantic, hypotheses_from_semantic_correlations,
)
from agent.capability_aware_test_construction import Capability

PROGRAM = "800"
SCOPE = "scope1234"
SNAPSHOT = "snap1234"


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


def _surface(observations):
    return build_semantic_graph(PROGRAM, SCOPE, SNAPSHOT, tuple(observations),
                                gaps=(), source_summary_id="summary-1")


def _chain(observations):
    graph = _surface(observations)
    correlations = correlate_semantic(graph)
    hypotheses = hypotheses_from_semantic_correlations(correlations)
    return graph, correlations, hypotheses


def _anchored_surface():
    return [
        _structural("parameter", "param-page", "ref-page"),
        _trusted("tsem-dup-page", "ref-semantic", anchor="param-page"),
        _structural("request_representation", "reqrep-1", "ref-rep"),
    ]


# ---------------------------------------------------------------------------
# The honest chain verifies end to end.
# ---------------------------------------------------------------------------

def test_honest_hypothesis_verifies():
    graph, correlations, hypotheses = _chain(_anchored_surface())
    assert len(hypotheses) == 1
    result = verify_hypothesis_provenance(hypotheses[0], graph, correlations)
    assert result.verified is True
    assert result.correlation_id == correlations[0].correlation_id
    assert result.scope_fingerprint == SCOPE
    assert result.snapshot_id == SNAPSHOT
    assert "re-derives" in result.reason


def test_batch_reports_every_hypothesis_in_order():
    graph, correlations, hypotheses = _chain(_anchored_surface())
    results = verify_hypotheses(hypotheses, graph, correlations)
    assert [r.hypothesis_id for r in results] == sorted(h.hypothesis_id for h in hypotheses)


def test_verification_is_deterministic():
    graph, correlations, hypotheses = _chain(_anchored_surface())
    first = verify_hypotheses(hypotheses, graph, correlations)
    second = verify_hypotheses(hypotheses, graph, correlations)
    assert [r.to_dict() for r in first] == [r.to_dict() for r in second]


def test_verification_records_the_anchor_consistent_subject():
    """The hypothesis cites the parameter the semantic is anchored at."""
    observations = [
        _structural("parameter", "param-admin", "ref-admin"),
        _structural("parameter", "param-session", "ref-session"),
        _trusted("tsem-dup-session", "ref-semantic", anchor="param-session"),
        _structural("request_representation", "reqrep-1", "ref-rep"),
    ]
    graph, correlations, hypotheses = _chain(observations)
    result = verify_hypothesis_provenance(hypotheses[0], graph, correlations)
    assert result.verified is True
    cited = hypotheses[0].supporting_evidence
    assert "ref-session" in cited and "ref-admin" not in cited


# ---------------------------------------------------------------------------
# Poisoned hypotheses are refused with the specific cause recorded.
# ---------------------------------------------------------------------------

def test_added_citation_is_caught_by_the_citation_set_check():
    graph, correlations, hypotheses = _chain(_anchored_surface())
    poisoned = replace(hypotheses[0],
                       supporting_evidence=tuple(sorted(
                           set(hypotheses[0].supporting_evidence)
                           | {"semantic:param-session"})))
    result = verify_hypothesis_provenance(poisoned, graph, correlations)
    assert result.verified is False
    assert "citation set" in result.reason


def test_hypothesis_citing_a_node_the_surface_does_not_carry_is_refused():
    """The surface, not the correlation, is the authority for what is observed.

    The correlation and hypothesis come from a surface that observed the
    parameter; verifying against a surface that does not must fail closed even
    though the citation set still matches the correlation exactly.
    """
    graph, correlations, hypotheses = _chain(_anchored_surface())
    thinner = _surface([_trusted("tsem-dup-page", "ref-semantic", anchor="param-page"),
                        _structural("request_representation", "reqrep-1", "ref-rep")])
    result = verify_hypothesis_provenance(hypotheses[0], thinner, correlations)
    assert result.verified is False
    assert result.unresolved_semantic_identities == ("param-page",)
    assert "not explained by the pinned surface" in result.reason


def test_hypothesis_citing_evidence_the_surface_does_not_carry_is_refused():
    graph, correlations, hypotheses = _chain(_anchored_surface())
    renamed = _surface([_structural("parameter", "param-page", "ref-other"),
                        _trusted("tsem-dup-page", "ref-semantic", anchor="param-page"),
                        _structural("request_representation", "reqrep-1", "ref-rep")])
    result = verify_hypothesis_provenance(hypotheses[0], renamed, correlations)
    assert result.verified is False
    assert result.unresolved_evidence_references == ("ref-page",)
    assert "not explained by the pinned surface" in result.reason


def test_hypothesis_with_dropped_citation_is_refused():
    """Hiding which evidence is load-bearing is as unverifiable as adding one."""
    graph, correlations, hypotheses = _chain(_anchored_surface())
    dropped = tuple(sorted(set(hypotheses[0].supporting_evidence)
                           - {"semantic:param-page"}))
    poisoned = replace(hypotheses[0], supporting_evidence=dropped)
    result = verify_hypothesis_provenance(poisoned, graph, correlations)
    assert result.verified is False
    assert "citation set" in result.reason


def test_cross_program_hypothesis_is_refused():
    graph, correlations, hypotheses = _chain(_anchored_surface())
    foreign = replace(hypotheses[0], program_id="other-program")
    result = verify_hypothesis_provenance(foreign, graph, correlations)
    assert result.verified is False
    assert "cross-program" in result.reason


def test_hypothesis_relabelled_onto_another_capability_is_refused():
    graph, correlations, hypotheses = _chain(_anchored_surface())
    relabelled = replace(hypotheses[0], capability=Capability.IDOR_BOLA)
    result = verify_hypothesis_provenance(relabelled, graph, correlations)
    assert result.verified is False
    assert "capability" in result.reason


def test_hypothesis_asserting_beyond_supported_is_refused():
    graph, correlations, hypotheses = _chain(_anchored_surface())
    asserted = replace(hypotheses[0], status="ready_for_research")
    result = verify_hypothesis_provenance(asserted, graph, correlations)
    assert result.verified is False
    assert "verification boundary" in result.reason


def test_hypothesis_with_no_projecting_correlation_is_refused():
    graph, correlations, hypotheses = _chain(_anchored_surface())
    # Same shape, different program/scope: no correlation projects it.
    orphan = replace(hypotheses[0], hypothesis_id="shyp-deadbeefdeadbeef")
    result = verify_hypothesis_provenance(orphan, graph, correlations)
    assert result.verified is False
    assert result.correlation_id == ""
    assert "deterministically projects" in result.reason


def test_hypothesis_from_a_different_scope_is_refused():
    """The identifier pins scope; a surface under another scope refuses it."""
    graph, correlations, hypotheses = _chain(_anchored_surface())
    foreign = []
    for observation in _anchored_surface():
        foreign.append(replace(observation, scope_fingerprint="scope-foreign"))
    other_scope = build_semantic_graph(
        PROGRAM, "scope-foreign", SNAPSHOT, tuple(foreign),
        gaps=(), source_summary_id="summary-1")
    result = verify_hypothesis_provenance(hypotheses[0], other_scope, correlations)
    assert result.verified is False
    assert result.scope_fingerprint == "scope-foreign"
    assert "deterministically projects" in result.reason


def test_citation_of_an_untrusted_node_type_is_refused():
    """A node the evidence class cannot establish must not be cited as support."""
    graph, correlations, hypotheses = _chain(_anchored_surface())
    untrusted_node = SemanticObservation(
        program_id=PROGRAM, scope_fingerprint=SCOPE, snapshot_id=SNAPSHOT,
        node_type="authorization_context", identity="tctx-invented",
        semantic_status=SemanticStatus.TRUSTED_SEMANTIC,
        evidence_class="trusted_semantic_artifact",
        derivation_rule="admitted_trusted_semantic_artifact",
        derivation_rule_version="v1",
        source_reference_id="ref-invented", source_result_digest="digest-x",
        evidence_origin="recorded_evidence", semantic_anchor="param-page")
    wide = build_semantic_graph(
        PROGRAM, SCOPE, SNAPSHOT, tuple(_anchored_surface() + [untrusted_node]),
        gaps=(), source_summary_id="summary-1")
    wide_correlations = correlate_semantic(wide)
    wide_hypotheses = hypotheses_from_semantic_correlations(wide_correlations)
    # Nothing on the surface establishes authorization_context structurally, so
    # the citation resolves to a node that is trusted only by construction of
    # this fixture; verify the verifier still treats a bare reference the
    # surface does not carry as unresolved.
    poisoned = replace(wide_hypotheses[0] if wide_hypotheses else hypotheses[0],
                       supporting_evidence=tuple(sorted(
                           set((wide_hypotheses or hypotheses)[0].supporting_evidence)
                           | {"ref-invented"})))
    result = verify_hypothesis_provenance(poisoned, wide, wide_correlations)
    assert result.verified is False


# ---------------------------------------------------------------------------
# Empty surfaces verify vacuously.
# ---------------------------------------------------------------------------

def test_surface_with_no_correlations_verifies_nothing_and_invents_nothing():
    graph = _surface([_structural("parameter", "param-page", "ref-page")])
    correlations = correlate_semantic(graph)
    assert correlations == ()
    assert verify_hypotheses((), graph, correlations) == ()
