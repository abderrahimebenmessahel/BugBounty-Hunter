import pytest

from agent.attack_surface_intelligence import SurfaceObservation, build_graph
from agent.capability_aware_test_construction import Capability
from agent.research_intelligence_core import (
    HypothesisState, ResearchCost, build_opportunities, candidate_from_hypothesis,
    correlate, hypotheses_from_correlations, transition_hypothesis,
)


def observation(kind, identity, evidence):
    return SurfaceObservation("phase40", kind, identity, evidence, "fixture:" + evidence)


def graph(*nodes):
    return build_graph("phase40", nodes)


@pytest.mark.parametrize("nodes, capability", [
    ((observation("object_identifier", "r", "e1"), observation("principal_pair", "p", "e2"), observation("resource_relationship", "rr", "e3")), Capability.IDOR_BOLA),
    ((observation("workflow_state", "w", "e1"), observation("state_transition", "t", "e2"), observation("authorization_context", "a", "e3"), observation("baseline_behavior", "b", "e4")), Capability.BUSINESS_LOGIC),
    ((observation("mutation_input", "m", "e1"), observation("field_semantics", "f", "e2"), observation("baseline_behavior", "b", "e3")), Capability.MASS_ASSIGNMENT),
    ((observation("graphql_schema_context", "s", "e1"), observation("graphql_mutation", "m", "e2"), observation("graphql_input_definition", "i", "e3")), Capability.GRAPHQL_MUTATION),
    ((observation("callback_input", "i", "e1"), observation("server_side_fetch_semantics", "s", "e2"), observation("callback_identity", "c", "e3")), Capability.BLIND_SSRF),
    ((observation("state_transition", "t", "e1"), observation("race_configuration", "r", "e2"), observation("race_budget", "b", "e3")), Capability.RACE_CONDITION),
])
def test_evidence_bound_patterns_create_only_hypotheses(nodes, capability):
    correlations = correlate(graph(*nodes))
    assert any(item.capability is capability for item in correlations)
    hypotheses = hypotheses_from_correlations(correlations)
    assert all(item.status == "supported" and item.supporting_evidence for item in hypotheses)


def test_incomplete_graph_is_blocked_with_exact_next_action_and_replay():
    hypotheses = hypotheses_from_correlations(correlate(graph(observation("mutation_input", "m", "e1"))))
    assert hypotheses == ()
    h = hypotheses_from_correlations(correlate(graph(observation("callback_input", "i", "e1"), observation("server_side_fetch_semantics", "s", "e2"), observation("callback_identity", "c", "e3"))))
    first = build_opportunities(h, ("callback identity",))
    assert first == build_opportunities(h, ("callback identity",))
    assert first[0].research_cost is ResearchCost.BLOCKED
    assert first[0].next_best_action == "acquire trusted callback identity"
    assert not first[0].execution_authorized


def test_candidate_generation_preserves_exact_highvalue_binding_and_idor_is_not_forced():
    h = hypotheses_from_correlations(correlate(graph(observation("mutation_input", "m", "e1"), observation("field_semantics", "f", "e2"), observation("baseline_behavior", "b", "e3"))))[0]
    candidate = candidate_from_hypothesis(h, "recorded-target")
    assert candidate and candidate.program_id == "phase40" and candidate.provenance_class.value == "simulated_offline"
    assert "HighValueCandidate:" + candidate.candidate_id
    idor = hypotheses_from_correlations(correlate(graph(observation("object_identifier", "r", "e1"), observation("principal_pair", "p", "e2"), observation("resource_relationship", "rr", "e3"))))[0]
    assert candidate_from_hypothesis(idor, "recorded-target") is None


def test_lifecycle_is_fail_closed_and_no_network_or_execution_surface():
    h = hypotheses_from_correlations(correlate(graph(observation("callback_input", "i", "e1"), observation("server_side_fetch_semantics", "s", "e2"), observation("callback_identity", "c", "e3"))))[0]
    assert transition_hypothesis(h, HypothesisState.READY_FOR_RESEARCH).status == "ready_for_research"
    with pytest.raises(ValueError):
        transition_hypothesis(h, HypothesisState.TEST_READY)
    import agent.research_intelligence_core as module
    source = open(module.__file__, encoding="utf-8").read()
    for forbidden in ("import requests", "import httpx", "import socket", "import urllib", "ControlledExecutionGate(", "HttpGetEvidenceAdapter(", "LiveAuthorization("):
        assert forbidden not in source
