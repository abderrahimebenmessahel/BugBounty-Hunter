from agent.capability_aware_test_construction import ArtifactKind, Capability, TrustedArtifact, build_idor_intent
from agent.evidence_acquisition_planner import RequirementState, plan_acquisition, plan_next_research_need, resolve_requirements

def test_plan_is_finite_deterministic_and_non_executable():
    intent = build_idor_intent("p35", "obs")
    first = plan_acquisition(intent, ("evidence:a",)).to_dict()
    second = plan_acquisition(intent, ("evidence:a",)).to_dict()
    assert first == second
    assert len(first["tasks"]) == 3
    assert all(not task["execution_authorized"] and task["human_action_required"] for task in first["tasks"])

def test_feedback_needs_more_evidence_replans_only_missing_requirements():
    intent = build_idor_intent("p35", "obs")
    assert len(plan_next_research_need(intent, "needs_more_evidence").tasks) == 3
    assert not plan_next_research_need(intent, "potential").tasks

def test_planner_has_no_execution_surface():
    import agent.evidence_acquisition_planner as module
    source = open(module.__file__, encoding="utf-8").read()
    for banned in ("import requests", "import socket", "ControlledExecutionGate(", "HttpGetEvidenceAdapter(", "LiveAuthorization("):
        assert banned not in source

def test_resolution_rejects_cross_program_and_capability_confused_artifacts():
    intent = build_idor_intent("p35", "obs")
    foreign = TrustedArtifact("x", "other", ArtifactKind.PRINCIPAL_PAIR, "Observation:obs", "record:x")
    confused = TrustedArtifact("y", "p35", ArtifactKind.CALLBACK_IDENTITY, "Observation:obs", "record:y")
    result = resolve_requirements(intent, (foreign, confused))
    assert result[0].state is RequirementState.INVALID
    assert result[1].state is RequirementState.MISSING
    assert result[2].state is RequirementState.MISSING
