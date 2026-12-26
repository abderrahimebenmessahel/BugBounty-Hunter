"""Differential plans must contain BOTH target-facing principal operations."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.campaign_planner import build_campaign_plan, operation_identity
from agent.campaign_preparation import AssetEvidence, ScopeEvidence
from agent.autonomous_launch import ProductionCollaborators


def _program():
    return {
        "program_id": "pair-plan",
        "name": "Pair planning fixture",
        "platform": "other",
        "scope": {
            "program_id": "pair-plan",
            "in_scope": [{"value": "127.0.0.1", "asset_type": "url",
                          "description": "", "authoritative_value": ""}],
            "out_of_scope": [],
        },
    }


def _evidence():
    return ScopeEvidence(
        program_id="pair-plan", handle="pair-plan", team="fixture",
        offers_bounties=True, retrieved_utc="2026-11-20T00:00:00+00:00",
        source="fixture: program authority",
        assets=(AssetEvidence(asset="127.0.0.1", asset_type="url",
                              eligible_for_bounty=True, instruction=""),))


def test_principal_capabilities_stay_blocked_without_evidence_and_principals():
    """The evidence-provenance rule for the principal surface.

    A differential/object observation needs an object-bearing path the
    evidence names AND two legitimate effective principals.  The planner has
    neither at launch, so it must emit offline coverage only -- no target
    request, no invented path, and no operator question that would fan out
    across assets.
    """
    plan = build_campaign_plan(program=_program(), evidence=_evidence(),
                               mode="coverage")
    for capability in ("controlled_principal_differential_observation",
                       "controlled_principal_object_observation"):
        actions = [a for asset in plan.assets for a in asset.actions
                   if a.capability_id == capability]
        assert len(actions) == 1, actions
        action = actions[0]
        assert action.execution_class == "class_1_offline_research"
        assert action.requires_request is False
        assert action.resolved_inputs == {}
        assert "blocked" in action.objective.lower()


def test_principal_operations_use_distinct_prepared_roots(tmp_path):
    program_dir = tmp_path / "programs"
    program_dir.mkdir()
    import json
    (program_dir / "pair-plan.json").write_text(json.dumps(_program()),
                                                encoding="utf-8")
    collaborators = ProductionCollaborators(
        data_dir=tmp_path, program=_program(), evidence=_evidence())
    common = {"resolved_inputs": {"target_path": "/",
                                  "second_principal_reference":
                                      "credential-ref-booking-principal-b"},
              "execution_class": "class_3_target_facing_execution",
              "expected_cost_requests": 1}
    first = collaborators.prepare(
        "127.0.0.1",
        {"capability_id": "controlled_principal_differential_observation",
         "objective": "authorization_context", **common},
        {"credential_reference": "credential-ref-booking-principal-a"})
    second = collaborators.prepare(
        "127.0.0.1",
        {"capability_id": "controlled_principal_differential_observation",
         "objective": "authorization_context (operator-approved request)",
         "resolved_inputs": {"target_path": "/",
                             "second_principal_reference":
                                 "credential-ref-booking-principal-b"},
         "execution_class": "class_3_target_facing_execution",
         "expected_cost_requests": 1},
        {"credential_reference": "credential-ref-booking-principal-b"})
    assert first.ok and second.ok
    assert first.detail["root"] != second.detail["root"]
    assert first.detail["campaign_id"] != second.detail["campaign_id"]
    assert first.detail["root"] != second.detail["root"]


def test_legacy_primary_missing_input_is_rearmed_and_parked(tmp_path):
    """A legacy class-3 primary asks for its missing reference, not a retry loop."""
    program_dir = tmp_path / "programs"
    program_dir.mkdir()
    import json
    (program_dir / "pair-plan.json").write_text(json.dumps(_program()),
                                                encoding="utf-8")
    collaborators = ProductionCollaborators(
        data_dir=tmp_path, program=_program(), evidence=_evidence(),
        campaign_id="camp-legacy-primary")
    action = {
        "capability_id": "controlled_principal_differential_observation",
        "objective": "authorization_context",
        "execution_class": "class_3_target_facing_execution",
        "expected_cost_requests": 1,
        "resolved_inputs": {"target_path": "/"},
        "inputs_needed": [], "stage": "initial", "dependencies": []}
    outcome = collaborators.prepare(
        "127.0.0.1", action,
        {"credential_reference": "credential-ref-booking-principal-a"})
    assert not outcome.ok
    assert outcome.detail["missing_inputs"] == ["second_principal_reference"]

    from agent.campaign_scheduler import (
        AssetCoverage, CampaignScheduler, Observation, SchedulerState)
    state = SchedulerState(
        campaign_id="camp-legacy-primary", program_id="pair-plan",
        mode="coverage",
        plan={"assets": [{"asset": "127.0.0.1", "actions": [action]}],
              "operator_credential_reference": {
                  "credential_reference": "credential-ref-booking-principal-a"},
              "budget": {}},
        coverage=(AssetCoverage(asset="127.0.0.1"),), budgets={})
    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=tmp_path,
        collaborators=collaborators)
    identity = scheduler._operation_key(state, "127.0.0.1", action)
    # Another principal's cost-bearing observation must not disguise this
    # operation's earlier missing-input refusal as a completed attempt.
    state.observations = (Observation(
        observation_id="obs-other-principal", asset="127.0.0.1",
        capability_id=action["capability_id"], kind="observation",
        statement="another operation", provenance="test", confidence="observed",
        request_cost=1),)
    state.attempts = (identity,)
    assert scheduler._rearm_never_executed_attempts(state) == 1
    assert identity not in state.attempts

    state = scheduler._prepare_and_approve(
        state, "127.0.0.1", action, state.coverage[0])
    pending = [r for r in state.input_requests if r.get("status") == "pending"]
    assert len(pending) == 1
    assert pending[0]["inputs_needed"] == ["second_principal_reference"]
    assert any(p.get("kind") == "input" and p.get("opid") == identity
               for p in state.parked)
    assert identity not in state.attempts
    assert not any(e.get("event") == "action_failed" for e in state.events)


def test_principal_pair_creates_no_input_fan_out_without_evidence(
        tmp_path):
    """No principal path/ref evidence means no principal question at all.

    The previous behaviour asked the operator for a second principal on every
    asset before establishing an object-bearing path or one effective
    principal.  That is the fan-out the provenance increment removes.
    """
    import dataclasses

    from agent.campaign_scheduler import CampaignScheduler

    assets = tuple("127.0.0.%d" % index for index in range(1, 5))
    capabilities = {
        "controlled_principal_differential_observation",
        "controlled_principal_object_observation",
    }
    program = _program()
    program["scope"]["in_scope"] = [
        {"value": asset, "asset_type": "url", "description": "",
         "authoritative_value": ""}
        for asset in assets]
    evidence = dataclasses.replace(
        _evidence(),
        assets=tuple(AssetEvidence(
            asset=asset, asset_type="url", eligible_for_bounty=True,
            instruction="") for asset in assets))
    plan = build_campaign_plan(
        program=program, evidence=evidence, mode="comprehensive",
        operator_policy={"per_asset_requests": 100,
                         "per_action_requests": 2,
                         "campaign_total_requests": 1000,
                         "requests_per_window": 1000,
                         "window_seconds": 60.0}).to_dict()
    scheduler = CampaignScheduler(
        campaign_id="camp-principal-input-dedup", data_dir=tmp_path,
        max_iterations=1000)

    state = scheduler.launch(plan)

    principal_requests = [
        dict(request) for request in state.input_requests
        if request.get("capability_id") in capabilities]
    assert principal_requests == []
    assert not any(park.get("capability_id") in capabilities
                   for park in state.parked)
    assert not any(
        action.get("execution_class") ==
        "class_2_preparation_for_authorized_validation"
        for asset in plan["assets"] for action in asset.get("actions") or ())
    assert len({request["request_id"] for request in state.input_requests}) == \
        len(state.input_requests)


def test_loaded_state_collapses_exact_duplicate_input_requests():
    """A durable state written before the dedup fix must recover cleanly."""
    from agent.campaign_scheduler import SchedulerState
    request = {
        "request_id": "ireq-shared-question",
        "asset": "one.example.test",
        "capability_id": "controlled_principal_differential_observation",
        "question_kind": "missing_research_input",
        "status": "pending",
        "inputs_needed": ["second_principal_reference"],
    }
    duplicate = dict(request)
    state = SchedulerState(
        campaign_id="camp-input-dedup", program_id="pair-plan",
        mode="coverage", plan={"assets": []}, coverage=(),
        budgets={}, input_requests=(request, duplicate))
    assert state.input_requests == (request,)
