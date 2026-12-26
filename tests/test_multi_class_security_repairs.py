"""Negative isolation tests for the multi-class review repairs."""

from __future__ import annotations

import dataclasses
import json
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict

import pytest

from agent.autonomous_launch import validate_root_current_scope
from agent.campaign_manager import CampaignLedger
from agent.campaign_preparation import (
    PreparationRefusal, _analyze_fetch_response, _operator_reference,
    build_target_url)
from agent.campaign_scheduler import (
    AssetCoverage, AuthorizationMissing, CampaignScheduler, Observation,
    SchedulerState, operation_fingerprint)
from agent.multi_class_research import analyze_family_evidence
from tests.test_independent_reproduction import _evidence, _program, fixture_app


def _action(asset: str, capability: str, *, family: str,
            execution_class: str = "class_3_target_facing_execution",
            target_path: str = "/") -> Dict[str, Any]:
    return {
        "capability_id": capability, "objective": family + " observation",
        "execution_class": execution_class, "expected_cost_requests": 1,
        "resolved_inputs": {"target_path": target_path},
        "inputs_needed": [] if execution_class.endswith("execution") else ["target_path"],
        "requires_request": execution_class.endswith("execution"),
        "pinnable": True, "vulnerability_families": [family],
        "research_stage": "stage_a", "dependencies": [],
    }


def _plan(actions_by_asset: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "research_protocol": "multi-class-v1", "program_id": "fixture-program",
        "mode": "comprehensive", "budget": {"window_seconds": 60.0},
        "assets": [{"asset": asset, "actions": actions}
                   for asset, actions in actions_by_asset.items()],
    }


def test_no_wire_offline_and_superseded_work_is_not_completed(tmp_path: Path) -> None:
    plan = _plan({
        "offline.example.test": [_action(
            "offline.example.test", "controlled_mutation_field_observation",
            family="mass_assignment", execution_class="class_1_offline_research")],
        "target.example.test": [_action(
            "target.example.test", "controlled_duplicate_parameter_observation",
            family="parameter_pollution")],
    })
    scheduler = CampaignScheduler(campaign_id="camp-family-outcomes", data_dir=tmp_path)
    state = SchedulerState(
        campaign_id="camp-family-outcomes", program_id="fixture-program",
        mode="comprehensive", plan=plan,
        coverage=tuple(AssetCoverage(asset=asset) for asset in plan["assets"]))
    observations = []
    for asset_plan in plan["assets"]:
        asset = asset_plan["asset"]
        action = asset_plan["actions"][0]
        opid = scheduler._operation_key(state, asset, action)
        state.attempts += (opid,)
        observations.append(Observation(
            observation_id="obs-" + asset, asset=asset,
            capability_id=action["capability_id"],
            kind="hypothesis" if action["execution_class"].startswith("class_1")
            else "negative",
            statement="outcome", provenance="fixture", confidence="derived",
            request_cost=0,
            detail={"operation_id": opid,
                    "execution_class": action["execution_class"]}))
    state.observations = tuple(observations)
    scheduler._refresh_multi_class(state)
    rows = {row["asset"]: row for row in state.family_coverage}
    assert rows["offline.example.test"]["status"] == "hypothesis_only"
    assert rows["target.example.test"]["status"] == "failed"
    assert all(row["status"] != "completed" for row in rows.values())

    # Replacing the answered operation's inputs moves the old identity to
    # history; it cannot keep Stage A pending after the replacement executes.
    target_plan = next(a for a in plan["assets"] if a["asset"] == "target.example.test")
    action = target_plan["actions"][0]
    old_id = scheduler._operation_key(state, "target.example.test", action)
    action["resolved_inputs"]["target_path"] = "/answered"
    new_id = scheduler._operation_key(state, "target.example.test", action)
    assert new_id != old_id
    state.attempts += (new_id,)
    state.observations += (Observation(
        observation_id="obs-answered", asset="target.example.test",
        capability_id=action["capability_id"], kind="observation",
        statement="executed replacement", provenance="fixture",
        confidence="observed", request_cost=1,
        detail={"operation_id": new_id,
                "execution_class": action["execution_class"],
                "resolved_inputs": action["resolved_inputs"]}),)
    scheduler._refresh_multi_class(state)
    row = next(row for row in state.family_coverage
               if row["asset"] == "target.example.test")
    assert row["status"] == "completed"
    assert row["operation_ids"] == [new_id]
    assert row["superseded_operation_ids"] == [old_id]
    assert state.research_state["stage_a"]["status"] == "quiescent"


def test_mixed_offline_and_negative_work_is_not_completed(tmp_path: Path) -> None:
    asset = "mixed.example.test"
    capability = "controlled_duplicate_parameter_observation"
    plan = _plan({asset: [
        _action(asset, capability, family="parameter_pollution",
                execution_class="class_1_offline_research"),
        _action(asset, capability, family="parameter_pollution"),
    ]})
    scheduler = CampaignScheduler(campaign_id="camp-mixed-outcome", data_dir=tmp_path)
    state = SchedulerState(
        campaign_id="camp-mixed-outcome", program_id="fixture-program",
        mode="comprehensive", plan=plan,
        coverage=(AssetCoverage(asset=asset),))
    observations = []
    for action in plan["assets"][0]["actions"]:
        opid = scheduler._operation_key(state, asset, action)
        state.attempts += (opid,)
        observations.append(Observation(
            observation_id="obs-" + action["execution_class"], asset=asset,
            capability_id=capability,
            kind="hypothesis" if action["execution_class"].startswith("class_1")
            else "negative", statement="outcome", provenance="fixture",
            confidence="derived",
            request_cost=0 if action["execution_class"].startswith("class_1") else 1,
            detail={"operation_id": opid,
                    "execution_class": action["execution_class"],
                    "resolved_inputs": action["resolved_inputs"]}))
    state.observations = tuple(observations)
    scheduler._refresh_multi_class(state)
    row = state.family_coverage[0]
    assert row["status"] == "inconclusive"
    assert row["status"] != "completed"


def test_reflection_over_capacity_is_blocked_not_pending(tmp_path: Path) -> None:
    from agent.reflection_context_follow_up import (
        derive_reflection_context_follow_up)
    asset = "one.example.test"
    plan = _plan({asset: [_action(
        asset, "controlled_duplicate_parameter_observation",
        family="parameter_pollution")]})
    state = SchedulerState(
        campaign_id="camp-reflection-cap", program_id="fixture-program",
        mode="comprehensive", plan=plan,
        coverage=(AssetCoverage(asset=asset),))
    differentials = []
    for key in ("q1", "q2", "q3"):
        differentials.append({
            "kind": "value_differential", "asset": asset,
            "baseline": {"target_url": "https://one.example.test/?%s=alpha" % key,
                         "content_length": 99},
            "probe": {"target_url":
                      "https://one.example.test/?%s=alpha-bbh-distinct" % key,
                      "content_length": 112},
        })
    state.differential_results = tuple(differentials)
    summary = derive_reflection_context_follow_up(
        state, capability_id="controlled_reflection_context_observation",
        ceiling=2)
    assert summary["derived"] == 2
    actions = [a for a in state.plan["assets"][0]["actions"]
               if a.get("capability_id") ==
               "controlled_reflection_context_observation"]
    assert len(actions) == 2
    scheduler = CampaignScheduler(
        campaign_id="camp-reflection-cap", data_dir=tmp_path)
    observations = []
    baseline = plan["assets"][0]["actions"][0]
    baseline_id = scheduler._operation_key(state, asset, baseline)
    state.attempts += (baseline_id,)
    observations.append(Observation(
        observation_id="obs-baseline", asset=asset,
        capability_id=baseline["capability_id"], kind="observation",
        statement="executed baseline", provenance="fixture",
        confidence="observed", request_cost=1,
        detail={"operation_id": baseline_id,
                "execution_class": baseline["execution_class"],
                "resolved_inputs": baseline["resolved_inputs"]}))
    for index, action in enumerate(actions):
        opid = scheduler._operation_key(state, asset, action)
        state.attempts += (opid,)
        observations.append(Observation(
            observation_id="obs-reflect-%d" % index, asset=asset,
            capability_id=action["capability_id"], kind="observation",
            statement="executed marker", provenance="fixture",
            confidence="observed", request_cost=1,
            detail={"operation_id": opid,
                    "execution_class": action["execution_class"],
                    "resolved_inputs": action["resolved_inputs"]}))
    state.observations = tuple(observations)
    state.capability_requests = {
        asset + "|controlled_reflection_context_observation": 2}
    scheduler._refresh_multi_class(state)
    row = next(row for row in state.family_coverage
               if row["family"] == "xss_reflection")
    assert row["status"] == "completed"
    assert any("ceiling" in str(entry.get("reason", ""))
               for entry in state.unresolved_transitions), (
        "the over-cap reflection input was not explicitly blocked")
    assert row["status"] == "completed"
    assert state.research_state["stage_a"]["status"] == "quiescent"
    scheduler._converge_multi_class(state)
    assert state.research_state["stage_b"]["final"] is True


def test_reflection_derivation_without_evidence_returns_cleanly() -> None:
    """No reflection differential is a normal empty result, not a crash.

    The real Whatnot resume raised UnboundLocalError: remaining because the
    overflow summary referenced a per-loop variable after an empty loop.
    """
    from agent.reflection_context_follow_up import (
        derive_reflection_context_follow_up)
    asset = "one.example.test"
    plan = _plan({asset: [_action(
        asset, "controlled_duplicate_parameter_observation",
        family="parameter_pollution")]})
    state = SchedulerState(
        campaign_id="camp-reflection-empty", program_id="fixture-program",
        mode="comprehensive", plan=plan,
        coverage=(AssetCoverage(asset=asset),))
    summary = derive_reflection_context_follow_up(
        state, capability_id="controlled_reflection_context_observation",
        ceiling=2)
    assert summary == {"derived": 0, "blocked_ceiling": 0, "no_delta": 1}


def test_missing_input_answer_changes_only_named_asset(tmp_path: Path) -> None:
    plan = _plan({
        "one.example.test": [_action(
            "one.example.test", "controlled_workflow_state_observation",
            family="business_logic", execution_class="class_2_preparation_for_authorized_validation")],
        "two.example.test": [_action(
            "two.example.test", "controlled_workflow_state_observation",
            family="business_logic", execution_class="class_2_preparation_for_authorized_validation")],
    })
    state = SchedulerState(
        campaign_id="camp-scoped-answer", program_id="fixture-program",
        mode="comprehensive", plan=plan,
        input_requests=({
            "request_id": "ireq-one", "asset": "one.example.test",
            "capability_id": "controlled_workflow_state_observation",
            "question_kind": "missing_research_input", "status": "pending",
            "inputs_needed": ["target_path"]},))
    scheduler = CampaignScheduler(campaign_id=state.campaign_id, data_dir=tmp_path)
    scheduler._persist(state)
    state = scheduler.answer_input(
        "ireq-one", {"target_path": "/one"}, advance=False)
    one = next(a for a in state.plan["assets"] if a["asset"] == "one.example.test")
    two = next(a for a in state.plan["assets"] if a["asset"] == "two.example.test")
    assert one["actions"][0]["resolved_inputs"]["target_path"] == "/one"
    assert two["actions"][0]["resolved_inputs"]["target_path"] == "/"
    assert two["actions"][0]["inputs_needed"] == ["target_path"]


def test_recovered_success_uses_full_operation_accounting(tmp_path: Path) -> None:
    plan = _plan({"one.example.test": [_action(
        "one.example.test", "controlled_duplicate_parameter_observation",
        family="parameter_pollution")]})
    action = plan["assets"][0]["actions"][0]
    asset = "one.example.test"
    fingerprint = operation_fingerprint(asset, action)
    scheduler = CampaignScheduler(
        campaign_id="camp-recovery-accounting", data_dir=tmp_path,
        clock=lambda: 1000.0)
    state = SchedulerState(
        campaign_id="camp-recovery-accounting", program_id="fixture-program",
        mode="comprehensive", plan=plan,
        coverage=(AssetCoverage(asset=asset),), budgets={},
        approvals=({"status": "approved", "fingerprint": fingerprint,
                    "asset": asset, "capability_id": action["capability_id"],
                    "operation": {"root": str(tmp_path / "prepared")}},))
    opid = scheduler._operation_key(state, asset, action)
    state.parked = ({"opid": opid, "asset": asset,
                     "capability_id": action["capability_id"],
                     "kind": "approval", "waiting_on": fingerprint},)
    root = tmp_path / "prepared"
    from tests.fixtures.campaign_records import ensure_campaign_record
    ledger_fingerprint = ensure_campaign_record(root, "camp-ledger")
    ledger = CampaignLedger(root / "campaign_manager", "camp-ledger")
    ledger.append(kind="created", recorded_epoch=1, detail={},
                  campaign_fingerprint=ledger_fingerprint)
    target = "https://one.example.test/?q=alpha&q=beta"
    ledger.append(kind="executing", recorded_epoch=1,
                  detail={"target_url": target, "method": "GET"},
                  campaign_fingerprint=ledger_fingerprint)
    ledger.append(kind="phase31_runner_returned", recorded_epoch=2,
                  detail={"target_url": target, "method": "GET",
                          "requests_made": 1, "runner_status": "completed"},
                  campaign_fingerprint=ledger_fingerprint)
    assert scheduler._absorb_ledger_executions(state) == 1
    assert opid in state.attempts
    assert not state.parked
    assert state.capability_requests[
        asset + "|" + action["capability_id"]] == 1
    assert state.coverage[0].requests_spent == 1
    assert state.last_request_at[asset] == 1000.0
    assert state.observations[-1].request_cost == 1


def test_operator_answer_survives_a_stale_supervisor_write(
        tmp_path: Path) -> None:
    """A GUI answer must not be lost to a concurrent supervisor snapshot."""
    asset = "secure.example.test"
    action = _action(
        asset, "controlled_authenticated_endpoint_observation",
        family="access_control",
        execution_class="class_2_preparation_for_authorized_validation")
    action["resolved_inputs"] = {}
    action["inputs_needed"] = ["target_path"]
    action["requires_request"] = True
    action["pinnable"] = True
    plan = _plan({asset: [action]})
    request = {
        "request_id": "ireq-race-answer", "asset": asset,
        "capability_id": action["capability_id"],
        "question_kind": "missing_research_input", "status": "pending",
        "inputs_needed": ["target_path"]}
    state = SchedulerState(
        campaign_id="camp-answer-race", program_id="fixture-program",
        mode="comprehensive", status="awaiting_input", plan=plan,
        coverage=(AssetCoverage(asset=asset),), budgets={},
        input_requests=(request,))
    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=tmp_path)
    scheduler._persist(state)
    stale = scheduler.load_state()
    assert stale is not None
    answered = scheduler.answer_input(
        "ireq-race-answer", {"target_path": "/"}, advance=False)
    answered_action = answered.plan["assets"][0]["actions"][0]
    assert answered_action["execution_class"] == \
        "class_3_target_facing_execution"
    # Simulate the supervisor persisting the copy it loaded before the answer.
    scheduler._persist(stale)
    recovered = scheduler.load_state()
    recovered_action = recovered.plan["assets"][0]["actions"][0]
    recovered_request = recovered.input_requests[0]
    assert recovered_request["status"] == "answered"
    assert recovered_request["supplied_answers"] == {"target_path": "/"}
    assert recovered_action["execution_class"] == \
        "class_3_target_facing_execution"
    assert recovered_action["resolved_inputs"]["target_path"] == "/"


def test_fingerprint_approval_survives_a_stale_supervisor_write(
        tmp_path: Path) -> None:
    """An issued approval must not be revoked by a stale state snapshot."""
    asset = "secure.example.test"
    plan = _plan({asset: [_action(
        asset, "controlled_duplicate_parameter_observation",
        family="parameter_pollution")]})
    fingerprint = "opfp-approval-race"
    state = SchedulerState(
        campaign_id="camp-approval-race", program_id="fixture-program",
        mode="comprehensive", status="awaiting_approval", plan=plan,
        coverage=(AssetCoverage(asset=asset),), budgets={},
        approvals=({"asset": asset,
                    "capability_id":
                        "controlled_duplicate_parameter_observation",
                    "fingerprint": fingerprint, "status": "pending",
                    "operation": {"root": str(tmp_path / "prepared")}},),
        parked=({"opid": "opid-approval", "asset": asset,
                 "capability_id": "controlled_duplicate_parameter_observation",
                 "kind": "approval", "waiting_on": fingerprint},))
    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=tmp_path)
    scheduler._persist(state)
    stale = scheduler.load_state()
    answered = scheduler.record_approval(
        fingerprint, "OPERATOR-APPROVAL-REF", advance=False)
    assert answered.approvals[0]["status"] == "approved"
    scheduler._persist(stale)
    recovered = scheduler.load_state()
    assert recovered.approvals[0]["status"] == "approved"
    assert recovered.approvals[0]["reference_length"] == \
        len("OPERATOR-APPROVAL-REF")


def test_parked_operations_force_a_waiting_asset_rollup(
        tmp_path: Path) -> None:
    """No parked operation may coexist with an 'assessed' asset summary."""
    asset = "one.example.test"
    action = _action(
        asset, "controlled_workflow_state_observation",
        family="business_logic")
    plan = _plan({asset: [action]})
    state = SchedulerState(
        campaign_id="camp-parked-rollup", program_id="fixture-program",
        mode="comprehensive", plan=plan,
        coverage=(AssetCoverage(
            asset=asset, state="assessed_no_supported_finding"),),
        parked=({"opid": "opid-principal", "asset": asset,
                 "capability_id": "controlled_principal_object_observation",
                 "kind": "input", "waiting_on": "ireq-principal"},))
    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=tmp_path)
    state.attempts = (scheduler._operation_key(state, asset, action),)
    settled = scheduler._settle(state)
    assert settled.coverage[0].state == "waiting_for_input"
    assert settled.coverage[0].waiting_on == "ireq-principal"
    assert settled.coverage[0].state != "assessed_no_supported_finding"


def test_ledger_recovery_does_not_close_an_asset_with_parked_work(
        tmp_path: Path) -> None:
    """A recovered execution closes one operation, not every asset question."""
    from tests.fixtures.campaign_records import ensure_campaign_record
    asset = "one.example.test"
    plan = _plan({asset: [_action(
        asset, "controlled_duplicate_parameter_observation",
        family="parameter_pollution")]})
    approval_fp = "opfp-missing-from-current-plan"
    root = tmp_path / "prepared-fallback"
    ledger_fp = ensure_campaign_record(root, "camp-ledger")
    ledger = CampaignLedger(root / "campaign_manager", "camp-ledger")
    ledger.append(kind="created", recorded_epoch=1, detail={},
                  campaign_fingerprint=ledger_fp)
    target = "https://one.example.test/?q=alpha&q=beta"
    ledger.append(kind="executing", recorded_epoch=1,
                  detail={"target_url": target, "method": "GET"},
                  campaign_fingerprint=ledger_fp)
    ledger.append(kind="phase31_runner_returned", recorded_epoch=2,
                  detail={"target_url": target, "method": "GET",
                          "requests_made": 1, "runner_status": "completed"},
                  campaign_fingerprint=ledger_fp)
    state = SchedulerState(
        campaign_id="camp-recovery-still-parked", program_id="fixture-program",
        mode="comprehensive", plan=plan,
        coverage=(AssetCoverage(asset=asset),), budgets={},
        approvals=({"status": "approved", "fingerprint": approval_fp,
                    "asset": asset,
                    "capability_id":
                        "controlled_duplicate_parameter_observation",
                    "operation": {"root": str(root)}},),
        parked=(
            {"opid": "opid-recovered", "asset": asset,
             "capability_id": "controlled_duplicate_parameter_observation",
             "kind": "approval", "waiting_on": approval_fp},
            {"opid": "opid-other", "asset": asset,
             "capability_id": "controlled_principal_object_observation",
             "kind": "input", "waiting_on": "ireq-other"},))
    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=tmp_path)
    assert scheduler._absorb_ledger_executions(state) == 1
    assert [p["opid"] for p in state.parked] == ["opid-other"]
    assert state.coverage[0].state == "waiting_for_input"
    assert state.coverage[0].waiting_on == "ireq-other"
    assert state.coverage[0].state != "assessed_no_supported_finding"


def test_retention_recovery_restores_response_and_family_evidence(
        tmp_path: Path) -> None:
    from agent.multi_class_research import capture_family_evidence
    from agent.response_observation import capture_response_observation
    asset = "one.example.test"
    capability = "controlled_duplicate_parameter_observation"
    target = "https://one.example.test/?q=alpha&q=beta"
    plan = _plan({asset: [_action(asset, capability,
                                  family="parameter_pollution")]})
    action = plan["assets"][0]["actions"][0]
    fingerprint = operation_fingerprint(asset, action)
    root = tmp_path / "prepared"
    root.mkdir()
    (root / "prepared_campaign.json").write_text(json.dumps({
        "program_id": "fixture-program", "capability_id": capability,
        "target_url": target, "research_stage": "stage_a",
        "hostname": asset, "operation_identity": fingerprint,
        "evidence_dependencies": [],
        "dossier": {"capability": {"credential_reference": ""}},
    }), encoding="utf-8")
    (root / "issued_context.json").write_text(json.dumps({
        "auth_id": "auth-recovery", "target_url": target,
    }), encoding="utf-8")
    response = capture_response_observation(
        root, asset=asset, capability_id=capability, target_url=target,
        request_id="req-recovery", mission_id="mission-recovery",
        authorization_id="auth-recovery", program_id="fixture-program",
        evidence_lines=["GET /?q=alpha&q=beta -> 200",
                        "Content-Type: text/plain", "Content-Length: 2",
                        "Body preview (2 chars): ok"])
    assert response is not None
    capture_family_evidence(
        root, asset=asset, capability_id=capability, target_url=target,
        request_id="req-recovery", mission_id="mission-recovery",
        authorization_id="auth-recovery", program_id="fixture-program",
        operation_fingerprint=fingerprint,
        results=[{"family": "parameter_pollution", "status": "not_indicated",
                  "facts": {"response_status": 200}}])
    from tests.fixtures.campaign_records import ensure_campaign_record
    ledger_fingerprint = ensure_campaign_record(root, "camp-ledger")
    ledger = CampaignLedger(root / "campaign_manager", "camp-ledger")
    ledger.append(kind="created", recorded_epoch=1, detail={},
                  campaign_fingerprint=ledger_fingerprint)
    ledger.append(kind="executing", recorded_epoch=2,
                  detail={"target_url": target, "method": "GET"},
                  campaign_fingerprint=ledger_fingerprint)
    ledger.append(kind="evidence_retained", recorded_epoch=2,
                  detail={"authorization_id": "auth-recovery",
                          "mission_id": "mission-recovery",
                          "observation_count": 1,
                          "persisted_path": response["record"]},
                  campaign_fingerprint=ledger_fingerprint)
    state = SchedulerState(
        campaign_id="camp-retention-recovery", program_id="fixture-program",
        mode="comprehensive", plan=plan,
        coverage=(AssetCoverage(asset=asset),), approvals=({
            "status": "approved", "fingerprint": fingerprint, "asset": asset,
            "capability_id": capability,
            "operation": {"root": str(root)}},))
    scheduler = CampaignScheduler(
        campaign_id="camp-retention-recovery", data_dir=tmp_path)
    absorbed = scheduler._absorb_ledger_executions(state)
    assert absorbed == 1, json.dumps({
        "verified_events": scheduler._verified_ledger_events(root),
        "fingerprint": fingerprint,
        "operation_fingerprint": operation_fingerprint(asset, action),
    }, default=str)
    recovered = state.observations[-1]
    assert recovered.kind == "observation"
    assert recovered.detail["evidence_classification"] == "verified_live"
    assert recovered.detail["family_evidence"]["program_id"] == "fixture-program"
    assert recovered.detail["normalized_body_digest"]
    assert state.attempts
    assert state.capability_requests[
        asset + "|" + capability] == 1


def test_tampered_ledger_is_not_recovery_evidence(tmp_path: Path) -> None:
    root = tmp_path / "prepared"
    from tests.fixtures.campaign_records import ensure_campaign_record
    ledger_fingerprint = ensure_campaign_record(root, "camp-ledger")
    ledger = CampaignLedger(root / "campaign_manager", "camp-ledger")
    ledger.append(kind="created", recorded_epoch=1, detail={},
                  campaign_fingerprint=ledger_fingerprint)
    ledger.append(kind="executing", recorded_epoch=2,
                  detail={"target_url": "https://one.example.test/"},
                  campaign_fingerprint=ledger_fingerprint)
    path = root / "campaign_manager" / "camp-ledger" / "events.jsonl"
    events = [json.loads(line) for line in path.read_text().splitlines()]
    events[0]["detail"]["target_url"] = "https://attacker.invalid/"
    path.write_text("\n".join(json.dumps(event) for event in events) + "\n")
    state = SchedulerState(
        campaign_id="camp-tampered-ledger", program_id="fixture-program",
        mode="comprehensive", plan=_plan({}), approvals=({
            "status": "approved", "asset": "one.example.test",
            "capability_id": "controlled_duplicate_parameter_observation",
            "fingerprint": "fp", "operation": {"root": str(root)}},))
    scheduler = CampaignScheduler(
        campaign_id="camp-tampered-ledger", data_dir=tmp_path)
    assert scheduler._absorb_ledger_executions(state) == 0
    assert not state.observations


def test_credentialed_expired_envelope_refresh_preserves_principal(
        tmp_path: Path) -> None:
    from agent.campaign_preparation import (
        issue_operation, prepare_campaign, record_execution_approval,
        refresh_recorded_issuance)
    from tests.test_independent_reproduction import (
        CREDENTIAL_A, CREDENTIAL_B, _write_credentials)
    data_dir = tmp_path / "data"
    program = _program()
    evidence = _evidence()
    (data_dir / "programs").mkdir(parents=True)
    (data_dir / "programs" / "127001.json").write_text(
        json.dumps(program), encoding="utf-8")
    _write_credentials(tmp_path / "secure" / "credentials")
    prepared = prepare_campaign(
        data_dir=data_dir, program=program,
        program_path=data_dir / "programs" / "127001.json",
        evidence=evidence,
        capability_id="controlled_principal_differential_observation",
        target_inputs={"hostname": "127.0.0.1", "target_path": "/",
                       "second_principal_reference": CREDENTIAL_B},
        current_epoch=int(time.time()), credential_reference=CREDENTIAL_A)
    root = Path(prepared.root)
    issue_operation(
        root, approval_reference="approve-expired-credential",
        authorization_reference="authorize-expired-credential",
        credential_reference=CREDENTIAL_A,
        issued_epoch=int(time.time()) - 7200)
    record_execution_approval(
        root, approval_reference="final-expired-credential")
    refreshed = refresh_recorded_issuance(root)
    assert refreshed["refreshed"] is True, refreshed
    issued = json.loads((root / "live_authorization.json").read_text(
        encoding="utf-8"))
    assert issued["credential_reference"] == CREDENTIAL_A


def test_noncached_scope_fetch_is_normalized_for_execution(tmp_path: Path, monkeypatch) -> None:
    from agent.autonomous_launch import read_scope_evidence
    program = _program()
    evidence = dataclasses.replace(_evidence(), program_id="")
    monkeypatch.setattr(
        "agent.campaign_preparation.HackerOnePublicScopeSource.fetch",
        lambda self, handle: evidence)
    current = read_scope_evidence(tmp_path, program, handle="local-reproduction")
    assert current.program_id == program["program_id"]
    root = tmp_path / "prepared"
    root.mkdir()
    (root / "authoritative_scope_evidence.json").write_text(
        json.dumps(current.to_dict()), encoding="utf-8")
    validate_root_current_scope(
        root=root, program=program, evidence=current, asset="127.0.0.1")


def test_scope_revocation_requires_fresh_preparation(tmp_path: Path) -> None:
    root = tmp_path / "prepared"
    root.mkdir()
    evidence = _evidence()
    (root / "authoritative_scope_evidence.json").write_text(
        json.dumps(evidence.to_dict()), encoding="utf-8")
    program = _program()
    validate_root_current_scope(
        root=root, program=program, evidence=evidence, asset="127.0.0.1")
    revoked = dataclasses.replace(evidence, assets=())
    with pytest.raises(AuthorizationMissing):
        validate_root_current_scope(
            root=root, program=program, evidence=revoked, asset="127.0.0.1")
    incomplete = dataclasses.replace(evidence, complete=False)
    with pytest.raises(AuthorizationMissing):
        validate_root_current_scope(
            root=root, program=program, evidence=incomplete, asset="127.0.0.1")


@pytest.mark.parametrize("destination", [
    "http://169.254.169.254/latest/meta-data",
    "http://127.0.0.1/callback", "http://2130706433/callback",
    "http://0x7f000001/callback", "http://0x7f.0.0.1/callback",
    "http://0x7f.1/callback", "http://10.0.0.1/callback",
    "http://localhost/callback", "http://user:pass@example.com/callback",
])
def test_forbidden_fetch_destinations_are_refused(destination: str) -> None:
    with pytest.raises(PreparationRefusal):
        build_target_url(
            hostname="example.com",
            capability_id="controlled_server_side_fetch_observation",
            inputs={"url_key": "next", "url_value": destination,
                    "target_path": "/fetch"})


def test_public_fetch_destination_is_bounded_and_exact() -> None:
    target = build_target_url(
        hostname="example.com",
        capability_id="controlled_server_side_fetch_observation",
        inputs={"url_key": "next", "url_value": "https://example.org/callback",
                "target_path": "/fetch",
                "allowed_fetch_hosts": ["example.org"]})
    assert target == ("https://example.com/fetch?next=" +
                      "https%3A%2F%2Fexample.org%2Fcallback")


def test_reflected_url_is_not_a_server_fetch_indicator() -> None:
    supplied = "https://example.org/callback"
    target = build_target_url(
        hostname="example.com",
        capability_id="controlled_server_side_fetch_observation",
        inputs={"url_key": "next", "url_value": supplied,
                "target_path": "/fetch",
                "allowed_fetch_hosts": ["example.org"]})
    evidence = SimpleNamespace(evidence_collected=[
        "Content-Type: text/plain",
        "Body preview (%d chars): %s" % (len(supplied), supplied),
    ])
    fetch = _analyze_fetch_response(evidence, target)
    assert fetch["reflection_only"] is True
    assert fetch["server_fetch_indicated"] is False
    results = analyze_family_evidence(
        action={"capability_id": "controlled_server_side_fetch_observation",
                "resolved_inputs": {"url_value": supplied}},
        body=supplied, fetch_analysis=fetch,
        response_observation={"status_code": 200})
    ssrf = next(result for result in results if result["family"] == "ssrf")
    assert ssrf["indicator_observed"] is False
    assert ssrf["status"] == "not_indicated"


def test_redirect_and_target_secrets_are_not_durable(tmp_path: Path) -> None:
    from agent.response_observation import capture_response_observation
    secret = "raw-oauth-session-secret"
    record = capture_response_observation(
        tmp_path, asset="one.example.test",
        capability_id="controlled_duplicate_parameter_observation",
        target_url="https://one.example.test/start", request_id="req-location",
        mission_id="mission-location", authorization_id="auth-location",
        program_id="fixture-program",
        evidence_lines=[
            "GET /start -> 302", "Location: https://user:pass@example.test/cb?session=" + secret,
            "Server: sk-probe-0123456789abcdef",
            "Content-Type: text/html", "Content-Length: 0",
        ])
    assert record is not None
    text = Path(record["record"]).read_text(encoding="utf-8")
    assert secret not in text
    assert "user:pass" not in text
    assert "sk-probe-0123456789abcdef" not in text
    assert capture_response_observation(
        tmp_path, asset="one.example.test",
        capability_id="controlled_duplicate_parameter_observation",
        target_url="https://one.example.test/?session=" + secret,
        request_id="req-secret-target", mission_id="mission-location",
        authorization_id="auth-location", program_id="fixture-program",
        evidence_lines=["GET /start -> 200", "Content-Length: 0"]) is None


def test_bearer_and_basic_credentials_are_redacted() -> None:
    from agent.secret_redaction import redact_secrets
    for text in (
            "Authorization: Bearer synthetic_fixture_opaqueSecret123",
            "authorization: basic synthetic_fixture_dXNlcjpwYXNz",
            "{\"error\": \"BeArEr synthetic_fixture_opaqueSecret123\"}"):
        redacted = redact_secrets(text)
        assert "opaqueSecret123" not in redacted
        assert "dXNlcjpwYXNz" not in redacted
        assert "redacted:secret-shaped" in redacted


def test_controlled_evidence_serialization_drops_cookie_secrets() -> None:
    from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
    from agent.controlled_execution import ControlledOperationCategory
    secret = "raw-session-secret"
    result = EvidenceResult(
        result_id="res-req-http_get_evidence_check",
        controlled_request_id="req", bounded_plan_id="plan",
        program_id="fixture-program",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="fixture", status=EvidenceResultStatus.COMPLETED,
        evidence_collected=[
            "Set-Cookie: session=%s; HttpOnly; Secure; SameSite=lax" % secret,
            "Location: https://example.test/callback?code=" + secret,
            "Content-Type: text/html",
        ])
    serialized = json.dumps(result.to_dict())
    assert secret not in serialized
    assert "Set-Cookie" not in serialized.lower()
    assert "Location" not in serialized
    assert "Content-Type: text/html" in serialized


def test_phase64_blocked_result_cannot_be_persisted_as_evidence(
        tmp_path: Path) -> None:
    from agent.controlled_evidence import EvidenceResultStatus
    from agent.controlled_execution import ControlledOperationCategory
    from agent.phase64_execution_record import (
        Phase64ExecutionRecordError, Phase64ExecutionState,
        Phase64ExecutionStore)
    record = type("Record", (), {
        "state": Phase64ExecutionState.EXECUTING,
        "request_id": "req", "bounded_plan_id": "plan",
        "program_id": "fixture-program",
    })()
    request = type("Request", (), {
        "request_id": "req",
        "operation_category": ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
    })()
    evidence = type("Evidence", (), {
        "status": EvidenceResultStatus.BLOCKED,
        "controlled_request_id": "req", "bounded_plan_id": "plan",
        "program_id": "fixture-program",
        "operation_category": request.operation_category,
    })()
    with pytest.raises(Phase64ExecutionRecordError):
        Phase64ExecutionStore(tmp_path).record_evidence(
            record, evidence, workflow=type("Workflow", (), {})(),
            request=request)


def test_scheduler_rejects_mismatched_state_identity(tmp_path: Path) -> None:
    from agent.campaign_scheduler import SchedulerState
    other = SchedulerState(
        campaign_id="camp-other", program_id="fixture-program", mode="coverage")
    other_path = tmp_path / "autonomous_campaigns" / "camp-expected" / "state.json"
    other_path.parent.mkdir(parents=True)
    other_path.write_text(json.dumps(other.to_dict()), encoding="utf-8")
    with pytest.raises(ValueError):
        CampaignScheduler(
            campaign_id="camp-expected", data_dir=tmp_path).load_state()
    with pytest.raises(ValueError):
        CampaignScheduler(
            campaign_id="camp-expected", data_dir=tmp_path)._persist(other)


def test_reference_and_campaign_id_secret_and_path_guards(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        _operator_reference("sk-probe-0123456789abcdef", "approval")
    with pytest.raises(ValueError):
        _operator_reference("Bearer secret", "authorization")
    for campaign_id in ("../other", "/absolute", "..", "C:\\other"):
        with pytest.raises(ValueError):
            CampaignScheduler(campaign_id=campaign_id, data_dir=tmp_path)
    from agent.campaign_journal import CampaignJournal
    from agent.campaign_manager import CampaignRegistry, LedgerError
    for campaign_id in ("..", "victim.", "C:other", "CON"):
        with pytest.raises(ValueError):
            CampaignScheduler(campaign_id=campaign_id, data_dir=tmp_path)
        with pytest.raises(LedgerError):
            CampaignLedger(tmp_path, campaign_id)
        with pytest.raises(LedgerError):
            CampaignRegistry(tmp_path).path_for(campaign_id)
        with pytest.raises(Exception):
            CampaignJournal(tmp_path, campaign_id)


def test_reproduction_error_responses_are_inconclusive() -> None:
    from agent.independent_reproduction import INCONCLUSIVE, _compare
    candidate = {
        "comparison": {"fields": ["normalized_body_digest"]},
        "evidence": [{"normalized_body_digest": "a"},
                     {"normalized_body_digest": "b"}],
    }
    request = {"verification_request_id": "ver-errors"}
    steps = [{"response": {"status_code": 500, "body_digest": "a",
                           "normalized_body_digest": "a", "body_length": 1}},
             {"response": {"status_code": 500, "body_digest": "b",
                           "normalized_body_digest": "b", "body_length": 2}}]
    outcome = _compare(candidate, request, steps, 1, 2)
    assert outcome["status"] == INCONCLUSIVE
    steps[1]["response"]["status_code"] = 429
    steps[1]["response"]["normalized_body_digest"] = "a"
    outcome = _compare(candidate, request, steps, 1, 2)
    assert outcome["status"] == INCONCLUSIVE


def test_outcome_cannot_be_relabeled_to_another_request(
        tmp_path: Path, fixture_app) -> None:
    from tests.test_independent_reproduction import (
        _execute_second, _original_candidate, _request)
    candidate, references = _original_candidate(tmp_path)
    request = _request(candidate, references)
    outcome = _execute_second(tmp_path, request)
    assert outcome["status"] == "SUPPORTED"
    scheduler = CampaignScheduler(
        campaign_id="camp-original-reproduction", data_dir=tmp_path)
    assert scheduler._real_outcome_is_admissible(outcome, request) is True
    substituted = dict(request, verification_request_id="ver-other-attempt")
    assert scheduler._real_outcome_is_admissible(
        outcome, substituted) is False
    wrong_reference = dict(request, approval_reference="approve-not-approved")
    assert scheduler._real_outcome_is_admissible(
        outcome, wrong_reference) is False


def test_nonterminal_outcome_count_tampering_is_rejected(tmp_path: Path, fixture_app) -> None:
    from tests.test_independent_reproduction import (
        _execute_second, _original_candidate, _request)
    candidate, references = _original_candidate(tmp_path)
    request = _request(candidate, references)
    outcome = _execute_second(tmp_path, request)
    tampered = dict(outcome, status="INCONCLUSIVE", requests_executed=999)
    scheduler = CampaignScheduler(
        campaign_id="camp-original-reproduction", data_dir=tmp_path)
    assert scheduler._real_outcome_is_admissible(tampered, request) is False


def test_dependency_permutation_does_not_change_approval_fingerprint() -> None:
    first = _action("one.example.test", "controlled_reflection_context_observation",
                    family="xss_reflection")
    second = dict(first)
    first["dependencies"] = ["obs-b", "obs-a"]
    second["dependencies"] = ["obs-a", "obs-b"]
    assert operation_fingerprint("one.example.test", first) == \
        operation_fingerprint("one.example.test", second)


def test_revision_crash_reconciles_observation_from_valid_artifact(
        tmp_path: Path) -> None:
    from agent.multi_class_research import (
        capture_family_evidence, refresh_family_differential_evidence)
    record = capture_family_evidence(
        tmp_path, asset="one.example.test",
        capability_id="controlled_evidence_parameter_observation",
        target_url="https://one.example.test/?next=https%3A%2F%2Ftwo.example.test",
        request_id="req-crash", mission_id="mission-crash",
        authorization_id="auth-crash", program_id="fixture-program",
        operation_fingerprint="opfp-crash", behavior_class="open_redirect",
        results=[{"family": "open_redirect", "status": "inconclusive",
                  "facts": {"comparison_verdict": "INDETERMINATE"}}])
    revised = refresh_family_differential_evidence(
        tmp_path, evidence_id=record["evidence_id"],
        differential_results=[{
            "kind": "value_differential", "verdict": "DELTA",
            "asset": "one.example.test",
            "comparison": {"verdict": "DELTA",
                           "field_deltas": [{"field": "redirect_target"}]},
            "baseline": {"redirect_target": "https://example.org/old"},
            "probe": {"program_id": "fixture-program",
                      "target_url": ("https://one.example.test/?next=" +
                                     "https%3A%2F%2Ftwo.example.test"),
                      "redirect_target": "https://example.org/new"},
        }])
    assert revised is not None
    observation = Observation(
        observation_id="obs-crash", asset="one.example.test",
        capability_id="controlled_evidence_parameter_observation",
        kind="observation", statement="fixture", provenance="fixture",
        confidence="observed", request_cost=1,
        detail={"family_evidence": record})
    state = SchedulerState(
        campaign_id="camp-revision-crash", program_id="fixture-program",
        mode="comprehensive", plan=_plan({}), observations=(observation,),
        approvals=({"status": "approved", "operation": {"root": str(tmp_path)}},))
    scheduler = CampaignScheduler(
        campaign_id="camp-revision-crash", data_dir=tmp_path)
    # The artifact was replaced before scheduler state was persisted.  The next
    # refresh writes no second revision but reconciles the stale projection.
    scheduler._refresh_family_differentials(state)
    projected = state.observations[0].detail["family_evidence"]
    assert projected["evidence_digest"] == revised["evidence_digest"]
    assert not any(event.get("event") == "family_evidence_revised"
                   for event in state.events)
