"""Offline Phase 52 tests for the durable baseline approval representation."""
from __future__ import annotations

from dataclasses import replace
import json

import pytest

from agent.baseline_approval import (
    BaselineApprovalError, BaselineApprovalRecord, record_baseline_approval_decision,
    replay_baseline_approval_records, request_baseline_approval,
)
from agent.baseline_observation import (
    BaselineApprovalState, build_baseline_approval_packet, build_baseline_mission_package,
    build_baseline_observation_mission, build_baseline_security_test_case,
)
from agent.research_state_kernel import ResearchEventType, ResearchStateRepository
from tests.test_baseline_observation import PROGRAM_ID, intent, program13, validator

REQUESTED_AT = "2026-09-08T12:00:00+00:00"


def chain():
    program = program13(); baseline_intent = intent(program=program); case = build_baseline_security_test_case(baseline_intent)
    mission = build_baseline_observation_mission(baseline_intent, case)
    packet = build_baseline_approval_packet(baseline_intent, case, mission)
    package = build_baseline_mission_package(baseline_intent, case, mission, packet)
    return program, baseline_intent, case, mission, packet, package


def requested(tmp_path):
    program, baseline_intent, case, mission, packet, package = chain()
    repo = ResearchStateRepository(tmp_path, PROGRAM_ID)
    record = request_baseline_approval(repository=repo, program=program, scope_validator=validator(program),
        intent=baseline_intent, test_case=case, mission=mission, packet=packet, package=package, requested_at=REQUESTED_AT)
    return repo, record, (program, baseline_intent, case, mission, packet, package)


def test_requested_record_is_durable_exact_and_replays(tmp_path):
    repo, record, values = requested(tmp_path)
    assert record.decision is BaselineApprovalState.APPROVAL_REQUESTED
    assert record.execution_authorized is False and record.approver_reference is None
    assert (record.asset, record.asset_type, record.target_url, record.exact_path, record.operation) == (
        "https://hackerone.com/mcp", "other", "https://hackerone.com/mcp", "/mcp", "GET")
    assert replay_baseline_approval_records(ResearchStateRepository(tmp_path, PROGRAM_ID)) == (record,)
    assert ResearchStateRepository(tmp_path, PROGRAM_ID).load_snapshot().revision == 1
    assert ResearchStateRepository(tmp_path, PROGRAM_ID).load_events()[0].event_type is ResearchEventType.APPROVAL_REQUESTED


def test_duplicate_cross_program_and_stale_scope_fail_closed(tmp_path):
    repo, _, values = requested(tmp_path)
    program, baseline_intent, case, mission, packet, package = values
    with pytest.raises(BaselineApprovalError):
        request_baseline_approval(repository=repo, program=program, scope_validator=validator(program),
            intent=baseline_intent, test_case=case, mission=mission, packet=packet, package=package, requested_at=REQUESTED_AT)
    other = ResearchStateRepository(tmp_path, "other")
    with pytest.raises(BaselineApprovalError):
        request_baseline_approval(repository=other, program=program, scope_validator=validator(program),
            intent=baseline_intent, test_case=case, mission=mission, packet=packet, package=package, requested_at=REQUESTED_AT)
    with pytest.raises(BaselineApprovalError):
        request_baseline_approval(repository=repo, program=program, scope_validator=validator(program),
            intent=replace(baseline_intent, scope_snapshot_fingerprint="stale"), test_case=case, mission=mission,
            packet=packet, package=package, requested_at="2026-09-08T12:00:01+00:00")


def test_tamper_and_broken_event_linkage_are_detected(tmp_path):
    repo, _, _ = requested(tmp_path)
    data = json.loads(repo.path.read_text())
    data["records"][0]["exact_path"] = "/other"
    repo.path.write_text(json.dumps(data))
    with pytest.raises(ValueError): replay_baseline_approval_records(repo)
    repo, _, _ = requested(tmp_path / "event")
    data = json.loads(repo.path.read_text())
    data["events"][0]["references"] = []
    repo.path.write_text(json.dumps(data))
    with pytest.raises(ValueError): replay_baseline_approval_records(repo)


def test_mismatched_chain_and_invalid_transitions_are_rejected(tmp_path):
    repo, record, values = requested(tmp_path)
    program, baseline_intent, case, mission, packet, package = values
    with pytest.raises(BaselineApprovalError):
        request_baseline_approval(repository=repo, program=program, scope_validator=validator(program),
            intent=baseline_intent, test_case=case, mission=mission, packet=packet,
            package=replace(package, exact_path="/other"), requested_at="2026-09-08T12:00:01+00:00")
    with pytest.raises(BaselineApprovalError):
        record_baseline_approval_decision(repository=repo, program=program, scope_validator=validator(program),
            prior_record=record, intent=baseline_intent, test_case=case, mission=mission, packet=packet, package=package,
            decision=BaselineApprovalState.APPROVAL_REQUESTED, decided_at="2026-09-08T12:01:00+00:00", approver_reference="operator")
    with pytest.raises(BaselineApprovalError):
        record_baseline_approval_decision(repository=repo, program=program, scope_validator=validator(program),
            prior_record=record, intent=baseline_intent, test_case=case, mission=mission, packet=packet, package=package,
            decision=BaselineApprovalState.APPROVAL_REJECTED, decided_at="not-a-time", approver_reference="operator")


def test_baseline_record_cannot_be_a_candidate_approval_or_authority(tmp_path):
    repo, record, _ = requested(tmp_path)
    assert not hasattr(record, "candidate_id")
    assert not hasattr(record, "authorization_reference")
    assert record.execution_authorized is False
    with pytest.raises(Exception):
        record.execution_authorized = True
    source = open(__import__("agent.baseline_approval", fromlist=["x"]).__file__, encoding="utf-8").read()
    for banned in ("import requests", "import httpx", "import socket", "LiveAuthorization(", "ControlledExecutionGate("):
        assert banned not in source
