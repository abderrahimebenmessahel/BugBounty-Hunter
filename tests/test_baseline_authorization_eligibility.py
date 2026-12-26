"""Offline Phase 53 coverage for non-authorizing baseline eligibility."""
from __future__ import annotations

from dataclasses import replace
import json

import pytest

from agent.baseline_approval import record_baseline_approval_decision
from agent.baseline_authorization_eligibility import (
    BaselineAuthorizationEligibility, BaselineEligibilityError,
    derive_baseline_authorization_eligibility,
)
from agent.baseline_observation import BaselineApprovalState
from agent.research_state_kernel import ResearchStateRepository
from models.program import Platform
from tests.test_baseline_approval import REQUESTED_AT, requested
from tests.test_baseline_observation import PROGRAM_ID, validator

GRANTED_AT = "2026-09-08T12:01:00+00:00"


def granted(tmp_path):
    repo, record, values = requested(tmp_path)
    program, intent, case, mission, packet, package = values
    decision = record_baseline_approval_decision(
        repository=repo, program=program, scope_validator=validator(program), prior_record=record,
        intent=intent, test_case=case, mission=mission, packet=packet, package=package,
        decision=BaselineApprovalState.APPROVAL_GRANTED, decided_at=GRANTED_AT,
        approver_reference="human-operator-fixture",
    )
    return repo, decision, values


def eligibility(repo, record, values):
    program, intent, case, mission, packet, package = values
    return derive_baseline_authorization_eligibility(
        repository=repo, program=program, scope_validator=validator(program), intent=intent,
        test_case=case, mission=mission, packet=packet, package=package, approval_record=record,
    )


def test_granted_approval_derives_exact_deterministic_non_authorizing_eligibility(tmp_path):
    repo, record, values = granted(tmp_path)
    first = eligibility(repo, record, values)
    second = eligibility(ResearchStateRepository(tmp_path, PROGRAM_ID), record, values)
    assert first == second and isinstance(first, BaselineAuthorizationEligibility)
    assert (first.target_url, first.exact_path, first.asset_type, first.method, first.credential_policy) == (
        "https://hackerone.com/mcp", "/mcp", "other", "GET", "NONE")
    assert first.approval_decision is BaselineApprovalState.APPROVAL_GRANTED
    assert first.execution_authorized is False
    assert not hasattr(first, "live_authorization") and not hasattr(first, "provenance")


@pytest.mark.parametrize("decision", [BaselineApprovalState.APPROVAL_REQUESTED, BaselineApprovalState.APPROVAL_REJECTED])
def test_non_granted_approval_is_not_eligible(tmp_path, decision):
    repo, record, values = requested(tmp_path)
    if decision is BaselineApprovalState.APPROVAL_REJECTED:
        program, intent, case, mission, packet, package = values
        record = record_baseline_approval_decision(
            repository=repo, program=program, scope_validator=validator(program), prior_record=record,
            intent=intent, test_case=case, mission=mission, packet=packet, package=package,
            decision=decision, decided_at=GRANTED_AT, approver_reference="human-operator-fixture")
    with pytest.raises(BaselineEligibilityError):
        eligibility(repo, record, values)


@pytest.mark.parametrize("field,value", [
    ("target_url", "https://hackerone.com/other"), ("exact_path", "/other"),
    ("operation", "POST"), ("intent_id", "other-intent"), ("mission_id", "other-mission"),
    ("mission_package_id", "other-package"), ("approval_packet_id", "other-packet"),
    ("test_case_id", "other-case"),
])
def test_tampered_or_mismatched_record_fails_closed(tmp_path, field, value):
    repo, record, values = granted(tmp_path)
    data = json.loads(repo.path.read_text())
    data["records"][1][field] = value
    repo.path.write_text(json.dumps(data))
    with pytest.raises(BaselineEligibilityError):
        eligibility(repo, record, values)


def test_stale_scope_cross_program_and_platform_source_mismatch_fail_closed(tmp_path):
    repo, record, values = granted(tmp_path)
    program, intent, case, mission, packet, package = values
    with pytest.raises(BaselineEligibilityError):
        derive_baseline_authorization_eligibility(repository=repo, program=program,
            scope_validator=validator(program), intent=replace(intent, scope_snapshot_fingerprint="stale"),
            test_case=case, mission=mission, packet=packet, package=package, approval_record=record)
    with pytest.raises(BaselineEligibilityError):
        derive_baseline_authorization_eligibility(repository=ResearchStateRepository(tmp_path, "other"), program=program,
            scope_validator=validator(program), intent=intent, test_case=case, mission=mission, packet=packet,
            package=package, approval_record=record)
    program.platform = Platform.BUGCROWD
    with pytest.raises(BaselineEligibilityError):
        eligibility(repo, record, values)


def test_invalid_temporal_state_and_candidate_isolation_fail_closed(tmp_path):
    repo, record, values = requested(tmp_path)
    program, intent, case, mission, packet, package = values
    early = record_baseline_approval_decision(
        repository=repo, program=program, scope_validator=validator(program), prior_record=record,
        intent=intent, test_case=case, mission=mission, packet=packet, package=package,
        decision=BaselineApprovalState.APPROVAL_GRANTED, decided_at="2026-09-08T11:59:00+00:00",
        approver_reference="human-operator-fixture")
    with pytest.raises(BaselineEligibilityError):
        eligibility(repo, early, values)
    assert not hasattr(early, "candidate_id")
    source = open(__import__("agent.baseline_authorization_eligibility", fromlist=["x"]).__file__, encoding="utf-8").read()
    for banned in ("LiveAuthorization(", "ControlledExecutionGate(", "import requests", "import httpx", "import socket"):
        assert banned not in source
