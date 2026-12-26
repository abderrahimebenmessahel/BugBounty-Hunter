"""Offline tests for durable mission-wide one-shot execution claims."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import time

import pytest

from agent.approval_gate import AuthorizationDecision, DecisionType
from agent.controlled_evidence import ControlledEvidenceExecutor
from agent.controlled_execution import ControlledOperationCategory, ControlledResearchRequest
from agent.dynamic_discovery import DynamicDiscoveryEngine, NavigationPolicy, SessionLifecyclePolicy, SingleActiveSessionGuard
from agent.live_authorization import validate_live_authorization
from agent.live_dynamic_discovery import LiveDynamicDiscoveryError, LiveDynamicDiscoveryRunner
from agent.mission_control import MissionPlan, MissionProvenance, MissionStateEnum, create_live_mission_state, transition_mission_state
from agent.mission_execution_ledger import MissionExecutionLedger, MissionExecutionLedgerError
from agent.research_planning import EvidenceReference, EvidenceType
from ingestion.transport import PROVENANCE_TOKEN_FACTORY
from models.scope import Scope, ScopeAsset
from scope_validator import ScopeValidator


URL = "https://ledger.test/approved"
PROGRAM = "ledger-program"


def _auth(program=PROGRAM):
    return validate_live_authorization(
        program, "tc-ledger", "http_get_evidence_check", "ledger.test", "human-ledger",
        allowed_paths=("/approved",), human_approval_recorded=True, max_requests=2,
        expiration_epoch=int(time.time()) + 300)


def _mission(auth, mission_id="mission-a"):
    plan = MissionPlan(mission_id, auth.program_id, URL, "ledger scope",
                       MissionProvenance.LIVE_REAL, {"max_requests": 2}, ("stop",), "operator")
    state = create_live_mission_state(plan)
    for next_state in (MissionStateEnum.APPROVAL_REQUIRED, MissionStateEnum.APPROVED,
                       MissionStateEnum.AUTHORIZATION_REQUIRED, MissionStateEnum.AUTHORIZED,
                       MissionStateEnum.EXECUTABLE):
        state = transition_mission_state(state, next_state, "fixture")
    return state


def _request(url=URL, program=PROGRAM):
    return ControlledResearchRequest(
        request_id="req-ledger", bounded_plan_id="plan-ledger", program_id=program,
        decision=DecisionType.APPROVED, reviewer="operator", decision_rationale="approved",
        authorization_decision=AuthorizationDecision.AUTHORIZED, authorization_rationale="authorized",
        title="ledger", description="read only", category="security_test_execution", priority="low", rationale="fixture",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={"test_case_id": "tc-ledger"},
        evidence_references=[EvidenceReference(EvidenceType.SOURCE_FACT, "url", url, program)],
        authorized_scope_summary="exact ledger.test approved", applicable_restrictions=["read only"],
        provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "ledger"))


def test_first_claim_allows_then_same_process_duplicate_rejects(tmp_path):
    ledger, auth, mission, request = MissionExecutionLedger(tmp_path), _auth(), _mission(_auth()), _request()
    claim = ledger.claim(mission, auth, request)
    assert claim.mission_id == mission.plan.mission_id
    with pytest.raises(MissionExecutionLedgerError, match="duplicate_request_identity"):
        ledger.claim(mission, auth, request)
    audit_files = list((tmp_path / "execution_ledger_rejections").glob("*.json"))
    assert len(audit_files) == 1
    assert "duplicate_request_identity" in audit_files[0].read_text(encoding="utf-8")


def test_fresh_ledger_instance_and_restart_cannot_bypass(tmp_path):
    auth, mission, request = _auth(), _mission(_auth()), _request()
    MissionExecutionLedger(tmp_path).claim(mission, auth, request)
    with pytest.raises(MissionExecutionLedgerError, match="duplicate_request_identity"):
        MissionExecutionLedger(tmp_path).claim(mission, auth, request)


def test_different_request_mission_and_program_do_not_collide(tmp_path):
    ledger, auth, mission, request = MissionExecutionLedger(tmp_path), _auth(), _mission(_auth()), _request()
    ledger.claim(mission, auth, request)
    assert ledger.claim(mission, auth, _request("https://ledger.test/approved/other")).identity_digest
    assert ledger.claim(_mission(auth, "mission-b"), auth, request).identity_digest
    auth_b = _auth("ledger-program-b")
    assert ledger.claim(_mission(auth_b, "mission-c"), auth_b, _request(program="ledger-program-b")).identity_digest


def test_missing_root_corrupt_and_inconsistent_ledgers_fail_closed(tmp_path):
    with pytest.raises(MissionExecutionLedgerError, match="ledger_root_missing"):
        MissionExecutionLedger(tmp_path / "missing")
    ledger, auth, mission, request = MissionExecutionLedger(tmp_path), _auth(), _mission(_auth()), _request()
    claim = ledger.build_claim(mission, auth, request)
    path = tmp_path / "execution_ledger" / f"{claim.identity_digest}.json"
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(MissionExecutionLedgerError, match="ledger_corrupt"):
        ledger.claim(mission, auth, request)


def test_concurrent_claims_allow_exactly_one(tmp_path):
    ledger, auth, mission, request = MissionExecutionLedger(tmp_path), _auth(), _mission(_auth()), _request()
    def attempt():
        try:
            ledger.claim(mission, auth, request)
            return "claimed"
        except MissionExecutionLedgerError as exc:
            return exc.reason_code
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = sorted(pool.map(lambda _: attempt(), range(2)))
    assert results == ["claimed", "duplicate_request_identity"]


def test_duplicate_is_rejected_before_live_runner_budget_or_transport(tmp_path):
    auth, mission, request = _auth(), _mission(_auth()), _request()
    scope = ScopeValidator(); scope.load_scope(Scope(PROGRAM, [ScopeAsset(value="ledger.test")]))
    engine = DynamicDiscoveryEngine(
        program_id=PROGRAM, scope_validator=scope,
        navigation_policy=NavigationPolicy(frozenset({"ledger.test"})),
        lifecycle_policy=SessionLifecyclePolicy(1, 1, 1, 2, 2, 2, 10),
        session_guard=SingleActiveSessionGuard())
    ledger = MissionExecutionLedger(tmp_path)
    runner = LiveDynamicDiscoveryRunner(auth, engine, mission, ControlledEvidenceExecutor(), (request,), ledger)
    ledger.claim(mission, auth, request)
    with pytest.raises(LiveDynamicDiscoveryError) as exc:
        runner._canonical_transport(URL)
    assert exc.value.transport_error_code == "duplicate_request_identity"
    assert runner._live.requests_made == 0
    fresh_engine = DynamicDiscoveryEngine(
        program_id=PROGRAM, scope_validator=scope,
        navigation_policy=NavigationPolicy(frozenset({"ledger.test"})),
        lifecycle_policy=SessionLifecyclePolicy(1, 1, 1, 2, 2, 2, 10),
        session_guard=SingleActiveSessionGuard())
    fresh_runner = LiveDynamicDiscoveryRunner(
        auth, fresh_engine, mission, ControlledEvidenceExecutor(), (request,),
        MissionExecutionLedger(tmp_path))
    with pytest.raises(LiveDynamicDiscoveryError) as fresh_exc:
        fresh_runner._canonical_transport(URL)
    assert fresh_exc.value.transport_error_code == "duplicate_request_identity"
    assert fresh_runner._live.requests_made == 0
