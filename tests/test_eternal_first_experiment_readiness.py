"""Offline readiness proof: Eternal (persisted HackerOne program 2943)
through the canonical hunting path up to the Phase 31 boundary.

NO NETWORK: every HTTP boundary is mocked (bootstrap GET) or purely
offline parsing (parameter discovery).  No live target contact, no DNS,
no credentials.  Provenance tokens are synthetic fixtures minted from the
existing registered-transport factory solely to drive the fail-closed
gates offline; they authorize nothing real.

The REAL persisted scope of program 2943 (data/programs/2943.json) is
loaded from ProgramRepository for every gate/validator in this test.
"""
from __future__ import annotations

from dataclasses import replace
from unittest import mock

import pytest

from agent.approval_gate import DecisionType
from agent.controlled_evidence import ControlledEvidenceExecutor
from agent.hunting_bootstrap import BootstrapPlanningError
from agent.hunting_integration import IntegrationError, convert_approved_candidate
from agent.hunting_planner import plan_hunting_candidates
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
from agent.security_test_case import SecurityTestGenerator
from agent.live_authorization import validate_live_authorization
from agent.live_validation import LiveValidationRunner, LiveValidationStatus
from agent.mission_control import (
    MissionPlan, MissionProvenance, MissionStateEnum, create_live_mission_state,
    derive_mission_id, transition_mission_state,
)
from agent.workflow_orchestration import WorkflowOrchestrator, WorkflowState
from ingestion.transport import PROVENANCE_TOKEN_FACTORY
from scope_validator import AuthorizationResult, ScopeValidator
from state.program_repository import ProgramRepository

PROGRAM_ID = "2943"
IN_SCOPE_URL = "https://winecellar.zomato.com/"
IN_SCOPE_HOST = "winecellar.zomato.com"
OBSERVED_URL = "https://winecellar.zomato.com/search?q=known"
OUT_OF_SCOPE_URL = "https://www.zomatobook.com/"
REVIEWER = "offline-fixture-reviewer (not a real human decision)"
BODY = (f'<html><a href="{OBSERVED_URL}">search</a></html>')


class _Response:
    status_code = 200
    headers = {"Content-Type": "text/html"}

    def __init__(self, body: str):
        self._body = body.encode("utf-8")

    def iter_content(self, chunk_size):
        yield self._body

    def close(self):
        return None


def _real_program():
    program = ProgramRepository("data/programs").get(PROGRAM_ID)
    assert program is not None and program.scope is not None
    return program


def _real_validator(program):
    validator = ScopeValidator()
    validator.load_scope(program.scope)
    return validator


def _token():
    # Synthetic fixture provenance from the EXISTING registered factory;
    # drives the fail-closed gates offline, authorizes nothing real.
    return PROVENANCE_TOKEN_FACTORY.create(
        "HttpHackerOneScopeTransport", "eternal-offline-readiness-fixture")


def _canonical_workflow_to_evidence(program, orchestrator):
    """Canonical chain: create -> plan -> approve -> authorize -> execute
    the bootstrap GET (mocked HTTP) -> plan/approve/authorize/execute the
    offline parameter-discovery task.  Returns the EVIDENCE_COLLECTED
    workflow plus the discovery result."""
    token = _token()
    wf = orchestrator.create_workflow(
        program, generate_recommendation=False, run_analysis=False,
        provenance_token=token)
    wf = orchestrator.plan_bootstrap_evidence(wf, IN_SCOPE_URL)
    bootstrap_task = [t for t in wf.research_tasks
                      if t.operation_category.value == "http_get_evidence_check"][0]
    wf = orchestrator.await_human_approval(wf)
    wf = orchestrator.record_human_decision(
        wf, bootstrap_task.task_id, DecisionType.APPROVED,
        reviewer=REVIEWER, rationale="offline readiness fixture; no execution authority")
    wf = orchestrator.authorize_task(wf)
    assert wf.state is WorkflowState.EXECUTING, wf.error_rationale
    with mock.patch("agent.http_get_evidence_adapter.requests.get",
                    return_value=_Response(BODY)) as get:
        wf = orchestrator.execute_controlled_research(wf)
    assert get.call_count == 1
    assert wf.state is WorkflowState.EVIDENCE_COLLECTED
    assert wf.evidence_result.status.value == "completed"
    assert wf.bootstrap_evidence_references, "body evidence must be extracted"

    wf = orchestrator.plan_parameter_discovery_evidence(wf)
    pd_task = wf.research_tasks[-1]
    assert pd_task.operation_category.value == "parameter_discovery"
    wf = orchestrator.await_human_approval(wf)
    wf = orchestrator.record_human_decision(
        wf, pd_task.task_id, DecisionType.APPROVED,
        reviewer=REVIEWER, rationale="offline readiness fixture")
    wf = orchestrator.authorize_task(wf)
    assert wf.state is WorkflowState.EXECUTING, wf.error_rationale
    # ParameterDiscoveryAdapter is pure offline parsing (no HTTP).
    wf = orchestrator.execute_controlled_research(wf)
    pdr = wf.parameter_discovery_results.get(PROGRAM_ID)
    assert pdr is not None
    return wf, pdr


def test_01_real_scope_loads_and_validates():
    program = _real_program()
    validator = _real_validator(program)
    assert program.program_id == PROGRAM_ID
    assert len(program.scope.in_scope) == 34
    assert len(program.scope.out_of_scope) == 15
    assert validator.validate(PROGRAM_ID, IN_SCOPE_HOST) is AuthorizationResult.AUTHORIZED
    assert (validator.validate(PROGRAM_ID, "www.zomatobook.com")
            is AuthorizationResult.NOT_AUTHORIZED)
    assert (validator.validate(PROGRAM_ID, "unrelated.example.com")
            is AuthorizationResult.NOT_AUTHORIZED)


def test_02_in_scope_url_plans_and_authorizes_canonically():
    program = _real_program()
    orchestrator = WorkflowOrchestrator()
    wf = orchestrator.create_workflow(
        program, generate_recommendation=False, run_analysis=False,
        provenance_token=_token())
    wf = orchestrator.plan_bootstrap_evidence(wf, IN_SCOPE_URL)
    task = wf.research_tasks[-1]
    assert task.operation_category.value == "http_get_evidence_check"
    assert task.status.value == "proposed"

    wf = orchestrator.await_human_approval(wf)
    wf = orchestrator.record_human_decision(
        wf, task.task_id, DecisionType.APPROVED,
        reviewer=REVIEWER, rationale="offline readiness fixture")
    wf = orchestrator.authorize_task(wf)
    assert wf.state is WorkflowState.EXECUTING, wf.error_rationale
    assert wf.bounded_research_plan.authorization_decision.value == "authorized"

    from agent.approval_gate import AuthorizationGate
    gate = AuthorizationGate(ScopeValidator())
    assets = set(gate._extract_potential_assets(task))
    # Hostname normalization: URL-shaped references must validate.
    assert assets == {IN_SCOPE_HOST}
    assert all(
        _real_validator(program).validate(PROGRAM_ID, a) is AuthorizationResult.AUTHORIZED
        for a in assets)


def test_03_out_of_scope_url_remains_blocked():
    program = _real_program()
    orchestrator = WorkflowOrchestrator()
    wf = orchestrator.create_workflow(
        program, generate_recommendation=False, run_analysis=False,
        provenance_token=_token())
    with pytest.raises(BootstrapPlanningError):
        orchestrator.plan_bootstrap_evidence(wf, OUT_OF_SCOPE_URL)
    # Defense in depth: the gate itself still fails closed on the
    # out-of-scope hostname even if a task referencing it existed.
    validator = _real_validator(program)
    assert (validator.validate(PROGRAM_ID, "www.zomatobook.com")
            is AuthorizationResult.NOT_AUTHORIZED)


def test_04_body_evidence_produces_parameter_discovery_and_candidate():
    program = _real_program()
    wf, pdr = _canonical_workflow_to_evidence(program, WorkflowOrchestrator())
    assert wf.state is WorkflowState.EVIDENCE_COLLECTED
    params = [(p.parameter_name, p.location.value, p.source_url)
              for p in pdr.discovered_parameters]
    assert ("q", "query", OBSERVED_URL) in params

    plan = plan_hunting_candidates(wf)
    capabilities = [c.capability for c in plan.candidates]
    assert "xss_reflection" in capabilities
    xss = next(c for c in plan.candidates if c.capability == "xss_reflection")
    assert xss.program_id == PROGRAM_ID
    assert xss.target_reference == OBSERVED_URL
    assert xss.human_approval_required is True
    assert "*.zomato.com" in wf.bounded_research_plan.authorized_scope_summary
    assert IN_SCOPE_HOST in wf.bounded_research_plan.authorized_scope_summary

    # The multi-asset summary accepts its explicitly listed URL asset, but
    # never turns a domain wildcard into a new allowed host.
    generator = SecurityTestGenerator()
    summary = wf.bounded_research_plan.authorized_scope_summary
    assert generator._is_url_in_scope(OBSERVED_URL, summary)
    assert not generator._is_url_in_scope("https://unlisted.zomato.com/", summary)
    assert not generator._is_url_in_scope(OUT_OF_SCOPE_URL, summary)


def _conversion_to_approved_request():
    """Shared chain: evidence -> candidate -> VALID TC -> per-TC approval
    -> bound controlled request.  Returns (workflow, test_case, request)."""
    program = _real_program()
    wf, _ = _canonical_workflow_to_evidence(program, WorkflowOrchestrator())
    plan = plan_hunting_candidates(wf)
    xss = next(c for c in plan.candidates if c.capability == "xss_reflection")

    report = convert_approved_candidate(xss, wf)
    assert report.converted, report.refusal_reason
    assert report.test_case is not None
    assert report.test_case.validation_status.value == "valid"
    tc = report.test_case
    assert tc.program_id == PROGRAM_ID
    assert tc.operation_category.value == "http_get_evidence_check"
    assert tc.test_parameters["parameter_binding"]["discovered_parameter_id"]

    # Per-test-case approval boundary stays enforced: approving an
    # unknown test case, or creating a controlled request BEFORE
    # approval, must fail closed.
    orchestrator = WorkflowOrchestrator()
    with pytest.raises(ValueError):
        orchestrator._create_controlled_request_from_test_case(tc, wf, "x")

    wf = replace(wf, security_test_cases=[tc])
    with pytest.raises(ValueError):
        orchestrator.approve_security_test_case(
            wf, "unknown-test-case-id", REVIEWER, "must fail")
    wf = orchestrator.approve_security_test_case(
        wf, tc.test_case_id, REVIEWER, "offline readiness fixture approval")
    request = orchestrator._create_controlled_request_from_test_case(
        tc, wf, "offline readiness proof")
    assert request.test_parameters["test_case_id"] == tc.test_case_id
    assert request.operation_category.value == "http_get_evidence_check"
    return wf, tc, request


def test_05_conversion_produces_valid_tc_and_approval_enforced():
    _wf, tc, _request = _conversion_to_approved_request()
    assert tc.test_case_id
    assert _request.provenance_token is not None


def test_06_mismatched_scope_and_cross_program_candidate_remain_blocked():
    program = _real_program()
    wf, _ = _canonical_workflow_to_evidence(program, WorkflowOrchestrator())
    xss = next(c for c in plan_hunting_candidates(wf).candidates
               if c.capability == "xss_reflection")

    mismatched_scope = replace(
        wf, bounded_research_plan=replace(
            wf.bounded_research_plan,
            authorized_scope_summary="urls: unrelated.example.com"))
    report = convert_approved_candidate(xss, mismatched_scope)
    assert not report.converted
    assert report.test_case is None

    with pytest.raises(IntegrationError, match="cross-program conversion rejected"):
        convert_approved_candidate(replace(xss, program_id="other-program"), wf)


def test_07_phase31_boundary_with_mocked_http_only():
    program = _real_program()
    wf, tc, request = _conversion_to_approved_request()

    auth = validate_live_authorization(
        program_id=PROGRAM_ID,
        test_case_id=tc.test_case_id,
        capability="http_get_evidence_check",
        hostname=IN_SCOPE_HOST,
        authorization_reference="offline-fixture-reference",
        allowed_paths=("/search",),
        max_requests=1,
        human_approval_recorded=True,
        expiration_epoch=2_000_000_000,
        current_epoch=1_000_000_000,
    )
    mission = MissionPlan(
        mission_id=derive_mission_id(PROGRAM_ID, OBSERVED_URL,
                                     MissionProvenance.LIVE_REAL),
        program_id=PROGRAM_ID,
        target_reference=OBSERVED_URL,
        scope_summary=f"https://{IN_SCOPE_HOST}",
        provenance=MissionProvenance.LIVE_REAL,
        budget_summary={"max_requests": 1},
        stop_conditions=("offline fixture stop condition",),
        human_selected_by=REVIEWER,
    )
    state = create_live_mission_state(mission)
    for next_state in (
        MissionStateEnum.APPROVAL_REQUIRED, MissionStateEnum.APPROVED,
        MissionStateEnum.AUTHORIZATION_REQUIRED, MissionStateEnum.AUTHORIZED,
        MissionStateEnum.EXECUTABLE,
    ):
        state = transition_mission_state(state, next_state,
                                         "offline readiness fixture progression")

    executor = ControlledEvidenceExecutor(
        adapters=[HttpGetEvidenceAdapter(scope_validator=_real_validator(program))])
    marker = request.test_parameters["parameter_binding"]["test_value"]
    with mock.patch("agent.http_get_evidence_adapter.requests.get",
                    return_value=_Response(f"<p>{marker}</p>")) as get:
        status, evidence, _audit = LiveValidationRunner(auth).run(
            OBSERVED_URL, mission_state=state, controlled_request=request,
            evidence_executor=executor)
    assert status == LiveValidationStatus.VERIFIED_LIVE.value
    assert evidence is not None and evidence.provenance == "LIVE_REAL"
    assert evidence.request_count == 1 and evidence.budget == 1
    assert executor.last_evidence_result is not None
    assert executor.last_evidence_result.controlled_request_id == request.request_id
    get.assert_called_once()  # exactly ONE request, never a real network call
