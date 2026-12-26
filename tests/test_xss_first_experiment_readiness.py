"""Offline proof of the smallest existing XSS-first live-validation path.

All values in this test are synthetic fixture data.  HTTP is intercepted; no
DNS, credentials, or external target contact is possible from this test.
"""
from __future__ import annotations

from dataclasses import replace
from unittest import mock

from agent import xss_reflection_profile  # noqa: F401 -- registers profile
from agent.approval_gate import AuthorizationDecision, BoundedResearchPlan, DecisionType
from agent.controlled_evidence import ControlledEvidenceExecutor
from agent.controlled_execution import ControlledOperationCategory, ControlledResearchRequest
from agent.hunting_integration import convert_approved_candidate
from agent.hunting_planner import plan_hunting_candidates
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
from agent.live_authorization import validate_live_authorization
from agent.live_validation import LiveValidationRunner, LiveValidationStatus
from agent.mission_control import (
    MissionPlan, MissionProvenance, MissionStateEnum, create_live_mission_state,
    derive_mission_id, transition_mission_state,
)
from agent.parameter_discovery_adapter import ParameterDiscoveryAdapter
from agent.research_planning import EvidenceReference, EvidenceType
from agent.workflow_orchestration import ResearchWorkflow, WorkflowOrchestrator, WorkflowState
from ingestion.transport import PROVENANCE_TOKEN_FACTORY
from models.program import Platform, Program
from models.scope import Scope, ScopeAsset
from scope_validator import ScopeValidator


PROGRAM_ID = "synthetic-xss-readiness"
HOST = "xss-fixture.example.test"
URL = f"https://{HOST}/search?q=known"
BODY = f'<html><a href="{URL}">search</a></html>'


class _Response:
    status_code = 200
    headers = {"Content-Type": "text/html"}

    def __init__(self, body: str):
        self._body = body.encode("utf-8")

    def iter_content(self, chunk_size):
        yield self._body

    def close(self):
        return None


def _token(label: str):
    return PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", label)


def _bounded_plan(token):
    return BoundedResearchPlan(
        task_id="synthetic-bootstrap-task",
        program_id=PROGRAM_ID,
        decision=DecisionType.APPROVED,
        reviewer="synthetic-human-fixture",
        decision_rationale="synthetic approval; not real authorization",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="synthetic authorization; not real authorization",
        title="synthetic XSS fixture",
        description="offline readiness fixture only",
        category="information_gap_investigation",
        priority="low",
        rationale="prove existing path with fixture data",
        evidence_references=[],
        authorized_scope_summary=f"https://{HOST}",
        applicable_restrictions=["fixture only"],
        provenance_token=token,
    )


def test_xss_candidate_reaches_existing_phase31_boundary_offline():
    token = _token("synthetic-xss-readiness")
    program = Program(
        program_id=PROGRAM_ID,
        name="Synthetic XSS readiness fixture",
        platform=Platform.BUGCROWD,
        scope=Scope(program_id=PROGRAM_ID, in_scope=[ScopeAsset(value=HOST)]),
    )
    plan = _bounded_plan(token)

    # Existing bounded parameter-discovery adapter, supplied with a clearly
    # synthetic SOURCE_FACT body.  It performs no network I/O.
    discovery_request = ControlledResearchRequest(
        request_id="synthetic-discovery-request",
        bounded_plan_id=plan.task_id,
        program_id=PROGRAM_ID,
        decision=DecisionType.APPROVED,
        reviewer="synthetic-human-fixture",
        decision_rationale="synthetic approval",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="synthetic authorization",
        title="synthetic discovery",
        description="offline fixture",
        category="parameter_discovery",
        priority="low",
        rationale="fixture evidence only",
        operation_category=ControlledOperationCategory.PARAMETER_DISCOVERY,
        test_parameters={"check_type": "parameter_discovery"},
        evidence_references=[EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT,
            source_field="http_body",
            source_value=BODY,
            program_id=PROGRAM_ID,
            analyst_type="synthetic_fixture",
        )],
        authorized_scope_summary=f"https://{HOST}",
        applicable_restrictions=["fixture only"],
        provenance_token=token,
    )
    _, pdr = ParameterDiscoveryAdapter().collect_evidence(discovery_request)
    assert pdr is not None
    assert any(p.parameter_name == "q" and p.location.value == "query"
               for p in pdr.discovered_parameters)

    workflow = ResearchWorkflow(
        workflow_id="synthetic-xss-readiness-workflow",
        program_id=PROGRAM_ID,
        program=program,
        state=WorkflowState.EVIDENCE_COLLECTED,
        bounded_research_plan=plan,
        parameter_discovery_results={PROGRAM_ID: pdr},
        provenance_token=token,
    )
    candidate = next(c for c in plan_hunting_candidates(workflow).candidates
                     if c.capability == "xss_reflection")
    report = convert_approved_candidate(candidate, workflow)
    assert report.converted and report.test_case is not None

    # Existing per-test approval creates no live authority.
    workflow = replace(workflow, security_test_cases=[report.test_case])
    orchestrator = WorkflowOrchestrator(
        evidence_executor=ControlledEvidenceExecutor(adapters=[]))
    workflow = orchestrator.approve_security_test_case(
        workflow, report.test_case.test_case_id, "synthetic-human-fixture",
        "synthetic approval; not a real decision")
    request = orchestrator._create_controlled_request_from_test_case(
        report.test_case, workflow, "offline readiness proof")
    assert request.test_parameters["test_case_id"] == report.test_case.test_case_id

    # This is a synthetic live authorization and executable mission solely to
    # prove binding behavior; network is intercepted below.
    auth = validate_live_authorization(
        program_id=PROGRAM_ID,
        test_case_id=report.test_case.test_case_id,
        capability="http_get_evidence_check",
        hostname=HOST,
        authorization_reference="synthetic-offline-reference",
        allowed_paths=("/search",),
        max_requests=1,
        human_approval_recorded=True,
        expiration_epoch=2_000_000_000,
        current_epoch=1_000_000_000,
    )
    mission = MissionPlan(
        mission_id=derive_mission_id(PROGRAM_ID, URL, MissionProvenance.LIVE_REAL),
        program_id=PROGRAM_ID,
        target_reference=URL,
        scope_summary=f"https://{HOST}",
        provenance=MissionProvenance.LIVE_REAL,
        budget_summary={"max_requests": 1},
        stop_conditions=("fixture stop",),
        human_selected_by="synthetic-human-fixture",
    )
    state = create_live_mission_state(mission)
    for next_state in (
        MissionStateEnum.APPROVAL_REQUIRED, MissionStateEnum.APPROVED,
        MissionStateEnum.AUTHORIZATION_REQUIRED, MissionStateEnum.AUTHORIZED,
        MissionStateEnum.EXECUTABLE,
    ):
        state = transition_mission_state(state, next_state, "synthetic fixture progression")

    validator = ScopeValidator()
    validator.load_scope(program.scope)
    executor = ControlledEvidenceExecutor(
        adapters=[HttpGetEvidenceAdapter(scope_validator=validator)])
    with mock.patch("agent.http_get_evidence_adapter.requests.get",
                    return_value=_Response(f"<p>{request.test_parameters['parameter_binding']['test_value']}</p>")) as get:
        status, evidence, _ = LiveValidationRunner(auth).run(
            URL, mission_state=state, controlled_request=request,
            evidence_executor=executor)
    assert status == LiveValidationStatus.VERIFIED_LIVE.value
    assert evidence is not None and evidence.provenance == "LIVE_REAL"
    # The exact EvidenceResult produced by the single Phase 31 request remains
    # available to the admission/assessment layer; obtaining it needs no retry.
    assert executor.last_evidence_result is not None
    assert executor.last_evidence_result.controlled_request_id == request.request_id
    get.assert_called_once()
