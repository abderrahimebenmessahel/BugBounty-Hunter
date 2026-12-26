"""Offline regressions for Phase 64 driver and AuthorizationGate scope handling."""

import json

import pytest
from dataclasses import replace
from pathlib import Path

from agent.approval_gate import AuthorizationDecision, AuthorizationGate, DecisionType
from agent.phase64_campaign_driver import canonical_campaign_target, program_identity
from agent.phase64_campaign_integrity import (
    AuthenticationState, CampaignState, CampaignStateError, authentication_permits_none,
    ApplicationProvenanceError, issue_application_provenance, scope_fingerprint,
    validate_application_provenance,
)
from agent.workflow_orchestration import WorkflowOrchestrator, WorkflowState
from agent.controlled_execution import ControlledExecutionGate, ExecutionValidationResult
from ingestion.hackerone_scope_adapter import build_scope_from_hackerone_records
from ingestion.transport import PROVENANCE_TOKEN_FACTORY
from agent.research_planning import (
    EvidenceReference, EvidenceType, ResearchTask, ResearchTaskCategory,
    ResearchTaskPriority,
)
from models.program import Program, ProgramStatus
from models.scope import AssetType, Scope, ScopeAsset, SCOPE_SEMANTICS_WILDCARD_V2
from scope_validator import ScopeValidator


def _program(program_id="program", *, excluded=False, wildcard=False):
    asset = (ScopeAsset("*.example.com", AssetType.DOMAIN) if wildcard else
             ScopeAsset("api.example.com", AssetType.URL,
                        authoritative_value="https://api.example.com"))
    return Program(
        program_id=program_id, name="Test", status=ProgramStatus.ACTIVE,
        scope=Scope(program_id=program_id, semantics_version=SCOPE_SEMANTICS_WILDCARD_V2,
                    in_scope=[asset], out_of_scope=[asset] if excluded else []),
    )


def _task(program_id, reference):
    return ResearchTask(
        program_id=program_id, title="bounded evidence check", description="offline test",
        rationale="scope reference only", category=ResearchTaskCategory.WEB_SCOPE_REVIEW,
        priority=ResearchTaskPriority.LOW, evidence_references=[EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="scope",
            source_value=reference, program_id=program_id,
        )],
    )


@pytest.mark.parametrize("reference,expected", [
    ("https://api.example.com", AuthorizationDecision.AUTHORIZED),
    ("https://api.example.com/", AuthorizationDecision.AUTHORIZED),
    ("https://api.example.com/path", AuthorizationDecision.BLOCKED),
    ("https://api.example.com:8443", AuthorizationDecision.BLOCKED),
    ("https://api.example.com?x=1", AuthorizationDecision.BLOCKED),
    ("https://api.example.com/#fragment", AuthorizationDecision.BLOCKED),
    ("https://outside.example.net", AuthorizationDecision.BLOCKED),
    ("https://api.example.com.evil.test", AuthorizationDecision.BLOCKED),
    ("https://*.example.com/", AuthorizationDecision.BLOCKED),
])
def test_authorization_gate_reuses_root_url_scope_normalization(reference, expected):
    program = _program()
    assert AuthorizationGate(ScopeValidator()).authorize(
        program, _task(program.program_id, reference)) is expected


def test_authorization_gate_preserves_exclusion_and_program_isolation():
    excluded = _program(excluded=True)
    assert AuthorizationGate(ScopeValidator()).authorize(
        excluded, _task(excluded.program_id, "https://api.example.com/")) is AuthorizationDecision.BLOCKED

    first, second = _program("first"), _program("second")
    assert AuthorizationGate(ScopeValidator()).authorize(
        first, _task(second.program_id, "https://api.example.com/")) is AuthorizationDecision.BLOCKED


def test_wildcard_semantics_remain_at_scope_validator_boundary():
    program = _program(wildcard=True)
    gate = AuthorizationGate(ScopeValidator())
    assert gate.authorize(program, _task(program.program_id, "sub.example.com")) is AuthorizationDecision.AUTHORIZED
    assert gate.authorize(program, _task(program.program_id, "example.com")) is AuthorizationDecision.BLOCKED


def test_campaign_target_is_parsed_once_and_never_double_wrapped():
    assert canonical_campaign_target("api.myntra.com") == "https://api.myntra.com/"
    assert canonical_campaign_target("https://api.myntra.com") == "https://api.myntra.com/"
    with pytest.raises(ValueError, match="malformed"):
        canonical_campaign_target("https://https://api.myntra.com/")


def test_campaign_program_payload_parsing_has_defined_attributes_path():
    assert program_identity({"id": 8156, "attributes": {"submission_state": "open"}}) == ("8156", "open")
    with pytest.raises(ValueError):
        program_identity({"id": 8156})


def test_evidence_program_binding_is_fail_closed_including_reloaded_task():
    program = _program("B")
    task = _task("B", "https://api.example.com/")
    task.evidence_references[0] = EvidenceReference(
        evidence_type=EvidenceType.SOURCE_FACT, source_field="scope",
        source_value="https://api.example.com/", program_id="A")
    gate = AuthorizationGate(ScopeValidator())
    assert gate.authorize(program, task) is AuthorizationDecision.BLOCKED
    reloaded = ResearchTask.from_dict(task.to_dict())
    assert gate.authorize(program, reloaded) is AuthorizationDecision.BLOCKED


@pytest.mark.parametrize("state", [AuthenticationState.UNKNOWN, AuthenticationState.INCOMPATIBLE,
                                    AuthenticationState.BEARER_COMPATIBLE])
def test_non_none_authentication_never_permits_phase64_none_transport(state):
    assert not authentication_permits_none(state)


def test_confirmed_none_permits_the_no_credential_path():
    assert authentication_permits_none(AuthenticationState.NONE_CONFIRMED)


def _application_provenance(program=None):
    program = program or _program("phase64-provenance")
    token = PROVENANCE_TOKEN_FACTORY.create("HttpHackerOneScopeTransport", "scope-request-64")
    return program, issue_application_provenance(
        campaign_id="phase64-v2", program_id=program.program_id,
        scope_fingerprint_value=scope_fingerprint(program.scope), acquisition_token=token,
        workflow_id="workflow-64", task_id="task-64", request_id="request-64",
        target_url="https://api.example.com/", method="GET",
        authentication_state=AuthenticationState.NONE_CONFIRMED)


def test_application_provenance_binds_every_pretransport_identity_and_persists(tmp_path: Path):
    program, provenance = _application_provenance()
    assert validate_application_provenance(
        provenance, campaign_id="phase64-v2", program_id=program.program_id,
        scope_fingerprint_value=scope_fingerprint(program.scope), workflow_id="workflow-64",
        task_id="task-64", request_id="request-64", target_url="https://api.example.com/",
        method="GET", authentication_state=AuthenticationState.NONE_CONFIRMED)
    state = CampaignState(tmp_path / "phase64.json", "phase64-v2")
    state.reserve(program.program_id, provenance.target_url, provenance)
    reloaded = CampaignState(tmp_path / "phase64.json", "phase64-v2")
    assert reloaded.data["provenance"][provenance.target_url] == provenance.to_dict()


def test_reloading_campaign_state_rejects_tampered_application_provenance(tmp_path: Path):
    program, provenance = _application_provenance()
    path = tmp_path / "phase64.json"
    state = CampaignState(path, "phase64-v2")
    state.reserve(program.program_id, provenance.target_url, provenance)
    serialized = json.loads(path.read_text(encoding="utf-8"))
    serialized["provenance"][provenance.target_url]["request_id"] = "tampered-request"
    path.write_text(json.dumps(serialized), encoding="utf-8")
    with pytest.raises(CampaignStateError, match="campaign_provenance_corrupt"):
        CampaignState(path, "phase64-v2")


@pytest.mark.parametrize("field,value", [
    ("program_id", "foreign-program"), ("scope_fingerprint", "0" * 64),
    ("workflow_id", "other-workflow"), ("task_id", "other-task"),
    ("request_id", "other-request"), ("target_url", "https://other.example/"),
    ("method", "POST"), ("authentication_state", AuthenticationState.UNKNOWN.value),
    ("acquisition_request_id", "other-acquisition"),
    ("acquisition_transport_type", "UntrustedTransport"),
    ("acquisition_classification", "architecture_only"),
])
def test_application_provenance_rejects_each_tampered_binding(field, value):
    program, provenance = _application_provenance()
    tampered = replace(provenance, **{field: value})
    assert not validate_application_provenance(
        tampered, campaign_id="phase64-v2", program_id=program.program_id,
        scope_fingerprint_value=scope_fingerprint(program.scope), workflow_id="workflow-64",
        task_id="task-64", request_id="request-64", target_url="https://api.example.com/",
        method="GET", authentication_state=AuthenticationState.NONE_CONFIRMED)


def test_application_provenance_refuses_unknown_or_unbound_acquisition_token():
    program = _program("phase64-provenance")
    unknown = PROVENANCE_TOKEN_FACTORY.create("UnregisteredPhase64Transport", "request")
    with pytest.raises(ApplicationProvenanceError, match="acquisition_provenance_invalid"):
        issue_application_provenance(
            campaign_id="phase64-v2", program_id=program.program_id,
            scope_fingerprint_value=scope_fingerprint(program.scope), acquisition_token=unknown,
            workflow_id="workflow-64", task_id="task-64", request_id="request-64",
            target_url="https://api.example.com/", method="GET",
            authentication_state=AuthenticationState.NONE_CONFIRMED)


def test_campaign_reservation_survives_restart_and_is_never_replayed(tmp_path: Path):
    path = tmp_path / "phase64.json"
    state = CampaignState(path, "phase64", max_programs=10, max_requests=10)
    state.reserve("A", "https://api.example.com/")
    restarted = CampaignState(path, "phase64", max_programs=10, max_requests=10)
    with pytest.raises(CampaignStateError, match="already_consumed"):
        restarted.reserve("B", "https://api.example.com/")
    assert restarted.data["reservations"]["https://api.example.com/"]["program_id"] == "A"


def test_campaign_budget_and_rejected_targets_are_durable(tmp_path: Path):
    path = tmp_path / "phase64.json"
    state = CampaignState(path, "phase64", max_programs=1, max_requests=1)
    state.reject("A", "https://rejected.example.com/", "unknown")
    with pytest.raises(CampaignStateError, match="already_consumed"):
        state.reserve("A", "https://rejected.example.com/")
    state.reserve("A", "https://api.example.com/")
    with pytest.raises(CampaignStateError, match="budget_exhausted"):
        state.reserve("A", "https://other.example.com/")


def test_campaign_source_imports_mission_reload_and_uses_zero_control_plane_retries():
    source = Path("_phase64_campaign.py").read_text(encoding="utf-8")
    assert "load_mission_state" in source
    assert "max_retries=0" in source


def test_phase64_scope_builder_uses_explicit_wildcard_v2_semantics():
    scope = Scope.from_dict(build_scope_from_hackerone_records(
        [{"asset_identifier": "https://api.example.com", "asset_type": "url",
          "eligible_for_submission": True}], "program", "program",
        semantics_version=SCOPE_SEMANTICS_WILDCARD_V2))
    assert scope.semantics_version == SCOPE_SEMANTICS_WILDCARD_V2
    assert scope.in_scope[0].value == "api.example.com"
    assert scope.in_scope[0].authoritative_value == "https://api.example.com"


def test_none_confirmed_workflow_preserves_trusted_scope_token_pre_transport():
    program = _program("program")
    token = PROVENANCE_TOKEN_FACTORY.create("HttpHackerOneScopeTransport", "offline-scope")
    orchestrator = WorkflowOrchestrator()
    workflow = orchestrator.create_workflow(
        program, generate_recommendation=False, run_analysis=False, provenance_token=token)
    workflow = orchestrator.plan_bootstrap_evidence(workflow, "https://api.example.com/")
    task = workflow.research_tasks[-1]
    workflow = orchestrator.await_human_approval(workflow)
    workflow = orchestrator.record_human_decision(
        workflow, task.task_id, DecisionType.APPROVED, "offline", "approved")
    workflow = orchestrator.authorize_task(workflow)
    assert workflow.state is WorkflowState.EXECUTING
    assert workflow.controlled_research_request.provenance_token is token
    assert (ControlledExecutionGate().validate(workflow.controlled_research_request)
            is ExecutionValidationResult.VALID)
