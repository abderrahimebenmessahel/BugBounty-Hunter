"""Offline regressions for truthful Phase64 execution persistence and scope migration."""
import dataclasses
import hashlib
import json

import pytest

from agent.approval_gate import AuthorizationDecision, DecisionType
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.controlled_execution import ControlledOperationCategory, ControlledResearchRequest
from agent.mission_control import (MissionPlan, MissionProvenance, MissionStateEnum,
                                   create_live_mission_state, transition_mission_state)
from agent.mission_execution_ledger import MissionExecutionClaim
from agent.phase64_execution_record import (Phase64ExecutionRecordError,
                                             Phase64ExecutionState, Phase64ExecutionStore)
from agent.research_planning import EvidenceReference, EvidenceType, ResearchTask, ResearchTaskCategory, ResearchTaskPriority
from agent.scope_migration import migrate_hackerone_scope
from agent.workflow_orchestration import ResearchWorkflow, WorkflowState
from models.program import Program, ProgramStatus
from models.scope import AssetType, Scope, ScopeAsset
from scope_validator import ScopeValidator


URL = "https://api.myntra.com/"


class _WorkflowRepository:
    def __init__(self, fail=False):
        self.fail = fail
        self.saved = None

    def update(self, workflow):
        if self.fail:
            raise OSError("offline persistence failure")
        self.saved = workflow
        return workflow


def _objects():
    task = ResearchTask(program_id="8156", title="task", description="offline", rationale="offline",
                        category=ResearchTaskCategory.WEB_SCOPE_REVIEW, priority=ResearchTaskPriority.LOW,
                        evidence_references=[EvidenceReference(EvidenceType.SOURCE_FACT, "url", URL, "8156")])
    request = ControlledResearchRequest(
        request_id="request-64", bounded_plan_id=task.task_id, program_id="8156",
        decision=DecisionType.APPROVED, reviewer="reviewer", decision_rationale="offline",
        authorization_decision=AuthorizationDecision.AUTHORIZED, authorization_rationale="offline",
        title="task", description="offline", category="scope", priority="low", rationale="offline",
        evidence_references=[EvidenceReference(EvidenceType.SOURCE_FACT, "url", URL, "8156")],
        authorized_scope_summary="api.myntra.com", operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="offline")
    workflow = ResearchWorkflow(workflow_id="workflow-64", program_id="8156", state=WorkflowState.EXECUTING,
                                research_tasks=[task])
    plan = MissionPlan("mission-64", "8156", URL, "scope", MissionProvenance.LIVE_REAL,
                       {"max_requests": 1}, ("single",), "reviewer")
    mission = create_live_mission_state(plan)
    for state in (MissionStateEnum.APPROVAL_REQUIRED, MissionStateEnum.APPROVED,
                  MissionStateEnum.AUTHORIZATION_REQUIRED, MissionStateEnum.AUTHORIZED,
                  MissionStateEnum.EXECUTABLE):
        mission = transition_mission_state(mission, state, "offline")
    claim = MissionExecutionClaim("a" * 64, "mission-64", "8156", request.request_id,
                                  request.bounded_plan_id, request.operation_category.value,
                                  hashlib.sha256(URL.encode()).hexdigest(),
                                  hashlib.sha256(b"scope").hexdigest(), "auth-64")
    return task, request, workflow, mission, claim


def _evidence(request):
    return EvidenceResult(
        "res-%s-%s" % (request.request_id,
                       request.operation_category.value),
        request.request_id, request.bounded_plan_id, "8156",
        ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK, "offline",
        EvidenceResultStatus.COMPLETED,
        evidence_collected=["GET https://api.myntra.com/ -> 404",
                            "Response classification: transport_error"],
        evidence_references=[EvidenceReference(
            EvidenceType.SOURCE_FACT, "url", URL, "8156")])


def test_claim_is_not_transport_evidence_and_failure_is_explicit_and_reloadable(tmp_path):
    task, request, workflow, mission, claim = _objects()
    store = Phase64ExecutionStore(tmp_path)
    claimed = store.record_claimed(claim=claim, workflow=workflow, task_id=task.task_id,
                                  request=request, mission=mission, target_url=URL)
    assert Phase64ExecutionStore.report_entry(claimed)["http_status"] is None
    executing = store.record_executing(claimed)
    failed = store.record_failure(executing, "runner_no_evidence")
    assert failed.state is Phase64ExecutionState.EXECUTION_FAILED
    assert Phase64ExecutionStore(tmp_path).load(claim.identity_digest) == failed
    assert Phase64ExecutionStore.report_entry(failed)["http_status"] is None


def test_evidence_is_bound_persisted_reloadable_and_updates_workflow_snapshot(tmp_path):
    task, request, workflow, mission, claim = _objects()
    store = Phase64ExecutionStore(tmp_path)
    record = store.record_executing(store.record_claimed(
        claim=claim, workflow=workflow, task_id=task.task_id, request=request,
        mission=mission, target_url=URL))
    complete = store.record_evidence(record, _evidence(request), workflow=workflow, request=request)
    reloaded = Phase64ExecutionStore(tmp_path).load(claim.identity_digest)
    assert reloaded == complete
    assert Phase64ExecutionStore.report_entry(reloaded)["http_status"] == 404
    snapshot = store.workflow_with_evidence(reloaded, workflow, request)
    assert snapshot.state is WorkflowState.EVIDENCE_COLLECTED
    assert snapshot.evidence_result.controlled_request_id == request.request_id
    assert ResearchWorkflow.from_dict(snapshot.to_dict()).evidence_result.result_id == \
        "res-request-64-http_get_evidence_check"


def test_terminal_outcomes_are_durably_written_to_the_workflow(tmp_path):
    task, request, workflow, mission, claim = _objects()
    repository = _WorkflowRepository()
    store = Phase64ExecutionStore(tmp_path)
    record = store.record_executing(store.record_claimed(
        claim=claim, workflow=workflow, task_id=task.task_id, request=request,
        mission=mission, target_url=URL))
    completed = store.persist_evidence(record, _evidence(request), workflow=workflow,
                                       request=request, workflow_repository=repository)
    assert completed.state is Phase64ExecutionState.EXECUTED_WITH_EVIDENCE
    assert repository.saved.state is WorkflowState.EVIDENCE_COLLECTED
    assert repository.saved.evidence_result.result_id == \
        "res-request-64-http_get_evidence_check"

    task, request, workflow, mission, claim = _objects()
    record = Phase64ExecutionStore(tmp_path / "failure").record_claimed(
        claim=claim, workflow=workflow, task_id=task.task_id, request=request,
        mission=mission, target_url=URL)
    store = Phase64ExecutionStore(tmp_path / "failure")
    failed = store.persist_failure(store.record_executing(record), "runner_no_evidence:inconclusive",
                                   workflow=workflow, request=request,
                                   workflow_repository=repository)
    assert failed.state is Phase64ExecutionState.EXECUTION_FAILED
    assert repository.saved.state is WorkflowState.EXECUTION_FAILED
    assert repository.saved.evidence_result is None


def test_workflow_persistence_failure_fails_closed_and_restart_never_repeats(tmp_path):
    task, request, workflow, mission, claim = _objects()
    store = Phase64ExecutionStore(tmp_path)
    record = store.record_executing(store.record_claimed(
        claim=claim, workflow=workflow, task_id=task.task_id, request=request,
        mission=mission, target_url=URL))
    with pytest.raises(Phase64ExecutionRecordError, match="workflow_persistence_failed"):
        store.persist_evidence(record, _evidence(request), workflow=workflow, request=request,
                               workflow_repository=_WorkflowRepository(fail=True))
    durable = Phase64ExecutionStore(tmp_path).load(claim.identity_digest)
    assert durable.state is Phase64ExecutionState.EXECUTED_WITH_EVIDENCE
    # A restart receives the terminal record rather than creating a new claim
    # or permitting another target execution.
    recovered = Phase64ExecutionStore(tmp_path).record_claimed(
        claim=claim, workflow=workflow, task_id=task.task_id, request=request,
        mission=mission, target_url=URL)
    assert recovered is not None
    assert recovered.state is Phase64ExecutionState.EXECUTED_WITH_EVIDENCE


def test_deserialization_revalidates_evidence_status_and_binding(tmp_path):
    task, request, workflow, mission, claim = _objects()
    store = Phase64ExecutionStore(tmp_path)
    record = store.record_executing(store.record_claimed(
        claim=claim, workflow=workflow, task_id=task.task_id, request=request,
        mission=mission, target_url=URL))
    complete = store.record_evidence(record, _evidence(request),
                                     workflow=workflow, request=request)
    path = tmp_path / "phase64_execution_records" / (
        "%s.json" % claim.identity_digest)
    payload = complete.to_dict()
    payload["evidence_result"]["status"] = "blocked"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(Phase64ExecutionRecordError):
        Phase64ExecutionStore(tmp_path).load(claim.identity_digest)


def test_capture_and_reconstruction_reject_foreign_program_identity(tmp_path):
    task, request, workflow, mission, claim = _objects()
    store = Phase64ExecutionStore(tmp_path)
    record = store.record_executing(store.record_claimed(
        claim=claim, workflow=workflow, task_id=task.task_id, request=request,
        mission=mission, target_url=URL))
    foreign_request = dataclasses.replace(request, program_id="other")
    with pytest.raises(Phase64ExecutionRecordError):
        store.record_evidence(record, _evidence(request),
                              workflow=workflow, request=foreign_request)
    complete = store.record_evidence(record, _evidence(request),
                                     workflow=workflow, request=request)
    with pytest.raises(Phase64ExecutionRecordError):
        store.workflow_with_evidence(
            complete, dataclasses.replace(workflow, program_id="other"), request)


def test_deserialization_rejects_foreign_evidence_program(tmp_path):
    task, request, workflow, mission, claim = _objects()
    store = Phase64ExecutionStore(tmp_path)
    record = store.record_executing(store.record_claimed(
        claim=claim, workflow=workflow, task_id=task.task_id, request=request,
        mission=mission, target_url=URL))
    complete = store.record_evidence(record, _evidence(request),
                                     workflow=workflow, request=request)
    path = tmp_path / "phase64_execution_records" / (
        "%s.json" % claim.identity_digest)
    payload = complete.to_dict()
    payload["evidence_result"]["program_id"] = "other"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(Phase64ExecutionRecordError):
        Phase64ExecutionStore(tmp_path).load(claim.identity_digest)


def test_interrupted_claim_is_no_transport_proof_not_http_evidence(tmp_path):
    task, request, workflow, mission, claim = _objects()
    store = Phase64ExecutionStore(tmp_path)
    claimed = store.record_claimed(claim=claim, workflow=workflow, task_id=task.task_id,
                                  request=request, mission=mission, target_url=URL)
    terminal = store.record_no_transport_proof(claimed, "restart_without_durable_result")
    assert terminal.state is Phase64ExecutionState.NO_TRANSPORT_PROOF
    assert Phase64ExecutionStore.report_entry(terminal)["http_status"] is None


def test_execution_identity_mismatches_fail_closed(tmp_path):
    task, request, workflow, mission, claim = _objects()
    store = Phase64ExecutionStore(tmp_path)
    with pytest.raises(Phase64ExecutionRecordError, match="binding_mismatch"):
        store.record_claimed(claim=claim, workflow=workflow, task_id="other", request=request,
                             mission=mission, target_url=URL)


def test_program_8156_root_scope_is_migrated_without_broadening():
    program = Program("8156", "flipkart", status=ProgramStatus.ACTIVE,
        scope=Scope("8156", in_scope=[
            ScopeAsset("https://api.myntra.com", AssetType.URL),
            ScopeAsset("https://api.myntra.com/path", AssetType.URL),
            ScopeAsset("*.example.com", AssetType.DOMAIN)],
            out_of_scope=[ScopeAsset("blocked.example.com", AssetType.URL)]))
    migrated = migrate_hackerone_scope(program)
    api = migrated.scope.in_scope[0]
    assert (api.value, api.authoritative_value, migrated.scope.semantics_version) == (
        "api.myntra.com", "https://api.myntra.com", 2)
    validator = ScopeValidator(); validator.load_scope(migrated.scope)
    assert validator.match("8156", URL, require_url=True) is not None
    for invalid in ("https://api.myntra.com/path", "https://api.myntra.com:8443",
                    "https://api.myntra.com?x=1", "https://api.myntra.com/#fragment",
                    "https://api.myntra.com.evil/"):
        assert validator.match("8156", invalid, require_url=True) is None
    assert validator.match("8156", "https://sub.example.com/", require_url=True) is not None
    assert validator.match("8156", "https://example.com/", require_url=True) is None
