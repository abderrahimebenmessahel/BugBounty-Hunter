"""Durable, fail-closed Phase 64 execution outcomes.

A mission-ledger claim reserves a one-shot identity; it is deliberately not
evidence that the Phase 31 adapter reached transport.  This module records the
post-claim lifecycle without adding any transport or execution capability.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path
from urllib.parse import urlsplit

from agent.controlled_evidence import EvidenceResult
from agent.controlled_execution import ControlledResearchRequest
from agent.mission_control import MissionState
from agent.mission_execution_ledger import MissionExecutionClaim
from agent.workflow_orchestration import ResearchWorkflow, WorkflowState


class Phase64ExecutionState(str, Enum):
    CLAIMED = "claimed"
    EXECUTING = "executing"
    EXECUTED_WITH_EVIDENCE = "executed_with_evidence"
    EXECUTION_FAILED = "execution_failed"
    NO_TRANSPORT_PROOF = "no_transport_proof"


class Phase64ExecutionRecordError(ValueError):
    pass


@dataclass(frozen=True)
class Phase64ExecutionRecord:
    schema_version: str
    ledger_identity_digest: str
    program_id: str
    workflow_id: str
    task_id: str
    request_id: str
    bounded_plan_id: str
    mission_id: str
    target_url: str
    state: Phase64ExecutionState
    evidence_result: dict | None = None
    failure_code: str = ""

    def to_dict(self) -> dict:
        result = dict(self.__dict__)
        result["state"] = self.state.value
        return result

    @classmethod
    def from_dict(cls, data: dict) -> "Phase64ExecutionRecord":
        try:
            record = cls(**{**data, "state": Phase64ExecutionState(data["state"])})
        except (KeyError, TypeError, ValueError) as exc:
            raise Phase64ExecutionRecordError("execution_record_corrupt") from exc
        if record.schema_version != "bbh-phase64-execution-v1":
            raise Phase64ExecutionRecordError("execution_record_corrupt")
        if (not all(isinstance(value, str) and value for value in (
                record.ledger_identity_digest, record.program_id, record.workflow_id,
                record.task_id, record.request_id, record.bounded_plan_id,
                record.mission_id, record.target_url))):
            raise Phase64ExecutionRecordError("execution_record_corrupt")
        if record.state is Phase64ExecutionState.EXECUTED_WITH_EVIDENCE:
            if not isinstance(record.evidence_result, dict) or record.failure_code:
                raise Phase64ExecutionRecordError("execution_record_corrupt")
            evidence = EvidenceResult.from_dict(record.evidence_result)
            Phase64ExecutionStore._validate_evidence_for_record(
                record, evidence, None)
        elif record.evidence_result is not None:
            raise Phase64ExecutionRecordError("execution_record_corrupt")
        if record.state in {Phase64ExecutionState.EXECUTION_FAILED,
                            Phase64ExecutionState.NO_TRANSPORT_PROOF}:
            if not record.failure_code:
                raise Phase64ExecutionRecordError("execution_record_corrupt")
        elif record.failure_code:
            raise Phase64ExecutionRecordError("execution_record_corrupt")
        return record


class Phase64ExecutionStore:
    """Atomic, one-record-per-ledger-claim persistence for Phase64 outcomes."""
    def __init__(self, root: str | Path):
        self.directory = Path(root) / "phase64_execution_records"
        self.directory.mkdir(parents=True, exist_ok=True)

    def _path(self, ledger_identity_digest: str) -> Path:
        if not isinstance(ledger_identity_digest, str) or len(ledger_identity_digest) != 64:
            raise Phase64ExecutionRecordError("execution_identity_invalid")
        return self.directory / f"{ledger_identity_digest}.json"

    def load(self, ledger_identity_digest: str) -> Phase64ExecutionRecord | None:
        path = self._path(ledger_identity_digest)
        if not path.exists():
            return None
        try:
            return Phase64ExecutionRecord.from_dict(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError) as exc:
            raise Phase64ExecutionRecordError("execution_record_corrupt") from exc

    @staticmethod
    def _validate_evidence_for_record(record: Phase64ExecutionRecord,
                                      evidence: EvidenceResult,
                                      request: ControlledResearchRequest | None) -> None:
        """Apply the same invariants at capture, reload and reconstruction."""
        from agent.controlled_evidence import EvidenceResultStatus
        if evidence.status is not EvidenceResultStatus.COMPLETED:
            raise Phase64ExecutionRecordError("execution_evidence_mismatch")
        if (evidence.controlled_request_id != record.request_id
                or evidence.bounded_plan_id != record.bounded_plan_id
                or evidence.program_id != record.program_id):
            raise Phase64ExecutionRecordError("execution_evidence_mismatch")
        expected_result_id = (
            "res-%s-%s" % (record.request_id,
                           evidence.operation_category.value))
        if evidence.result_id != expected_result_id:
            raise Phase64ExecutionRecordError("execution_evidence_mismatch")
        if request is not None:
            if (request.request_id != record.request_id
                    or request.bounded_plan_id != record.bounded_plan_id
                    or request.program_id != record.program_id
                    or request.operation_category is not
                    evidence.operation_category):
                raise Phase64ExecutionRecordError("execution_evidence_mismatch")
            request_urls = [ref.source_value
                            for ref in request.evidence_references
                            if ref.source_field in {"url", "endpoint", "asset"}]
            if len(request_urls) != 1 or request_urls[0] != record.target_url:
                raise Phase64ExecutionRecordError("execution_binding_mismatch")
        source_urls = [ref.source_value for ref in evidence.evidence_references
                       if ref.source_field in {"url", "endpoint", "asset"}]
        if record.target_url not in source_urls:
            raise Phase64ExecutionRecordError("execution_binding_mismatch")

    def record_claimed(self, *, claim: MissionExecutionClaim, workflow: ResearchWorkflow,
                       task_id: str, request: ControlledResearchRequest,
                       mission: MissionState, target_url: str) -> Phase64ExecutionRecord:
        self._validate_binding(claim, workflow, task_id, request, mission, target_url)
        record = Phase64ExecutionRecord(
            "bbh-phase64-execution-v1", claim.identity_digest, request.program_id,
            workflow.workflow_id, task_id, request.request_id, request.bounded_plan_id,
            mission.plan.mission_id, target_url, Phase64ExecutionState.CLAIMED)
        existing = self.load(claim.identity_digest)
        if existing is not None:
            if not self._same_identity(existing, record):
                raise Phase64ExecutionRecordError("execution_record_conflict")
            return existing
        self._write_new(record)
        return record

    def record_executing(self, record: Phase64ExecutionRecord) -> Phase64ExecutionRecord:
        return self._transition(record, Phase64ExecutionState.CLAIMED,
                                Phase64ExecutionState.EXECUTING)

    def record_no_transport_proof(self, record: Phase64ExecutionRecord,
                                  reason_code: str) -> Phase64ExecutionRecord:
        """Persist an interrupted run without asserting that HTTP occurred."""
        if record.state not in {Phase64ExecutionState.CLAIMED,
                                Phase64ExecutionState.EXECUTING}:
            raise Phase64ExecutionRecordError("execution_state_invalid")
        if not isinstance(reason_code, str) or not reason_code:
            raise Phase64ExecutionRecordError("execution_failure_invalid")
        return self._replace(record, Phase64ExecutionRecord(
            **{**record.to_dict(), "state": Phase64ExecutionState.NO_TRANSPORT_PROOF,
               "evidence_result": None, "failure_code": reason_code}))

    def record_evidence(self, record: Phase64ExecutionRecord, evidence: EvidenceResult,
                        *, workflow: ResearchWorkflow,
                        request: ControlledResearchRequest) -> Phase64ExecutionRecord:
        if record.state is not Phase64ExecutionState.EXECUTING:
            raise Phase64ExecutionRecordError("execution_state_invalid")
        self._validate_evidence_for_record(record, evidence, request)
        if workflow.workflow_id != record.workflow_id or \
                workflow.program_id != record.program_id or \
                request.request_id != record.request_id:
            raise Phase64ExecutionRecordError("execution_evidence_mismatch")
        return self._replace(record, Phase64ExecutionRecord(
            **{**record.to_dict(), "state": Phase64ExecutionState.EXECUTED_WITH_EVIDENCE,
               "evidence_result": evidence.to_dict(), "failure_code": ""}))

    def record_failure(self, record: Phase64ExecutionRecord, failure_code: str) -> Phase64ExecutionRecord:
        if record.state is not Phase64ExecutionState.EXECUTING:
            raise Phase64ExecutionRecordError("execution_state_invalid")
        if not isinstance(failure_code, str) or not failure_code:
            raise Phase64ExecutionRecordError("execution_failure_invalid")
        return self._replace(record, Phase64ExecutionRecord(
            **{**record.to_dict(), "state": Phase64ExecutionState.EXECUTION_FAILED,
               "evidence_result": None, "failure_code": failure_code}))

    @staticmethod
    def workflow_with_evidence(record: Phase64ExecutionRecord, workflow: ResearchWorkflow,
                               request: ControlledResearchRequest) -> ResearchWorkflow:
        """Produce the reloadable workflow snapshot for an evidenced execution."""
        if record.state is not Phase64ExecutionState.EXECUTED_WITH_EVIDENCE:
            raise Phase64ExecutionRecordError("execution_state_invalid")
        evidence = EvidenceResult.from_dict(record.evidence_result or {})
        Phase64ExecutionStore._validate_evidence_for_record(
            record, evidence, request)
        if (workflow.workflow_id != record.workflow_id
                or workflow.program_id != record.program_id
                or request.request_id != record.request_id
                or evidence.controlled_request_id != request.request_id):
            raise Phase64ExecutionRecordError("execution_evidence_mismatch")
        return replace(workflow, state=WorkflowState.EVIDENCE_COLLECTED,
                       controlled_research_request=request, evidence_result=evidence,
                       execution_history=[*workflow.execution_history,
                                          "phase64_executed_with_persisted_evidence"])

    @staticmethod
    def workflow_with_failure(record: Phase64ExecutionRecord, workflow: ResearchWorkflow,
                              request: ControlledResearchRequest) -> ResearchWorkflow:
        """Produce a terminal workflow snapshot without inventing evidence."""
        if record.state not in {Phase64ExecutionState.EXECUTION_FAILED,
                                Phase64ExecutionState.NO_TRANSPORT_PROOF}:
            raise Phase64ExecutionRecordError("execution_state_invalid")
        if workflow.workflow_id != record.workflow_id or request.request_id != record.request_id:
            raise Phase64ExecutionRecordError("execution_evidence_mismatch")
        return replace(workflow, state=WorkflowState.EXECUTION_FAILED,
                       controlled_research_request=request, evidence_result=None,
                       error_rationale=f"phase64:{record.failure_code}",
                       execution_history=[*workflow.execution_history,
                                          f"phase64_{record.state.value}"])

    def persist_evidence(self, record: Phase64ExecutionRecord, evidence: EvidenceResult,
                         *, workflow: ResearchWorkflow, request: ControlledResearchRequest,
                         workflow_repository) -> Phase64ExecutionRecord:
        """Persist evidence plus workflow before a caller may report it.

        The execution record is first so a repository-write failure is
        recoverable without repeating the target request.  The failure is
        deliberately surfaced; callers cannot report campaign completion.
        """
        completed = self.record_evidence(record, evidence, workflow=workflow, request=request)
        try:
            workflow_repository.update(self.workflow_with_evidence(completed, workflow, request))
        except Exception as exc:
            raise Phase64ExecutionRecordError("workflow_persistence_failed") from exc
        return completed

    def persist_failure(self, record: Phase64ExecutionRecord, failure_code: str,
                        *, workflow: ResearchWorkflow, request: ControlledResearchRequest,
                        workflow_repository) -> Phase64ExecutionRecord:
        failed = self.record_failure(record, failure_code)
        try:
            workflow_repository.update(self.workflow_with_failure(failed, workflow, request))
        except Exception as exc:
            raise Phase64ExecutionRecordError("workflow_persistence_failed") from exc
        return failed

    @staticmethod
    def report_entry(record: Phase64ExecutionRecord) -> dict:
        """Return report fields only from a terminal persisted outcome."""
        entry = {"execution_state": record.state.value, "http_status": None,
                 "classification": None, "failure_code": record.failure_code}
        if record.state is not Phase64ExecutionState.EXECUTED_WITH_EVIDENCE:
            return entry
        evidence = EvidenceResult.from_dict(record.evidence_result or {})
        entry["classification"] = evidence.status.value
        for line in evidence.evidence_collected:
            if isinstance(line, str) and line.startswith("GET ") and " -> " in line:
                try:
                    entry["http_status"] = int(line.rsplit(" -> ", 1)[1])
                except ValueError:
                    pass
            elif isinstance(line, str) and line.startswith("Response classification:"):
                entry["classification"] = line.split(": ", 1)[-1]
        return entry

    def _validate_binding(self, claim, workflow, task_id, request, mission, target_url) -> None:
        if not all(isinstance(item, expected) for item, expected in (
                (claim, MissionExecutionClaim), (workflow, ResearchWorkflow),
                (request, ControlledResearchRequest), (mission, MissionState))):
            raise Phase64ExecutionRecordError("execution_binding_invalid")
        if (workflow.program_id != request.program_id or mission.plan.program_id != request.program_id
                or claim.program_id != request.program_id or workflow.workflow_id == ""
                or request.bounded_plan_id != claim.bounded_plan_id
                or request.request_id != claim.request_id
                or mission.plan.mission_id != claim.mission_id
                or request.operation_category.value != claim.operation_category
                or task_id not in {task.task_id for task in workflow.research_tasks}):
            raise Phase64ExecutionRecordError("execution_binding_mismatch")
        if target_url != mission.plan.target_reference or self._source_digest(request) != claim.source_url_digest:
            raise Phase64ExecutionRecordError("execution_binding_mismatch")

    @staticmethod
    def _same_identity(left: Phase64ExecutionRecord,
                       right: Phase64ExecutionRecord) -> bool:
        fields = ("ledger_identity_digest", "program_id", "workflow_id", "task_id",
                  "request_id", "bounded_plan_id", "mission_id", "target_url")
        return all(getattr(left, field) == getattr(right, field) for field in fields)

    @staticmethod
    def _source_digest(request: ControlledResearchRequest) -> str:
        urls = [ref.source_value for ref in request.evidence_references
                if ref.source_field in {"url", "endpoint", "asset"}]
        if len(urls) != 1 or not isinstance(urls[0], str):
            raise Phase64ExecutionRecordError("execution_binding_mismatch")
        return hashlib.sha256(urls[0].encode("utf-8")).hexdigest()

    def _transition(self, record, expected, next_state):
        if record.state is not expected:
            raise Phase64ExecutionRecordError("execution_state_invalid")
        return self._replace(record, Phase64ExecutionRecord(
            **{**record.to_dict(), "state": next_state}))

    def _replace(self, old, new):
        current = self.load(old.ledger_identity_digest)
        if current != old:
            raise Phase64ExecutionRecordError("execution_record_conflict")
        self._write(new, replace=True)
        return new

    def _write_new(self, record):
        path = self._path(record.ledger_identity_digest)
        try:
            with path.open("x", encoding="utf-8") as target:
                target.write(json.dumps(record.to_dict(), sort_keys=True, separators=(",", ":")))
                target.flush(); os.fsync(target.fileno())
        except OSError as exc:
            raise Phase64ExecutionRecordError("execution_record_unavailable") from exc

    def _write(self, record, *, replace: bool):
        path = self._path(record.ledger_identity_digest)
        temporary = path.with_suffix(".tmp")
        try:
            with temporary.open("x", encoding="utf-8") as target:
                target.write(json.dumps(record.to_dict(), sort_keys=True, separators=(",", ":")))
                target.flush(); os.fsync(target.fileno())
            os.replace(temporary, path)
        except OSError as exc:
            temporary.unlink(missing_ok=True)
            raise Phase64ExecutionRecordError("execution_record_unavailable") from exc
