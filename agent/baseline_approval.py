"""Durable, offline-only human-decision records for baseline observations.

This module deliberately records an approval request or an explicit operator
decision.  It never creates a LiveAuthorization, execution provenance, or a
network request.  In particular, an approval record always remains
``execution_authorized=False``.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Optional, Tuple
from urllib.parse import urlsplit

from agent.baseline_observation import (
    BASELINE_OBSERVATION_KIND, BaselineApprovalPacket, BaselineApprovalState,
    BaselineMissionPackage, BaselineObservationError, BaselineObservationIntent,
    BaselineObservationMission, BaselineSecurityTestCaseValidator,
    scope_snapshot_fingerprint,
)
from agent.controlled_execution import ControlledOperationCategory
from agent.research_state_kernel import ResearchEventType, ResearchStateRepository
from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
from models.program import Platform, Program
from scope_validator import AuthorizationResult, ScopeValidator

BASELINE_APPROVAL_SCHEMA = "bbh-baseline-approval-v1"


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _fingerprint(value: object) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()[:16]


class BaselineApprovalError(ValueError):
    """Raised when a durable baseline approval cannot be safely represented."""


@dataclass(frozen=True)
class BaselineApprovalRecord:
    """An immutable decision event bound to one exact baseline package.

    ``APPROVAL_REQUESTED`` is the only state created by request construction.
    A terminal decision requires an explicit non-empty operator reference and
    timestamp; it still grants no execution authority.
    """
    record_id: str
    program_id: str
    scope_snapshot_fingerprint: str
    asset: str
    asset_type: str
    target_url: str
    exact_path: str
    operation: str
    purpose: str
    intent_id: str
    test_case_id: str
    mission_id: str
    mission_package_id: str
    approval_packet_id: str
    decision: BaselineApprovalState
    decision_timestamp: str
    approver_reference: Optional[str]
    execution_authorized: bool
    fingerprint: str

    def material(self) -> dict:
        return {
            "schema": BASELINE_APPROVAL_SCHEMA, "record_id": self.record_id,
            "program_id": self.program_id, "scope_snapshot_fingerprint": self.scope_snapshot_fingerprint,
            "asset": self.asset, "asset_type": self.asset_type, "target_url": self.target_url,
            "exact_path": self.exact_path, "operation": self.operation, "purpose": self.purpose,
            "intent_id": self.intent_id, "test_case_id": self.test_case_id, "mission_id": self.mission_id,
            "mission_package_id": self.mission_package_id, "approval_packet_id": self.approval_packet_id,
            "decision": self.decision.value, "decision_timestamp": self.decision_timestamp,
            "approver_reference": self.approver_reference, "execution_authorized": False,
        }

    def to_dict(self) -> dict:
        value = self.material(); value["fingerprint"] = self.fingerprint
        return value

    @classmethod
    def from_dict(cls, value: dict) -> "BaselineApprovalRecord":
        if not isinstance(value, dict) or value.get("schema") != BASELINE_APPROVAL_SCHEMA:
            raise BaselineApprovalError("unsupported baseline approval record")
        try:
            record = cls(
                value["record_id"], value["program_id"], value["scope_snapshot_fingerprint"],
                value["asset"], value["asset_type"], value["target_url"], value["exact_path"],
                value["operation"], value["purpose"], value["intent_id"], value["test_case_id"],
                value["mission_id"], value["mission_package_id"], value["approval_packet_id"],
                BaselineApprovalState(value["decision"]), value["decision_timestamp"],
                value.get("approver_reference"), value["execution_authorized"], value["fingerprint"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise BaselineApprovalError("malformed baseline approval record") from exc
        if record.execution_authorized or record.fingerprint != _fingerprint(record.material()):
            raise BaselineApprovalError("forged or authorizing baseline approval record")
        _validate_decision_fields(record.decision, record.decision_timestamp, record.approver_reference)
        _validate_record_bindings(record)
        return record


def _validate_decision_fields(decision: BaselineApprovalState, timestamp: str,
                              approver_reference: Optional[str]) -> None:
    if not isinstance(timestamp, str) or not timestamp:
        raise BaselineApprovalError("decision timestamp is required")
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise BaselineApprovalError("decision timestamp must be ISO-8601") from exc
    if parsed.tzinfo is None:
        raise BaselineApprovalError("decision timestamp must include timezone")
    if decision is BaselineApprovalState.APPROVAL_REQUESTED:
        if approver_reference is not None:
            raise BaselineApprovalError("approval request has no approver")
    elif not isinstance(approver_reference, str) or not approver_reference.strip():
        raise BaselineApprovalError("explicit operator reference is required")


def _validate_record_bindings(record: BaselineApprovalRecord) -> None:
    """Validate the self-contained, exact identity during durable replay."""
    required = (record.record_id, record.program_id, record.scope_snapshot_fingerprint, record.asset,
                record.asset_type, record.target_url, record.exact_path, record.intent_id, record.test_case_id,
                record.mission_id, record.mission_package_id, record.approval_packet_id)
    if any(not isinstance(value, str) or not value for value in required):
        raise BaselineApprovalError("baseline approval binding is incomplete")
    try:
        parsed = urlsplit(record.target_url)
    except ValueError as exc:
        raise BaselineApprovalError("baseline approval URL is malformed") from exc
    if (record.asset != record.target_url or parsed.scheme != "https" or not parsed.hostname or
            parsed.username or parsed.password or parsed.query or parsed.fragment or
            parsed.path != record.exact_path or parsed.path in ("", "/") or
            record.operation != "GET" or record.purpose != BASELINE_OBSERVATION_KIND):
        raise BaselineApprovalError("baseline approval exact binding is invalid")


def _event_for(decision: BaselineApprovalState) -> ResearchEventType:
    return {
        BaselineApprovalState.APPROVAL_REQUESTED: ResearchEventType.APPROVAL_REQUESTED,
        BaselineApprovalState.APPROVAL_GRANTED: ResearchEventType.APPROVAL_GRANTED,
        BaselineApprovalState.APPROVAL_REJECTED: ResearchEventType.APPROVAL_REJECTED,
    }[decision]


def _validate_chain(program: Program, scope_validator: ScopeValidator,
                    intent: BaselineObservationIntent, test_case: SecurityTestCase,
                    mission: BaselineObservationMission, packet: BaselineApprovalPacket,
                    package: BaselineMissionPackage) -> None:
    if not isinstance(program, Program) or program.scope is None or not isinstance(scope_validator, ScopeValidator):
        raise BaselineApprovalError("Program, ScopeValidator, and baseline chain are required")
    if program.scope.program_id != program.program_id:
        raise BaselineApprovalError("program scope identity mismatch")
    source_platform = {"HackerOne": Platform.HACKERONE, "Bugcrowd": Platform.BUGCROWD}
    if source_platform.get(program.scope.source) is not program.platform:
        raise BaselineApprovalError("program platform and scope source are inconsistent")
    actual_scope = scope_snapshot_fingerprint(program.scope)
    loaded = scope_validator.get_scope(program.program_id)
    if (loaded is None or scope_snapshot_fingerprint(loaded) != actual_scope or
            scope_validator.validate(program.program_id, intent.target_url) is not AuthorizationResult.AUTHORIZED):
        raise BaselineApprovalError("scope is stale, unloaded, or does not authorize exact asset")
    if BaselineSecurityTestCaseValidator.validate(test_case, intent) is not TestCaseValidationStatus.VALID:
        raise BaselineApprovalError("invalid baseline SecurityTestCase")
    if (intent.program_id != program.program_id or intent.scope_snapshot_fingerprint != actual_scope or
            intent.operation is not ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK or
            mission.program_id != program.program_id or mission.scope_snapshot_fingerprint != actual_scope or
            mission.intent_id != intent.intent_id or mission.test_case_id != test_case.test_case_id or
            packet.program_id != program.program_id or packet.scope_snapshot_fingerprint != actual_scope or
            packet.intent_id != intent.intent_id or packet.test_case_id != test_case.test_case_id or
            packet.mission_id != mission.mission_id or packet.state is not BaselineApprovalState.APPROVAL_REQUESTED or
            package.program_id != program.program_id or package.scope_snapshot_fingerprint != actual_scope or
            package.intent_id != intent.intent_id or package.test_case_id != test_case.test_case_id or
            package.mission_id != mission.mission_id or package.approval_packet_id != packet.packet_id or
            package.approval_state is not BaselineApprovalState.APPROVAL_REQUESTED):
        raise BaselineApprovalError("baseline approval chain binding mismatch")
    values = (intent.selected_scope_asset_value, mission.selected_scope_asset_value, packet.asset, package.asset,
              intent.target_url, mission.target_url, packet.target_url, package.target_url)
    if any(value != intent.target_url for value in values) or any(value != intent.exact_path for value in
            (mission.exact_path, packet.exact_path, package.exact_path)) or any(value != intent.selected_scope_asset_type for value in
            (mission.selected_scope_asset_type, packet.asset_type, package.asset_type)):
        raise BaselineApprovalError("exact asset, URL, path, or asset type binding mismatch")


def _make_record(*, decision: BaselineApprovalState, timestamp: str, approver_reference: Optional[str],
                 intent: BaselineObservationIntent, test_case: SecurityTestCase,
                 mission: BaselineObservationMission, packet: BaselineApprovalPacket,
                 package: BaselineMissionPackage) -> BaselineApprovalRecord:
    _validate_decision_fields(decision, timestamp, approver_reference)
    identity = (package.package_id, packet.packet_id, decision.value, timestamp, approver_reference or "")
    record_id = "baseline-approval-record-" + _fingerprint(identity)
    partial = BaselineApprovalRecord(record_id, intent.program_id, intent.scope_snapshot_fingerprint,
        intent.selected_scope_asset_value, intent.selected_scope_asset_type, intent.target_url, intent.exact_path,
        "GET", BASELINE_OBSERVATION_KIND, intent.intent_id, test_case.test_case_id, mission.mission_id,
        package.package_id, packet.packet_id, decision, timestamp, approver_reference, False, "")
    return replace(partial, fingerprint=_fingerprint(partial.material()))


def request_baseline_approval(*, repository: ResearchStateRepository, program: Program,
                              scope_validator: ScopeValidator, intent: BaselineObservationIntent,
                              test_case: SecurityTestCase, mission: BaselineObservationMission,
                              packet: BaselineApprovalPacket, package: BaselineMissionPackage,
                              requested_at: str) -> BaselineApprovalRecord:
    """Atomically persist only a durable REQUESTED decision event."""
    if not isinstance(repository, ResearchStateRepository) or repository.program_id != program.program_id:
        raise BaselineApprovalError("repository/program identity mismatch")
    _validate_chain(program, scope_validator, intent, test_case, mission, packet, package)
    record = _make_record(decision=BaselineApprovalState.APPROVAL_REQUESTED, timestamp=requested_at,
                          approver_reference=None, intent=intent, test_case=test_case, mission=mission,
                          packet=packet, package=package)
    refs = (intent.intent_id, test_case.test_case_id, mission.mission_id, package.package_id, packet.packet_id)
    try:
        repository.append_batch(((_event_for(record.decision), record.record_id, refs),), (record.to_dict(),))
    except ValueError as exc:
        raise BaselineApprovalError("baseline approval request could not be persisted") from exc
    return record


def record_baseline_approval_decision(*, repository: ResearchStateRepository, program: Program,
                                      scope_validator: ScopeValidator, prior_record: BaselineApprovalRecord,
                                      intent: BaselineObservationIntent, test_case: SecurityTestCase,
                                      mission: BaselineObservationMission, packet: BaselineApprovalPacket,
                                      package: BaselineMissionPackage, decision: BaselineApprovalState,
                                      decided_at: str, approver_reference: str) -> BaselineApprovalRecord:
    """Persist an explicit terminal operator decision; no authority is minted."""
    if decision not in (BaselineApprovalState.APPROVAL_GRANTED, BaselineApprovalState.APPROVAL_REJECTED):
        raise BaselineApprovalError("only requested may transition to an explicit terminal decision")
    if not isinstance(prior_record, BaselineApprovalRecord) or prior_record.decision is not BaselineApprovalState.APPROVAL_REQUESTED:
        raise BaselineApprovalError("terminal decision requires a durable requested record")
    if not isinstance(repository, ResearchStateRepository) or repository.program_id != program.program_id:
        raise BaselineApprovalError("repository/program identity mismatch")
    _validate_chain(program, scope_validator, intent, test_case, mission, packet, package)
    persisted = replay_baseline_approval_records(repository)
    if prior_record not in persisted or prior_record.mission_package_id != package.package_id:
        raise BaselineApprovalError("requested record is not durably bound to this package")
    if any(x.mission_package_id == package.package_id and x.decision is not BaselineApprovalState.APPROVAL_REQUESTED for x in persisted):
        raise BaselineApprovalError("baseline approval decision is already terminal")
    record = _make_record(decision=decision, timestamp=decided_at, approver_reference=approver_reference,
                          intent=intent, test_case=test_case, mission=mission, packet=packet, package=package)
    refs = (prior_record.record_id, intent.intent_id, test_case.test_case_id, mission.mission_id, package.package_id, packet.packet_id)
    try:
        repository.append_batch(((_event_for(record.decision), record.record_id, refs),), (record.to_dict(),))
    except ValueError as exc:
        raise BaselineApprovalError("baseline approval decision could not be persisted") from exc
    return record


def replay_baseline_approval_records(repository: ResearchStateRepository) -> Tuple[BaselineApprovalRecord, ...]:
    """Read only valid baseline records and require an exact linked decision event."""
    if not isinstance(repository, ResearchStateRepository):
        raise TypeError("ResearchStateRepository is required")
    events = {event.subject_id: event for event in repository.load_events()}
    records = []
    for raw in repository.load_records():
        if raw.get("schema") != BASELINE_APPROVAL_SCHEMA:
            continue
        record = BaselineApprovalRecord.from_dict(raw)
        event = events.get(record.record_id)
        required = {record.intent_id, record.test_case_id, record.mission_id, record.mission_package_id, record.approval_packet_id}
        if event is None or event.event_type is not _event_for(record.decision) or not required.issubset(set(event.references)):
            raise BaselineApprovalError("baseline approval event linkage is invalid")
        records.append(record)
    ordered = sorted(records, key=lambda record: events[record.record_id].revision)
    requested_by_package = {}
    terminal_packages = set()
    for record in ordered:
        event = events[record.record_id]
        if record.decision is BaselineApprovalState.APPROVAL_REQUESTED:
            if record.mission_package_id in requested_by_package:
                raise BaselineApprovalError("duplicate baseline approval request")
            requested_by_package[record.mission_package_id] = record.record_id
            continue
        prior = requested_by_package.get(record.mission_package_id)
        if (prior is None or record.mission_package_id in terminal_packages or
                prior not in event.references):
            raise BaselineApprovalError("invalid baseline approval transition")
        terminal_packages.add(record.mission_package_id)
    return tuple(ordered)
