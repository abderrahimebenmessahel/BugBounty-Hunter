"""Offline eligibility proof for one durably granted baseline observation.

This module intentionally stops before any authorization or request creation.
It derives a typed, immutable eligibility result from the already-persisted
human decision and revalidates every baseline binding at the point of use.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime

from agent.baseline_approval import (
    BaselineApprovalError, BaselineApprovalRecord, _validate_chain,
    replay_baseline_approval_records,
)
from agent.baseline_observation import (
    BASELINE_OBSERVATION_KIND, BaselineApprovalPacket, BaselineApprovalState,
    BaselineMissionPackage, BaselineObservationIntent, BaselineObservationMission,
)
from agent.research_state_kernel import ResearchStateRepository
from agent.security_test_case import SecurityTestCase
from models.program import Program
from scope_validator import ScopeValidator


class BaselineEligibilityError(ValueError):
    """Raised when a baseline decision cannot safely prove eligibility."""


def _digest(value: object) -> str:
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()[:16]


def _time(value: str) -> datetime:
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError) as exc:
        raise BaselineEligibilityError("approval timestamp is invalid") from exc
    if result.tzinfo is None:
        raise BaselineEligibilityError("approval timestamp requires a timezone")
    return result


@dataclass(frozen=True)
class BaselineAuthorizationEligibility:
    """A non-authorizing proof for future policy evaluation only.

    It is not a LiveAuthorization, credential, request, provenance token, or
    execution permission.  ``execution_authorized`` is permanently false.
    """
    eligibility_id: str
    program_id: str
    scope_snapshot_fingerprint: str
    asset: str
    asset_type: str
    target_url: str
    exact_path: str
    method: str
    purpose: str
    credential_policy: str
    intent_id: str
    test_case_id: str
    mission_id: str
    mission_package_id: str
    approval_packet_id: str
    approval_record_id: str
    approval_decision: BaselineApprovalState
    decision_timestamp: str
    approver_reference: str
    execution_authorized: bool = False


def derive_baseline_authorization_eligibility(*, repository: ResearchStateRepository,
                                              program: Program, scope_validator: ScopeValidator,
                                              intent: BaselineObservationIntent,
                                              test_case: SecurityTestCase,
                                              mission: BaselineObservationMission,
                                              packet: BaselineApprovalPacket,
                                              package: BaselineMissionPackage,
                                              approval_record: BaselineApprovalRecord
                                              ) -> BaselineAuthorizationEligibility:
    """Derive eligibility only from one exact, durable, explicit GRANTED record."""
    try:
        _validate_chain(program, scope_validator, intent, test_case, mission, packet, package)
        records = replay_baseline_approval_records(repository)
    except (BaselineApprovalError, ValueError, TypeError) as exc:
        raise BaselineEligibilityError("baseline approval chain is not valid") from exc
    if not isinstance(approval_record, BaselineApprovalRecord) or approval_record not in records:
        raise BaselineEligibilityError("approval record is not durably replayable")
    if approval_record.decision is not BaselineApprovalState.APPROVAL_GRANTED:
        raise BaselineEligibilityError("only an explicit granted decision is eligible")
    if not isinstance(approval_record.approver_reference, str) or not approval_record.approver_reference.strip():
        raise BaselineEligibilityError("granted approval requires an approver reference")
    related = [record for record in records if record.mission_package_id == package.package_id]
    requested = [record for record in related if record.decision is BaselineApprovalState.APPROVAL_REQUESTED]
    terminal = [record for record in related if record.decision is not BaselineApprovalState.APPROVAL_REQUESTED]
    if len(requested) != 1 or terminal != [approval_record]:
        raise BaselineEligibilityError("approval decision history is conflicting")
    if _time(approval_record.decision_timestamp) < _time(requested[0].decision_timestamp):
        raise BaselineEligibilityError("approval predates its request")
    fields = (
        (approval_record.program_id, intent.program_id),
        (approval_record.scope_snapshot_fingerprint, intent.scope_snapshot_fingerprint),
        (approval_record.asset, intent.selected_scope_asset_value),
        (approval_record.asset_type, intent.selected_scope_asset_type),
        (approval_record.target_url, intent.target_url),
        (approval_record.exact_path, intent.exact_path),
        (approval_record.intent_id, intent.intent_id),
        (approval_record.test_case_id, test_case.test_case_id),
        (approval_record.mission_id, mission.mission_id),
        (approval_record.mission_package_id, package.package_id),
        (approval_record.approval_packet_id, packet.packet_id),
        (approval_record.operation, "GET"),
        (approval_record.purpose, BASELINE_OBSERVATION_KIND),
    )
    if any(actual != expected for actual, expected in fields):
        raise BaselineEligibilityError("approval record bindings do not match the baseline chain")
    if (approval_record.execution_authorized or intent.target_url != "https://hackerone.com/mcp" or
            intent.exact_path != "/mcp" or intent.selected_scope_asset_type != "other"):
        raise BaselineEligibilityError("baseline eligibility exact safety binding is invalid")
    material = (approval_record.record_id, intent.intent_id, test_case.test_case_id, mission.mission_id,
                package.package_id, packet.packet_id, approval_record.decision_timestamp,
                approval_record.approver_reference)
    return BaselineAuthorizationEligibility(
        "baseline-eligibility-" + _digest(material), program.program_id,
        intent.scope_snapshot_fingerprint, intent.selected_scope_asset_value,
        intent.selected_scope_asset_type, intent.target_url, intent.exact_path, "GET",
        BASELINE_OBSERVATION_KIND, "NONE", intent.intent_id, test_case.test_case_id,
        mission.mission_id, package.package_id, packet.packet_id, approval_record.record_id,
        approval_record.decision, approval_record.decision_timestamp,
        approval_record.approver_reference, False,
    )
