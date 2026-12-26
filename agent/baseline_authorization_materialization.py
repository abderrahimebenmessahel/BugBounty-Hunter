"""Verified but non-authorizing input for a future baseline authorization path."""
from __future__ import annotations
import hashlib
import json
from dataclasses import dataclass
from agent.baseline_approval import BaselineApprovalRecord
from agent.baseline_authorization_eligibility import BaselineAuthorizationEligibility
from agent.baseline_authorization_policy import (BaselineAuthorizationPolicy, BaselineAuthorizationPolicyDecision, BaselineAuthorizationPolicyError, decide_baseline_authorization_policy)
from agent.baseline_observation import BaselineApprovalPacket, BaselineMissionPackage, BaselineObservationIntent, BaselineObservationMission
from agent.research_state_kernel import ResearchStateRepository
from agent.security_test_case import SecurityTestCase
from models.program import Program
from scope_validator import ScopeValidator

BASELINE_FUTURE_CAPABILITY = "baseline_observation"

class BaselineMaterializationError(ValueError):
    """Raised when no safe future materialization input can be represented."""

def _fp(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]

@dataclass(frozen=True)
class BaselineLiveAuthorizationMaterialization:
    """Exact future authorization input, explicitly not LiveAuthorization."""
    materialization_id: str; fingerprint: str; program_id: str
    scope_snapshot_fingerprint: str; asset: str; asset_type: str; target_url: str
    exact_path: str; method: str; capability: str; request_budget: int
    valid_from: str; expires_at: str; intent_id: str; test_case_id: str
    mission_id: str; mission_package_id: str; approval_packet_id: str
    approval_record_id: str; eligibility_id: str; policy_decision_id: str
    credential_policy: str = "NONE"; allow_redirects: bool = False
    allow_query_expansion: bool = False; allow_payload: bool = False
    execution_authorized: bool = False

def materialize_baseline_authorization_input(*, policy: BaselineAuthorizationPolicy,
        policy_decision: BaselineAuthorizationPolicyDecision,
        eligibility: BaselineAuthorizationEligibility, repository: ResearchStateRepository,
        program: Program, scope_validator: ScopeValidator, intent: BaselineObservationIntent,
        test_case: SecurityTestCase, mission: BaselineObservationMission,
        packet: BaselineApprovalPacket, package: BaselineMissionPackage,
        approval_record: BaselineApprovalRecord,
        capability: str = BASELINE_FUTURE_CAPABILITY) -> BaselineLiveAuthorizationMaterialization:
    """Recompute Phase 54; do not create authorization, provenance, or requests."""
    if capability != BASELINE_FUTURE_CAPABILITY:
        raise BaselineMaterializationError("only baseline_observation capability is representable")
    try:
        expected = decide_baseline_authorization_policy(policy=policy, eligibility=eligibility,
            repository=repository, program=program, scope_validator=scope_validator, intent=intent,
            test_case=test_case, mission=mission, packet=packet, package=package,
            approval_record=approval_record)
    except (BaselineAuthorizationPolicyError, ValueError, TypeError) as exc:
        raise BaselineMaterializationError("baseline policy decision is invalid") from exc
    if policy_decision != expected or policy_decision.execution_authorized:
        raise BaselineMaterializationError("policy decision is not exact and non-authorizing")
    bindings=(policy.program_id,policy.scope_snapshot_fingerprint,policy.asset,policy.asset_type,
        policy.target_url,policy.exact_path,policy.method,policy.credential_policy,policy.request_budget,
        intent.intent_id,test_case.test_case_id,mission.mission_id,package.package_id,packet.packet_id,
        approval_record.record_id,eligibility.eligibility_id)
    expected_bindings=(program.program_id,intent.scope_snapshot_fingerprint,intent.selected_scope_asset_value,
        "other","https://hackerone.com/mcp","/mcp","GET","NONE",1,intent.intent_id,
        test_case.test_case_id,mission.mission_id,package.package_id,packet.packet_id,
        approval_record.record_id,eligibility.eligibility_id)
    if bindings != expected_bindings or any((policy.allow_redirects,policy.allow_query_expansion,policy.allow_payload,policy.execution_authorized)):
        raise BaselineMaterializationError("materialization bindings are not exact")
    material=(policy_decision.decision_id, eligibility.eligibility_id, capability, policy.expires_at)
    fingerprint=_fp(material)
    return BaselineLiveAuthorizationMaterialization("baseline-materialization-"+fingerprint,fingerprint,
        program.program_id,intent.scope_snapshot_fingerprint,intent.selected_scope_asset_value,"other",
        intent.target_url,intent.exact_path,"GET",capability,1,policy.valid_from,policy.expires_at,
        intent.intent_id,test_case.test_case_id,mission.mission_id,package.package_id,packet.packet_id,
        approval_record.record_id,eligibility.eligibility_id,policy_decision.decision_id)
