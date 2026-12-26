"""Offline-only policy boundary after baseline eligibility.

This is deliberately a policy decision, never a LiveAuthorization or an
executable request.  It cannot mint provenance, credentials, or authority.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime

from agent.baseline_approval import BaselineApprovalRecord
from agent.baseline_authorization_eligibility import (
    BaselineAuthorizationEligibility, BaselineEligibilityError,
    derive_baseline_authorization_eligibility,
)
from agent.baseline_observation import (
    BASELINE_OBSERVATION_KIND, BaselineApprovalPacket, BaselineObservationIntent,
    BaselineObservationMission, BaselineMissionPackage,
)
from agent.research_state_kernel import ResearchStateRepository
from agent.security_test_case import SecurityTestCase
from models.program import Program
from scope_validator import ScopeValidator


class BaselineAuthorizationPolicyError(ValueError):
    """Raised when a non-authorizing baseline policy cannot be satisfied."""


def _digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]


def _time(value: str) -> datetime:
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError) as exc:
        raise BaselineAuthorizationPolicyError("invalid temporal policy field") from exc
    if result.tzinfo is None:
        raise BaselineAuthorizationPolicyError("temporal policy field requires timezone")
    return result


@dataclass(frozen=True)
class BaselineAuthorizationPolicy:
    """Finite, exact, GET-only policy; every permissive feature is forbidden."""
    program_id: str; scope_snapshot_fingerprint: str; asset: str; asset_type: str
    target_url: str; exact_path: str; method: str; purpose: str
    credential_policy: str; request_budget: int; valid_from: str; expires_at: str
    allow_redirects: bool = False; allow_query_expansion: bool = False
    allow_payload: bool = False; execution_authorized: bool = False


@dataclass(frozen=True)
class BaselineAuthorizationPolicyDecision:
    """A deterministic PASS proof, not an authorization or request."""
    decision_id: str; policy_fingerprint: str; eligibility_id: str
    program_id: str; approval_record_id: str; approver_reference: str
    decision_timestamp: str; request_budget: int; expires_at: str
    policy_satisfied: bool = True; execution_authorized: bool = False


def build_baseline_authorization_policy(eligibility: BaselineAuthorizationEligibility, *, expires_at: str) -> BaselineAuthorizationPolicy:
    """Create the sole exact policy shape from already-verified eligibility."""
    if not isinstance(eligibility, BaselineAuthorizationEligibility) or eligibility.execution_authorized:
        raise BaselineAuthorizationPolicyError("eligible non-authorizing baseline input is required")
    return BaselineAuthorizationPolicy(eligibility.program_id, eligibility.scope_snapshot_fingerprint,
        eligibility.asset, eligibility.asset_type, eligibility.target_url, eligibility.exact_path,
        eligibility.method, eligibility.purpose, eligibility.credential_policy, 1,
        eligibility.decision_timestamp, expires_at)


def decide_baseline_authorization_policy(*, policy: BaselineAuthorizationPolicy,
                                         eligibility: BaselineAuthorizationEligibility,
                                         repository: ResearchStateRepository, program: Program,
                                         scope_validator: ScopeValidator, intent: BaselineObservationIntent,
                                         test_case: SecurityTestCase, mission: BaselineObservationMission,
                                         packet: BaselineApprovalPacket, package: BaselineMissionPackage,
                                         approval_record: BaselineApprovalRecord) -> BaselineAuthorizationPolicyDecision:
    """Reconstruct and compare the whole chain, then return a non-authorizing PASS."""
    if not isinstance(policy, BaselineAuthorizationPolicy):
        raise BaselineAuthorizationPolicyError("typed baseline policy is required")
    try:
        expected = derive_baseline_authorization_eligibility(repository=repository, program=program,
            scope_validator=scope_validator, intent=intent, test_case=test_case, mission=mission,
            packet=packet, package=package, approval_record=approval_record)
    except (BaselineEligibilityError, ValueError, TypeError) as exc:
        raise BaselineAuthorizationPolicyError("eligibility chain is invalid") from exc
    if eligibility != expected:
        raise BaselineAuthorizationPolicyError("eligibility identity or bindings are inconsistent")
    values = (policy.program_id, policy.scope_snapshot_fingerprint, policy.asset, policy.asset_type,
        policy.target_url, policy.exact_path, policy.method, policy.purpose, policy.credential_policy)
    expected_values = (expected.program_id, expected.scope_snapshot_fingerprint, expected.asset, expected.asset_type,
        "https://hackerone.com/mcp", "/mcp", "GET", BASELINE_OBSERVATION_KIND, "NONE")
    if (values != expected_values or policy.request_budget != 1 or policy.execution_authorized or
        policy.allow_redirects or policy.allow_query_expansion or policy.allow_payload):
        raise BaselineAuthorizationPolicyError("policy is not the exact finite baseline policy")
    start, expiry = _time(policy.valid_from), _time(policy.expires_at)
    if start != _time(expected.decision_timestamp) or expiry <= start:
        raise BaselineAuthorizationPolicyError("policy window is invalid or expired")
    material = (expected.eligibility_id, approval_record.record_id, policy.expires_at, policy.request_budget)
    fingerprint = _digest(material)
    return BaselineAuthorizationPolicyDecision("baseline-policy-decision-" + fingerprint, fingerprint,
        expected.eligibility_id, expected.program_id, approval_record.record_id,
        expected.approver_reference, expected.decision_timestamp, policy.request_budget,
        policy.expires_at, True, False)
