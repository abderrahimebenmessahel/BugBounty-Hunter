"""Phase 31 adversarial tests for the human-gated live boundary.

All tests use an intercepted HTTP function.  No external target, DNS lookup,
credential, or live authorization is used by this suite.
"""
from __future__ import annotations

import time
import unittest
from unittest import mock

from agent.approval_gate import AuthorizationDecision, DecisionType
from agent.controlled_evidence import ControlledEvidenceExecutor
from agent.controlled_execution import (
    ControlledOperationCategory, ControlledResearchRequest)
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
from agent.live_authorization import LiveAuthError, validate_live_authorization
from agent.live_scope_gate import validate_live_request
from agent.live_validation import (
    BLOCKED_PENDING_AUTHORIZATION, LiveValidationRunner, LiveValidationStatus)
from agent.mission_control import (
    MissionPlan, MissionProvenance, MissionStateEnum, create_live_mission_state,
    derive_mission_id, emergency_stop_mission, transition_mission_state)
from agent.research_planning import EvidenceReference, EvidenceType
from ingestion.transport import PROVENANCE_TOKEN_FACTORY
from models.scope import Scope, ScopeAsset
from scope_validator import ScopeValidator


PROGRAM = "phase31-test"
URL = "https://example.test/authorized/path?ephemeral=redacted"


class _Response:
    status_code = 200
    headers = {"Server": "fixture", "Content-Type": "text/plain"}

    def iter_content(self, chunk_size):
        yield b"controlled fixture response"

    def close(self):
        return None


def _auth(**changes):
    values = dict(
        program_id=PROGRAM,
        test_case_id="tc-phase31",
        capability="http_get_evidence_check",
        hostname="example.test",
        authorization_reference="approval-record-31",
        allowed_paths=("/authorized",),
        human_approval_recorded=True,
        expiration_epoch=int(time.time()) + 300,
    )
    values.update(changes)
    return validate_live_authorization(**values)


def _mission(auth):
    plan = MissionPlan(
        mission_id=derive_mission_id(PROGRAM, URL, MissionProvenance.LIVE_REAL),
        program_id=PROGRAM,
        target_reference=URL,
        scope_summary="exact example.test path /authorized",
        provenance=MissionProvenance.LIVE_REAL,
        budget_summary={"max_requests": auth.max_requests},
        stop_conditions=("operator stop", "budget exhausted", "scope loss"),
        human_selected_by="operator-31")
    state = create_live_mission_state(plan)
    for next_state in (
            MissionStateEnum.APPROVAL_REQUIRED, MissionStateEnum.APPROVED,
            MissionStateEnum.AUTHORIZATION_REQUIRED, MissionStateEnum.AUTHORIZED,
            MissionStateEnum.EXECUTABLE):
        state = transition_mission_state(state, next_state, "test progression")
    return state


def _controlled_request(auth, *, test_case_id="tc-phase31", token=None):
    return ControlledResearchRequest(
        request_id="req-phase31", bounded_plan_id="plan-phase31",
        program_id=PROGRAM, decision=DecisionType.APPROVED,
        reviewer="operator-31", decision_rationale="explicit approval",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="explicit scope authorization",
        title="controlled test", description="read-only evidence test",
        category="security_test_execution", priority="low", rationale="test",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={"test_case_id": test_case_id},
        evidence_references=[EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="url",
            source_value=URL, program_id=PROGRAM)],
        authorized_scope_summary="https://example.test",
        applicable_restrictions=["read only"],
        provenance_token=token or PROVENANCE_TOKEN_FACTORY.create(
            "HttpBugcrowdTransport", "phase31-test"))


def _executor():
    validator = ScopeValidator()
    validator.load_scope(Scope(
        program_id=PROGRAM, in_scope=[ScopeAsset(value="example.test")]))
    return ControlledEvidenceExecutor(
        adapters=[HttpGetEvidenceAdapter(scope_validator=validator)])


class TestPhase31LiveValidation(unittest.TestCase):
    def test_live_authorization_requires_finite_window(self):
        with self.assertRaises(LiveAuthError):
            _auth(expiration_epoch=None)

    def test_scope_gate_rejects_encoded_traversal_and_bad_port(self):
        auth = _auth()
        self.assertFalse(validate_live_request(
            auth, "https://example.test/authorized/%252e%252e/admin", "GET").authorized)
        self.assertFalse(validate_live_request(
            auth, "https://example.test:invalid/authorized", "GET").authorized)

    def test_missing_canonical_chain_blocks_without_network(self):
        runner = LiveValidationRunner(_auth())
        status, evidence, _ = runner.run(URL, mission_state=_mission(runner.auth))
        self.assertEqual(status, BLOCKED_PENDING_AUTHORIZATION)
        self.assertIsNone(evidence)

    def test_persisted_emergency_stop_blocks_before_execution(self):
        auth = _auth()
        state = emergency_stop_mission(_mission(auth), "operator stop")
        runner = LiveValidationRunner(auth)
        with mock.patch("requests.get") as get:
            status, evidence, _ = runner.run(
                URL, mission_state=state, controlled_request=_controlled_request(auth),
                evidence_executor=_executor())
        self.assertEqual(status, LiveValidationStatus.BLOCKED_EMERGENCY_STOP.value)
        self.assertIsNone(evidence)
        get.assert_not_called()

    def test_unbound_test_case_is_blocked_before_network(self):
        auth = _auth()
        runner = LiveValidationRunner(auth)
        with mock.patch("requests.get") as get:
            status, evidence, _ = runner.run(
                URL, mission_state=_mission(auth),
                controlled_request=_controlled_request(auth, test_case_id="different"),
                evidence_executor=_executor())
        self.assertEqual(status, LiveValidationStatus.BLOCKED_APPROVAL.value)
        self.assertIsNone(evidence)
        get.assert_not_called()

    def test_untrusted_provenance_is_blocked_before_network(self):
        auth = _auth()
        runner = LiveValidationRunner(auth)
        token = PROVENANCE_TOKEN_FACTORY.create("UnregisteredTransport", "bad")
        with mock.patch("requests.get") as get:
            status, evidence, _ = runner.run(
                URL, mission_state=_mission(auth),
                controlled_request=_controlled_request(auth, token=token),
                evidence_executor=_executor())
        self.assertEqual(status, LiveValidationStatus.BLOCKED_APPROVAL.value)
        self.assertIsNone(evidence)
        get.assert_not_called()

    def test_canonical_controlled_chain_records_sanitized_live_evidence(self):
        auth = _auth(max_requests=1)
        runner = LiveValidationRunner(auth)
        with mock.patch("agent.http_get_evidence_adapter.requests.get", return_value=_Response()) as get:
            status, evidence, audit = runner.run(
                URL, mission_state=_mission(auth), controlled_request=_controlled_request(auth),
                evidence_executor=_executor())
        self.assertEqual(status, LiveValidationStatus.VERIFIED_LIVE.value)
        self.assertEqual(evidence.provenance, "LIVE_REAL")
        self.assertNotIn("ephemeral=redacted", evidence.target)
        self.assertTrue(all("Body preview" not in line for line in evidence.evidence_lines))
        self.assertTrue(audit.human_review_required)
        get.assert_called_once()

    def test_budget_blocks_second_attempt(self):
        auth = _auth(max_requests=1)
        runner = LiveValidationRunner(auth)
        with mock.patch("agent.http_get_evidence_adapter.requests.get", return_value=_Response()) as get:
            runner.run(URL, mission_state=_mission(auth), controlled_request=_controlled_request(auth), evidence_executor=_executor())
            status, evidence, _ = runner.run(URL, mission_state=_mission(auth), controlled_request=_controlled_request(auth), evidence_executor=_executor())
        self.assertEqual(status, LiveValidationStatus.BLOCKED_BUDGET.value)
        self.assertIsNone(evidence)
        get.assert_called_once()
