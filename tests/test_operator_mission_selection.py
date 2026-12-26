"""Offline safety tests for the operator selection bridge."""
from __future__ import annotations

import time
import unittest

from agent.hunting_planner import HuntingCandidate, HuntingPlan, RequiredAuthorization
from agent.live_authorization import validate_live_authorization
from agent.operator_mission_selection import (
    OperatorMissionSelectionError, SelectionStatus, present_candidate_missions,
    select_candidate_mission)
from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
from agent.controlled_execution import ControlledOperationCategory
from agent.mission_control import (MissionPlan, MissionProvenance,
                                   create_live_mission_state, emergency_stop_mission)
from models.program import Program
from models.scope import Scope, ScopeAsset


PROGRAM = "selection-program"
URL = "https://api.example.test/authorized/resource?id=redacted"


def candidate(**changes):
    data = dict(candidate_id="candidate-1", program_id=PROGRAM, category="potential_xss_indicator",
                capability="xss_reflection", target_reference=URL,
                evidence_references=("parameter:p-1",), reason="existing parameter evidence applies",
                required_authorization=RequiredAuthorization.NONE, authorization_details=(),
                execution_route="http_get_evidence_check", expected_request_count=1,
                invalidation_conditions=("scope loss",))
    data.update(changes)
    return HuntingCandidate(**data)


def program():
    return Program(program_id=PROGRAM, name="Selection program", scope=Scope(
        program_id=PROGRAM, in_scope=[ScopeAsset(value="example.test")]))


def plan(*candidates):
    return HuntingPlan("bbh-hunting-plan-v1", PROGRAM, tuple(candidates))


def make_test_case():
    return SecurityTestCase(test_case_id="tc-selection", program_id=PROGRAM,
                            hypothesis_id="hyp-1", operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
                            validation_status=TestCaseValidationStatus.VALID)


def live_auth():
    return validate_live_authorization(program_id=PROGRAM, test_case_id="tc-selection",
        capability="xss_reflection", hostname="api.example.test", authorization_reference="operator-record",
        allowed_paths=("/authorized",), human_approval_recorded=True,
        expiration_epoch=int(time.time()) + 300)


class TestOperatorMissionSelection(unittest.TestCase):
    def test_presentation_is_finite_and_explains_selection(self):
        presentation = present_candidate_missions(program(), plan(candidate()))
        self.assertEqual(len(presentation.missions), 1)
        shown = presentation.missions[0]
        self.assertEqual(shown.hostname, "api.example.test")
        self.assertEqual(shown.allowed_path, "/authorized/resource")
        self.assertTrue(shown.required_operator_approval)
        self.assertIn("LiveAuthorization", " ".join(shown.missing_prerequisites))
        self.assertIn("Proposed capability", presentation.to_markdown())

    def test_human_selection_derives_exact_data_but_never_executes(self):
        presentation = present_candidate_missions(program(), plan(candidate()))
        selected = select_candidate_mission(presentation, "candidate-1", "operator-a",
                                            test_case=make_test_case(), live_authorization=live_auth())
        self.assertEqual(selected.status, SelectionStatus.PENDING_EXISTING_GATES)
        self.assertEqual(selected.derived_hostname, "api.example.test")
        self.assertEqual(selected.derived_allowed_paths, ("/authorized/resource",))
        self.assertEqual(selected.test_case_id, "tc-selection")
        self.assertEqual(selected.derived_request_budget, 1)
        self.assertFalse(selected.execution_authorized)

    def test_unselected_candidate_is_refused(self):
        presentation = present_candidate_missions(program(), plan(candidate()))
        with self.assertRaises(OperatorMissionSelectionError):
            select_candidate_mission(presentation, "not-present", "operator-a")

    def test_missing_prerequisites_are_blocked(self):
        presentation = present_candidate_missions(program(), plan(candidate()))
        selected = select_candidate_mission(presentation, "candidate-1", "operator-a")
        self.assertEqual(selected.status, SelectionStatus.BLOCKED_PENDING_AUTHORIZATION)
        self.assertIn("SecurityTestCase is missing.", selected.missing_prerequisites)
        self.assertIn("LiveAuthorization is missing.", selected.missing_prerequisites)

    def test_scope_mismatch_fails_closed_before_presentation(self):
        bad = candidate(target_reference="https://outside.example/authorized")
        with self.assertRaises(OperatorMissionSelectionError):
            present_candidate_missions(program(), plan(bad))

    def test_live_authorization_mismatch_is_blocked(self):
        presentation = present_candidate_missions(program(), plan(candidate()))
        bad_auth = validate_live_authorization(program_id=PROGRAM, test_case_id="tc-selection",
            capability="xss_reflection", hostname="api.example.test", authorization_reference="operator-record",
            allowed_paths=("/other",), human_approval_recorded=True,
            expiration_epoch=int(time.time()) + 300)
        selected = select_candidate_mission(presentation, "candidate-1", "operator-a",
                                            test_case=make_test_case(), live_authorization=bad_auth)
        self.assertEqual(selected.status, SelectionStatus.BLOCKED_PENDING_AUTHORIZATION)

    def test_persisted_stop_state_blocks_selected_mission(self):
        presentation = present_candidate_missions(program(), plan(candidate()))
        stopped = emergency_stop_mission(create_live_mission_state(MissionPlan(
            mission_id="stopped-selection", program_id=PROGRAM, target_reference=URL,
            scope_summary="example.test /authorized", provenance=MissionProvenance.LIVE_REAL,
            budget_summary={"max_requests": 1}, stop_conditions=("operator stop",),
            human_selected_by="operator-a")), "operator stop")
        selected = select_candidate_mission(presentation, "candidate-1", "operator-a",
                                            test_case=make_test_case(), live_authorization=live_auth(),
                                            mission_state=stopped)
        self.assertFalse(selected.execution_authorized)
        self.assertEqual(selected.status, SelectionStatus.BLOCKED_PENDING_AUTHORIZATION)
        self.assertIn("Persisted mission stop state", " ".join(selected.missing_prerequisites))
