"""Phase 32 offline HighValue → operator-mission projection tests."""
from __future__ import annotations

import time
import argparse
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agent.highvalue_planner import (
    EvidenceProvenance, HighValueCapability, HighValueCandidate, HighValuePlan,
)
from agent.hunting_planner import HuntingCandidate, HuntingPlan, RequiredAuthorization
from agent.live_authorization import validate_live_authorization
from agent.operator_mission_selection import (
    OperatorMissionSelectionError, SelectionStatus, merge_candidate_mission_lists,
    present_candidate_missions, present_high_value_candidate_missions,
    select_candidate_mission,
)
from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
from agent.controlled_execution import ControlledOperationCategory
from agent.workflow_orchestration import WorkflowOrchestrator
from bugbounty.cli.commands import workflow as workflow_command
from bugbounty.cli.main import build_parser
from models.program import Program
from models.scope import Scope, ScopeAsset
from state.workflow_repository import WorkflowRepository


PROGRAM = "phase32-program"
URL = "https://api.example.test/allowed/resource"


def program():
    return Program(program_id=PROGRAM, name="Phase 32", scope=Scope(
        program_id=PROGRAM, in_scope=[ScopeAsset(value="example.test")]))


def high_candidate(**changes):
    values = dict(
        candidate_id="hv-phase32", program_id=PROGRAM,
        capability=HighValueCapability.PARAMETER_POLLUTION,
        target_reference=URL, evidence_references=("recorded:url-1",),
        reason="recorded duplicate parameter observation", required_authorization="none",
        authorization_details=("observation only",),
        execution_route="http_get_evidence_check", expected_request_count=1,
        invalidation_conditions=("scope loss",),
        provenance_class=EvidenceProvenance.SIMULATED_OFFLINE)
    values.update(changes)
    return HighValueCandidate(**values)


def standard_candidate(**changes):
    values = dict(
        candidate_id="hc-phase32", program_id=PROGRAM,
        category="potential_xss_indicator", capability="xss_reflection",
        target_reference=URL, evidence_references=("parameter:p-1",),
        reason="standard candidate", required_authorization=RequiredAuthorization.NONE,
        authorization_details=(), execution_route="http_get_evidence_check",
        expected_request_count=1, invalidation_conditions=("scope loss",))
    values.update(changes)
    return HuntingCandidate(**values)


def _make_test_case(notes=""):
    return SecurityTestCase(
        test_case_id="tc-phase32", program_id=PROGRAM, hypothesis_id="hyp-32",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        validation_status=TestCaseValidationStatus.VALID, provenance_notes=notes)


def live_auth(capability):
    return validate_live_authorization(
        program_id=PROGRAM, test_case_id="tc-phase32", capability=capability,
        hostname="api.example.test", authorization_reference="offline-record",
        allowed_paths=("/allowed",), human_approval_recorded=True,
        expiration_epoch=int(time.time()) + 300)


class TestHighValueProjection(unittest.TestCase):
    def project(self, *candidates):
        return present_high_value_candidate_missions(
            program(), HighValuePlan("bbh-highvalue-v1", PROGRAM, tuple(candidates)))

    def test_valid_candidate_projects_to_existing_mission_shape(self):
        projection = self.project(high_candidate())
        self.assertEqual(len(projection.candidate_missions.missions), 1)
        mission = projection.candidate_missions.missions[0]
        self.assertEqual(mission.source_kind, "high_value")
        self.assertEqual(mission.source_candidate_id, "hv-phase32")
        self.assertEqual(mission.hostname, "api.example.test")
        self.assertEqual(mission.evidence_references, ("recorded:url-1",))
        self.assertFalse(projection.non_selectable)

    def test_projection_is_deterministic_ordered_and_idempotent(self):
        a = high_candidate(candidate_id="hv-b", target_reference="https://api.example.test/allowed/b")
        b = high_candidate(candidate_id="hv-a", target_reference="https://api.example.test/allowed/a")
        first = self.project(a, b).to_dict()
        second = self.project(a, b).to_dict()
        self.assertEqual(first, second)
        self.assertEqual([m["candidate_id"] for m in first["candidate_missions"]["missions"]], ["hv-a", "hv-b"])

    def test_non_url_non_https_and_out_of_scope_are_explicitly_non_selectable(self):
        projection = self.project(
            high_candidate(candidate_id="body", target_reference="recorded_body:abc"),
            high_candidate(candidate_id="http", target_reference="http://api.example.test/allowed"),
            high_candidate(candidate_id="outside", target_reference="https://outside.example/allowed"),
        )
        self.assertEqual(projection.candidate_missions.missions, ())
        self.assertEqual([candidate_id for candidate_id, _ in projection.non_selectable], ["body", "http", "outside"])

    def test_cross_program_and_non_simulated_provenance_fail_closed(self):
        with self.assertRaises(OperatorMissionSelectionError):
            self.project(high_candidate(program_id="other"))
        with self.assertRaises(OperatorMissionSelectionError):
            self.project(high_candidate(provenance_class=EvidenceProvenance.LIVE_REAL))

    def test_merge_rejects_candidate_identity_collision(self):
        standard = present_candidate_missions(program(), HuntingPlan(
            "bbh-hunting-plan-v1", PROGRAM, (standard_candidate(candidate_id="same"),)))
        high = self.project(high_candidate(candidate_id="same")).candidate_missions
        with self.assertRaises(OperatorMissionSelectionError):
            merge_candidate_mission_lists(standard, high)


class TestHighValueCorrelation(unittest.TestCase):
    def setUp(self):
        self.high = self.project = present_high_value_candidate_missions(
            program(), HighValuePlan("bbh-highvalue-v1", PROGRAM, (high_candidate(),))).candidate_missions
        self.standard = present_candidate_missions(
            program(), HuntingPlan("bbh-hunting-plan-v1", PROGRAM, (standard_candidate(),)))

    def test_highvalue_cannot_borrow_standard_test_case_or_authorization(self):
        selected = select_candidate_mission(
            self.high, "hv-phase32", "operator", test_case=_make_test_case("HuntingCandidate:hc-phase32"),
            live_authorization=live_auth("parameter_pollution"))
        self.assertEqual(selected.status, SelectionStatus.BLOCKED_PENDING_AUTHORIZATION)
        self.assertIn("not bound to this HighValue", " ".join(selected.missing_prerequisites))

    def test_standard_cannot_borrow_highvalue_test_case_or_authorization(self):
        selected = select_candidate_mission(
            self.standard, "hc-phase32", "operator",
            test_case=_make_test_case("HighValueCandidate:hv-phase32"),
            live_authorization=live_auth("xss_reflection"))
        self.assertEqual(selected.status, SelectionStatus.BLOCKED_PENDING_AUTHORIZATION)
        self.assertIn("cannot be borrowed", " ".join(selected.missing_prerequisites))

    def test_exact_highvalue_binding_can_only_reach_non_executable_pending_gates(self):
        no_prerequisite_high = present_high_value_candidate_missions(
            program(), HighValuePlan("bbh-highvalue-v1", PROGRAM, (
                high_candidate(authorization_details=()),))).candidate_missions
        selected = select_candidate_mission(
            no_prerequisite_high, "hv-phase32", "operator",
            test_case=_make_test_case("HighValueCandidate:hv-phase32"),
            live_authorization=live_auth("parameter_pollution"))
        self.assertEqual(selected.status, SelectionStatus.PENDING_EXISTING_GATES)
        self.assertFalse(selected.execution_authorized)

    def test_unknown_highvalue_selection_is_rejected(self):
        with self.assertRaises(OperatorMissionSelectionError):
            select_candidate_mission(self.high, "missing", "operator")


class TestStaticBoundary(unittest.TestCase):
    def test_projection_module_has_no_network_or_execution_call_surface(self):
        import agent.operator_mission_selection as module
        source = open(module.__file__, encoding="utf-8").read()
        for banned in ("import requests", "import httpx", "import socket", "subprocess",
                       "LiveValidationRunner(", "ControlledExecutionGate(",
                       "HttpGetEvidenceAdapter(", "PROVENANCE_TOKEN_FACTORY.create"):
            self.assertNotIn(banned, source)


class TestPhase32Cli(unittest.TestCase):
    def test_cli_presents_and_selects_projected_highvalue_without_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = WorkflowRepository(Path(tmp) / "workflows")
            orchestrator = WorkflowOrchestrator()
            workflow = orchestrator.create_workflow(
                program(), generate_recommendation=False, run_analysis=False)
            repo.create(workflow)
            high_plan = HighValuePlan("bbh-highvalue-v1", PROGRAM, (high_candidate(),))
            empty_standard = HuntingPlan("bbh-hunting-plan-v1", PROGRAM, ())
            args = argparse.Namespace(
                workflow_id=workflow.workflow_id, target=None,
                plan_parameter_discovery=False, present=True,
                select_candidate=None, operator=None, mission_id=None, json=True)
            patches = [
                mock.patch.object(workflow_command, "load_workflow_repo", return_value=repo),
                mock.patch.object(workflow_command, "load_workflow_orchestrator", return_value=orchestrator),
                mock.patch.object(workflow_command, "get_workflows_dir", return_value=Path(tmp) / "workflows"),
                mock.patch.object(workflow_command, "load_settings", return_value=object()),
                mock.patch.object(workflow_command, "plan_hunting_candidates", return_value=empty_standard),
                mock.patch.object(workflow_command, "plan_high_value_candidates", return_value=high_plan),
            ]
            for patch in patches:
                patch.start()
            try:
                with mock.patch.object(workflow_command, "print_json") as printed, \
                     mock.patch("agent.http_get_evidence_adapter.requests.get") as get:
                    self.assertEqual(workflow_command.cmd_workflow_hunt(args), 0)
                    result = printed.call_args.args[0]
                    self.assertEqual(result["high_value_projection"]["candidate_missions"]["missions"][0]["candidate_id"], "hv-phase32")
                    args.present = False
                    args.select_candidate = "hv-phase32"
                    args.operator = "operator-32"
                    self.assertEqual(workflow_command.cmd_workflow_hunt(args), 0)
                    selected = printed.call_args.args[0]["selected_mission"]
                    self.assertEqual(selected["status"], "BLOCKED_PENDING_AUTHORIZATION")
                    self.assertFalse(selected["execution_authorized"])
                    get.assert_not_called()
            finally:
                for patch in reversed(patches):
                    patch.stop()

    def test_parser_accepts_highvalue_selection_surface(self):
        args = build_parser().parse_args(
            ["workflow", "hunt", "wf-32", "--select-candidate", "hv-1", "--operator", "op"])
        self.assertIs(args.func, workflow_command.cmd_workflow_hunt)
