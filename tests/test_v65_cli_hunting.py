"""Offline coverage for the operator-accessible existing hunting flow."""
from __future__ import annotations

import argparse
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agent.mission_control import (
    MissionPlan, MissionProvenance, create_live_mission_state,
    emergency_stop_mission, save_mission_state,
)
from agent.parameter_artifact import (
    DiscoveredParameter, ParameterDiscoveryResult, ParameterDiscoverySource,
    ParameterLocation,
)
from agent.research_planning import EvidenceReference, EvidenceType
from agent.workflow_orchestration import WorkflowOrchestrator, WorkflowState
from bugbounty.cli.commands import workflow as workflow_command
from bugbounty.cli.main import build_parser
from models.program import Program
from models.scope import Scope, ScopeAsset
from state.workflow_repository import WorkflowRepository


PROGRAM = "cli-hunting-program"
TARGET = "https://api.example.test/authorized?search=value"


def make_workflow():
    program = Program(
        program_id=PROGRAM, name="CLI hunting program",
        scope=Scope(program_id=PROGRAM, in_scope=[ScopeAsset(value="example.test")]),
    )
    orchestrator = WorkflowOrchestrator()
    return orchestrator.create_workflow(
        program, generate_recommendation=False, run_analysis=False)


def add_bootstrap_evidence(orchestrator, workflow):
    ref = EvidenceReference(
        evidence_type=EvidenceType.SOURCE_FACT, source_field="http_body",
        source_value='<a href="https://api.example.test/authorized?search=value">x</a>',
        program_id=PROGRAM, analyst_type="offline-test")
    return orchestrator._with_workflow_updates(
        workflow, state=WorkflowState.EVIDENCE_COLLECTED,
        bootstrap_evidence_references=[ref])


def add_discovery_result(orchestrator, workflow):
    parameter = DiscoveredParameter(
        parameter_id="param-search", program_id=PROGRAM,
        parameter_name="search", location=ParameterLocation.QUERY,
        source_url=TARGET,
        discovery_source=ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
        source_evidence_id="bootstrap-result")
    result = ParameterDiscoveryResult(
        result_id="parameter-result", controlled_request_id="request-1",
        bounded_plan_id="plan-1", program_id=PROGRAM,
        discovered_parameters=[parameter])
    return orchestrator._with_workflow_updates(
        workflow, state=WorkflowState.EVIDENCE_COLLECTED,
        parameter_discovery_results={PROGRAM: result})


class TestCliHunting(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = WorkflowRepository(self.root / "workflows")
        self.orchestrator = WorkflowOrchestrator()
        self.workflow = make_workflow()
        self.repo.create(self.workflow)
        self.patches = [
            mock.patch.object(workflow_command, "load_workflow_repo", return_value=self.repo),
            mock.patch.object(workflow_command, "load_workflow_orchestrator", return_value=self.orchestrator),
            mock.patch.object(workflow_command, "get_workflows_dir", return_value=self.root / "workflows"),
            mock.patch.object(workflow_command, "load_settings", return_value=object()),
        ]
        for patch in self.patches:
            patch.start()

    def tearDown(self):
        for patch in reversed(self.patches):
            patch.stop()
        self.tmp.cleanup()

    def args(self, **changes):
        values = dict(workflow_id=self.workflow.workflow_id, target=None,
                      plan_parameter_discovery=False, present=False,
                      select_candidate=None, operator=None, mission_id=None,
                      json=True)
        values.update(changes)
        return argparse.Namespace(**values)

    def test_loads_persisted_program_and_plans_only_in_scope_bootstrap(self):
        with mock.patch("agent.http_get_evidence_adapter.requests.get") as get:
            self.assertEqual(workflow_command.cmd_workflow_hunt(
                self.args(target=TARGET)), 0)
            get.assert_not_called()
        saved = self.repo.get(self.workflow.workflow_id)
        self.assertEqual(saved.program.program_id, PROGRAM)
        self.assertEqual(saved.state, WorkflowState.PLANNED)
        self.assertEqual(len(saved.research_tasks), 1)
        self.assertEqual(saved.research_tasks[0].status.value, "proposed")

    def test_out_of_scope_target_fails_closed_without_persistence_or_network(self):
        with mock.patch("agent.http_get_evidence_adapter.requests.get") as get:
            with self.assertRaises(SystemExit):
                workflow_command.cmd_workflow_hunt(
                    self.args(target="https://outside.example/"))
            get.assert_not_called()
        saved = self.repo.get(self.workflow.workflow_id)
        self.assertEqual(saved.state, WorkflowState.CREATED)
        self.assertEqual(saved.research_tasks, [])

    def test_parameter_discovery_is_attached_through_existing_lifecycle(self):
        workflow = self.orchestrator.plan_bootstrap_evidence(self.workflow, TARGET)
        workflow = add_bootstrap_evidence(self.orchestrator, workflow)
        self.repo.update(workflow)
        self.assertEqual(workflow_command.cmd_workflow_hunt(
            self.args(plan_parameter_discovery=True)), 0)
        saved = self.repo.get(self.workflow.workflow_id)
        self.assertEqual(saved.state, WorkflowState.PLANNED)
        self.assertEqual(saved.research_tasks[-1].operation_category.value,
                         "parameter_discovery")
        self.assertEqual(saved.research_tasks[-1].status.value, "proposed")

    def test_presentation_selection_unknown_rejection_and_no_network(self):
        workflow = add_discovery_result(self.orchestrator, self.workflow)
        self.repo.update(workflow)
        with mock.patch("agent.http_get_evidence_adapter.requests.get") as get:
            self.assertEqual(workflow_command.cmd_workflow_hunt(
                self.args(present=True)), 0)
            with self.assertRaises(SystemExit):
                workflow_command.cmd_workflow_hunt(self.args(
                    select_candidate="unknown", operator="operator-a"))
            get.assert_not_called()

    def test_explicit_selection_stays_blocked_without_trusted_authorization(self):
        workflow = add_discovery_result(self.orchestrator, self.workflow)
        self.repo.update(workflow)
        from agent.hunting_planner import plan_hunting_candidates
        candidate_id = plan_hunting_candidates(workflow).candidates[0].candidate_id
        with mock.patch.object(workflow_command, "print_json") as printed:
            self.assertEqual(workflow_command.cmd_workflow_hunt(self.args(
                select_candidate=candidate_id, operator="operator-a")), 0)
        selected = printed.call_args.args[0]["selected_mission"]
        self.assertEqual(selected["status"], "BLOCKED_PENDING_AUTHORIZATION")
        self.assertFalse(selected["execution_authorized"])

    def test_persisted_emergency_stop_remains_blocking(self):
        workflow = add_discovery_result(self.orchestrator, self.workflow)
        self.repo.update(workflow)
        from agent.hunting_planner import plan_hunting_candidates
        candidate_id = plan_hunting_candidates(workflow).candidates[0].candidate_id
        mission = MissionPlan(
            mission_id="stopped-cli-mission", program_id=PROGRAM,
            target_reference=TARGET, scope_summary="example.test /authorized",
            provenance=MissionProvenance.LIVE_REAL, budget_summary={"max_requests": 1},
            stop_conditions=("operator stop",), human_selected_by="operator-a")
        stopped = emergency_stop_mission(create_live_mission_state(mission), "stop")
        save_mission_state(stopped, self.root / "missions")
        with mock.patch.object(workflow_command, "print_json") as printed:
            self.assertEqual(workflow_command.cmd_workflow_hunt(self.args(
                select_candidate=candidate_id, operator="operator-a",
                mission_id=mission.mission_id)), 0)
        missing = printed.call_args.args[0]["selected_mission"]["missing_prerequisites"]
        self.assertTrue(any("Persisted mission stop state" in item for item in missing))

    def test_parser_registers_hunt_command(self):
        args = build_parser().parse_args([
            "workflow", "hunt", "wf-1", "--present", "--json"])
        self.assertIs(args.func, workflow_command.cmd_workflow_hunt)

