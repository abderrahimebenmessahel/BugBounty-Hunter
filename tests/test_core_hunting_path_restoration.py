"""Core Hunting Path closure tests.

These tests exercise only deterministic planning and recorded-fixture
evidence.  They intentionally create neither a live authorization nor a
controlled request and perform no I/O.
"""
from __future__ import annotations

import unittest

from ingestion.transport import PROVENANCE_TOKEN_FACTORY

# Explicit registrations make the planner's profile set independent of test
# collection order.
from agent import xss_reflection_profile  # noqa: F401
from agent import sqli_error_based_profile  # noqa: F401
from agent import ssrf_profile  # noqa: F401
from agent import path_traversal_profile  # noqa: F401
from agent import cors_profile  # noqa: F401
from agent import excessive_data_exposure_profile  # noqa: F401
from agent import jwt_session_profile  # noqa: F401
from agent.approval_packet import build_approval_packet
from agent.controlled_evidence import ControlledEvidenceExecutor
from agent.hunting_planner import plan_hunting_candidates
from agent.parameter_artifact import (
    DiscoveredParameter,
    ParameterDiscoveryResult,
    ParameterDiscoverySource,
    ParameterLocation,
    generate_parameter_id,
)
from agent.workflow_orchestration import WorkflowOrchestrator, WorkflowState
from models.program import Platform, Program
from models.scope import Scope, ScopeAsset


PROGRAM_ID = "core-path-fixture"
TARGET_URL = "https://core.example.test/api/items"


def _program() -> Program:
    return Program(
        program_id=PROGRAM_ID,
        name="Core path fixture",
        platform=Platform.BUGCROWD,
        scope=Scope(program_id=PROGRAM_ID, in_scope=[ScopeAsset(value="core.example.test")]),
    )


class TestCoreHuntingPathRestoration(unittest.TestCase):
    def _workflow(self):
        token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "core-path-fixture")
        return WorkflowOrchestrator(evidence_executor=ControlledEvidenceExecutor(adapters=[])).create_workflow(
            _program(), generate_recommendation=False, run_analysis=False, provenance_token=token)

    def test_bootstrap_planning_uses_existing_task_lifecycle_not_baseline(self):
        orchestrator = WorkflowOrchestrator(evidence_executor=ControlledEvidenceExecutor(adapters=[]))
        token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "core-path-bootstrap")
        workflow = orchestrator.create_workflow(
            _program(), generate_recommendation=False, run_analysis=False, provenance_token=token)

        planned = orchestrator.plan_bootstrap_evidence(workflow, TARGET_URL)

        self.assertIs(planned.state, WorkflowState.PLANNED)
        self.assertEqual(len(planned.research_tasks), 1)
        task = planned.research_tasks[0]
        self.assertEqual(task.program_id, PROGRAM_ID)
        self.assertIn(TARGET_URL, task.description)
        self.assertIn("Human approval required before execution", task.restrictions)
        self.assertIsNone(planned.bounded_research_plan)
        self.assertIsNone(planned.controlled_research_request)

    def test_recorded_discovery_evidence_reaches_candidate_and_existing_packet(self):
        orchestrator = WorkflowOrchestrator(evidence_executor=ControlledEvidenceExecutor(adapters=[]))
        token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "core-path-candidate")
        workflow = orchestrator.create_workflow(
            _program(), generate_recommendation=False, run_analysis=False, provenance_token=token)
        parameter = DiscoveredParameter(
            parameter_id=generate_parameter_id(PROGRAM_ID, TARGET_URL, "q", ParameterLocation.QUERY, "fixture-evidence"),
            program_id=PROGRAM_ID,
            parameter_name="q",
            location=ParameterLocation.QUERY,
            source_url=TARGET_URL,
            discovery_source=ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
            source_evidence_id="fixture-evidence",
            confidence=0.8,
        )
        discovery = ParameterDiscoveryResult(
            result_id="fixture-discovery",
            controlled_request_id="fixture-request",
            bounded_plan_id="fixture-plan",
            program_id=PROGRAM_ID,
            discovered_parameters=[parameter],
        )
        evidence_workflow = orchestrator._with_workflow_updates(
            workflow,
            state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={PROGRAM_ID: discovery},
        )

        plan = plan_hunting_candidates(evidence_workflow)
        self.assertTrue(plan.candidates)
        candidate = next(item for item in plan.candidates if item.capability == "xss_reflection")
        packet = build_approval_packet(candidate, evidence_workflow)

        self.assertEqual(packet.program_id, PROGRAM_ID)
        self.assertEqual(packet.candidate_id, candidate.candidate_id)
        self.assertTrue(packet.human_approval_required)
        self.assertNotIn("baseline", packet.to_json().lower())

    def test_canonical_core_modules_do_not_import_baseline_operational_types(self):
        import agent.approval_packet as approval_packet
        import agent.hunting_bootstrap as bootstrap
        import agent.hunting_integration as integration
        import agent.hunting_planner as planner
        import agent.workflow_orchestration as orchestration

        for module in (approval_packet, bootstrap, integration, planner, orchestration):
            with open(module.__file__, encoding="utf-8") as source_file:
                self.assertNotIn("baseline_observation", source_file.read())

