"""Phase 29.6 — Hunting Metrics tests.

All offline. Covers the 10 required tests from the Phase 29.6 directive.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest import mock

from ingestion.transport import PROVENANCE_TOKEN_FACTORY

from agent import xss_reflection_profile  # noqa: F401
from agent import sqli_error_based_profile  # noqa: F401
from agent import ssrf_profile  # noqa: F401
from agent import path_traversal_profile  # noqa: F401
from agent import cors_profile  # noqa: F401
from agent import excessive_data_exposure_profile  # noqa: F401
from agent import jwt_session_profile  # noqa: F401

from agent.hunting_metrics import (
    HuntingMetrics, MetricsError, metrics_from_workflow,
    METRICS_SCHEMA_VERSION)
from agent.hunting_planner import plan_hunting_candidates
from agent.controlled_evidence import (
    EvidenceResult, EvidenceResultStatus, ControlledEvidenceExecutor)
from agent.controlled_execution import ControlledOperationCategory
from agent.parameter_artifact import (
    DiscoveredParameter, ParameterDiscoveryResult, ParameterLocation,
    ParameterDiscoverySource, generate_parameter_id)
from agent.approval_gate import DecisionType
from agent.workflow_orchestration import WorkflowState, WorkflowOrchestrator
from models.program import Program, Platform
from models.scope import Scope, ScopeAsset

PROGRAM = "p296"
BCRYPT = "$2b$12$" + "a" * 53


def make_program(program_id=PROGRAM) -> Program:
    return Program(
        program_id=program_id, name="P296", platform=Platform.BUGCROWD,
        scope=Scope(program_id=program_id,
                    in_scope=[ScopeAsset(value="example.test")]))


def make_param(name, loc=ParameterLocation.QUERY, program_id=PROGRAM,
               url="https://example.test/x") -> DiscoveredParameter:
    return DiscoveredParameter(
        parameter_id=generate_parameter_id(program_id, url, name, loc, "res-1"),
        program_id=program_id, parameter_name=name, location=loc,
        source_url=url,
        discovery_source=ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
        source_evidence_id="res-1", confidence=0.8)


def make_pdr(params, program_id=PROGRAM) -> ParameterDiscoveryResult:
    return ParameterDiscoveryResult(
        result_id="pdr-296", controlled_request_id="req-296",
        bounded_plan_id="bp-296", program_id=program_id,
        discovered_parameters=list(params))


def make_workflow():
    o = WorkflowOrchestrator(
        evidence_executor=ControlledEvidenceExecutor(adapters=[]))
    program = make_program()
    token = PROVENANCE_TOKEN_FACTORY.create(
        "HttpBugcrowdTransport", "p296")
    wf = o.create_workflow(
        program, generate_recommendation=False, run_analysis=False,
        provenance_token=token)
    return o, wf


class TestCounters(unittest.TestCase):
    def test_01_counters_correct(self):
        """Counters reflect exact workflow content."""
        o, wf = make_workflow()
        body = json.dumps({"password_hash": BCRYPT})
        from agent.research_planning import EvidenceReference, EvidenceType
        er = EvidenceResult(
            result_id="res-1", controlled_request_id="tc-1",
            bounded_plan_id="bp-1", program_id=PROGRAM,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            execution_rationale="r", status=EvidenceResultStatus.COMPLETED,
            evidence_collected=[f"Body preview ({len(body)} chars): {body}"],
            evidence_references=[])
        ref = EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="http_body",
            source_value=body, program_id=PROGRAM,
            analyst_type="evidence_body_extractor")
        wf = o._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            evidence_result=er,
            bootstrap_evidence_references=[ref],
            parameter_discovery_results={
                PROGRAM: make_pdr([make_param("q"), make_param("id")])})
        m = metrics_from_workflow(wf)
        self.assertEqual(m.source_facts, 1)
        self.assertEqual(m.discovered_parameters, 2)
        self.assertEqual(m.executions_attempted, 1)
        self.assertEqual(m.executions_completed, 1)
        self.assertEqual(m.assessments_total, 0)

    def test_02_no_mutation(self):
        o, wf = make_workflow()
        wf = o._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={
                PROGRAM: make_pdr([make_param("q")])})
        before = (wf.state, len(wf.parameter_discovery_results[PROGRAM]
                                .discovered_parameters))
        metrics_from_workflow(wf)
        after = (wf.state, len(wf.parameter_discovery_results[PROGRAM]
                               .discovered_parameters))
        self.assertEqual(before, after)

    def test_03_same_workflow_same_metrics(self):
        _, wf = make_workflow()
        m1 = metrics_from_workflow(wf).to_dict()
        m2 = metrics_from_workflow(wf).to_dict()
        self.assertEqual(m1, m2)


class TestRestartAndIsolation(unittest.TestCase):
    def test_04_restart_same_metrics(self):
        import tempfile
        from state.workflow_repository import WorkflowRepository
        o, wf = make_workflow()
        wf = o._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={
                PROGRAM: make_pdr([make_param("q")])})
        before = metrics_from_workflow(wf).to_dict()
        with tempfile.TemporaryDirectory() as tmp:
            repo = WorkflowRepository(Path(tmp))
            repo.create(wf)
            reloaded = repo.get(wf.workflow_id)
            after = metrics_from_workflow(reloaded).to_dict()
        self.assertEqual(before, after)

    def test_05_category_counts(self):
        o, wf = make_workflow()
        wf = o._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={
                PROGRAM: make_pdr([make_param("q"), make_param("id")])})
        plan = plan_hunting_candidates(wf)
        m = metrics_from_workflow(wf, hunting_plan=plan)
        self.assertEqual(m.candidates_generated, len(plan.candidates))
        expected_cats = {}
        for c in plan.candidates:
            expected_cats[c.category] = expected_cats.get(c.category, 0) + 1
        self.assertEqual(m.candidates_by_category, expected_cats)


class TestIsolationAndSafety(unittest.TestCase):
    def test_06_program_isolation(self):
        """Only the workflow's own program's discovery results count."""
        o, wf = make_workflow()
        foreign_pdr = make_pdr([make_param("q", program_id="other")],
                               program_id="other")
        wf = o._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={
                PROGRAM: make_pdr([make_param("id")]),
                "other": foreign_pdr})
        m = metrics_from_workflow(wf)
        self.assertEqual(m.discovered_parameters, 1)  # own program only

    def test_07_no_raw_evidence_leakage(self):
        body = json.dumps({"password_hash": BCRYPT})
        from agent.research_planning import EvidenceReference, EvidenceType
        er = EvidenceResult(
            result_id="res-1", controlled_request_id="tc-1",
            bounded_plan_id="bp-1", program_id=PROGRAM,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            execution_rationale="r", status=EvidenceResultStatus.COMPLETED,
            evidence_collected=[f"Body preview ({len(body)} chars): {body}"],
            evidence_references=[])
        o, wf = make_workflow()
        ref = EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="http_body",
            source_value=body, program_id=PROGRAM,
            analyst_type="evidence_body_extractor")
        wf = o._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            evidence_result=er, bootstrap_evidence_references=[ref],
            parameter_discovery_results={PROGRAM: make_pdr([make_param("q")])})
        m = metrics_from_workflow(wf)
        blob = json.dumps(m.to_dict())
        self.assertNotIn(BCRYPT, blob)
        self.assertNotIn("Body preview", blob)
        md = m.to_markdown()
        self.assertNotIn(BCRYPT, md)

    def test_08_no_secret_leakage_in_markdown(self):
        _, wf = make_workflow()
        blob = metrics_from_workflow(wf).to_markdown()
        for banned in ("Bearer ", "password=", "Authorization:"):
            self.assertNotIn(banned, blob)

    def test_09_no_speculative_metrics(self):
        """Counters the workflow cannot support are None, never guessed."""
        _, wf = make_workflow()  # no plan supplied
        m = metrics_from_workflow(wf)
        self.assertIsNone(m.candidates_generated)
        self.assertIsNone(m.candidates_by_category)
        self.assertIsNone(m.candidates_by_route)

    def test_10_no_network_activity(self):
        import agent.hunting_metrics as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("import requests", "import socket", "urlopen",
                       "import http", "getaddrinfo", "collect_evidence("):
            self.assertNotIn(banned, src)
        executor = ControlledEvidenceExecutor(adapters=[])
        with mock.patch.object(executor, "collect_evidence") as spy:
            o, wf = make_workflow()
            o.evidence_executor = executor
            metrics_from_workflow(wf)
            spy.assert_not_called()


class TestBoundaries(unittest.TestCase):
    def test_schema_and_markdown_deterministic(self):
        _, wf = make_workflow()
        m = metrics_from_workflow(wf)
        self.assertEqual(m.schema_version, METRICS_SCHEMA_VERSION)
        self.assertEqual(m.to_markdown(), m.to_markdown())
        self.assertEqual(m.to_dict(), m.to_dict())

    def test_block_and_duplicate_counts(self):
        o, wf = make_workflow()
        from agent.research_planning import EvidenceType
        ers = {}
        for i, status in enumerate((EvidenceResultStatus.BLOCKED,
                                    EvidenceResultStatus.DUPLICATE,
                                    EvidenceResultStatus.FAILED)):
            ers[f"tc-{i}"] = EvidenceResult(
                result_id=f"res-{i}", controlled_request_id=f"tc-{i}",
                bounded_plan_id="bp", program_id=PROGRAM,
                operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
                execution_rationale="r", status=status,
                evidence_collected=[], evidence_references=[])
        wf = o._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            test_case_evidence_results=ers)
        m = metrics_from_workflow(wf)
        self.assertEqual(m.executions_blocked, 1)
        self.assertEqual(m.executions_duplicate, 1)
        self.assertEqual(m.executions_failed, 1)
        self.assertEqual(m.executions_completed, 0)

    def test_type_rejection(self):
        with self.assertRaises(MetricsError):
            metrics_from_workflow({"state": "x"})

    def test_approval_counters(self):
        o, wf = make_workflow()
        from agent.approval_gate import ResearchTaskDecision
        decisions = {
            "tc-a": ResearchTaskDecision(
                task_id="tc-a", decision=DecisionType.APPROVED,
                reviewer="op", rationale="r", decided_at=None)
            if "decided_at" in ResearchTaskDecision.__dataclass_fields__
            else ResearchTaskDecision(
                task_id="tc-a", decision=DecisionType.APPROVED,
                reviewer="op", rationale="r"),
            "tc-b": ResearchTaskDecision(
                task_id="tc-b", decision=DecisionType.REJECTED,
                reviewer="op", rationale="r", decided_at=None)
            if "decided_at" in ResearchTaskDecision.__dataclass_fields__
            else ResearchTaskDecision(
                task_id="tc-b", decision=DecisionType.REJECTED,
                reviewer="op", rationale="r"),
        }
        wf = o._with_workflow_updates(wf, test_case_decisions=decisions)
        m = metrics_from_workflow(wf)
        self.assertEqual(m.tc_decisions_approved, 1)
        self.assertEqual(m.tc_decisions_rejected, 1)


if __name__ == "__main__":
    unittest.main()
