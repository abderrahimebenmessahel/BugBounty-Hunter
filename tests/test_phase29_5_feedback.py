"""Phase 29.5 — Evidence Feedback / Replanning tests.

All offline. Covers the 12 required tests from the Phase 29.5 directive.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from ingestion.transport import PROVENANCE_TOKEN_FACTORY

from agent import xss_reflection_profile  # noqa: F401
from agent import sqli_error_based_profile  # noqa: F401
from agent import ssrf_profile  # noqa: F401
from agent import path_traversal_profile  # noqa: F401
from agent import cors_profile  # noqa: F401
from agent import excessive_data_exposure_profile  # noqa: F401
from agent import jwt_session_profile  # noqa: F401

from agent.hunting_feedback import (
    CandidateLifecycle, FeedbackError, FeedbackRecord,
    replan_hunting_candidates, feedback_record, FEEDBACK_SCHEMA_VERSION)
from agent.hunting_integration import convert_approved_candidate
from agent.hunting_planner import plan_hunting_candidates
from agent.workflow_orchestration import (
    WorkflowOrchestrator, WorkflowState)
from agent.controlled_evidence import ControlledEvidenceExecutor
from agent.parameter_artifact import (
    DiscoveredParameter, ParameterDiscoveryResult, ParameterLocation,
    ParameterDiscoverySource, generate_parameter_id)
from models.program import Program, Platform
from models.scope import Scope, ScopeAsset

PROGRAM = "p295"


def make_program(program_id=PROGRAM) -> Program:
    return Program(
        program_id=program_id, name="P295", platform=Platform.BUGCROWD,
        scope=Scope(program_id=program_id,
                    in_scope=[ScopeAsset(value="example.test")]))


def make_param(name, loc=ParameterLocation.QUERY, program_id=PROGRAM,
               url="https://example.test/x", evid="res-1") -> DiscoveredParameter:
    return DiscoveredParameter(
        parameter_id=generate_parameter_id(program_id, url, name, loc, evid),
        program_id=program_id, parameter_name=name, location=loc,
        source_url=url,
        discovery_source=ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
        source_evidence_id=evid, confidence=0.8)


def make_pdr(params, program_id=PROGRAM) -> ParameterDiscoveryResult:
    return ParameterDiscoveryResult(
        result_id="pdr-295", controlled_request_id="req-295",
        bounded_plan_id="bp-295", program_id=program_id,
        discovered_parameters=list(params))


def workflow_with(params, program_id=PROGRAM):
    from agent.approval_gate import (
        AuthorizationDecision, BoundedResearchPlan, DecisionType)
    o = WorkflowOrchestrator(
        evidence_executor=ControlledEvidenceExecutor(adapters=[]))
    program = make_program(program_id)
    token = PROVENANCE_TOKEN_FACTORY.create(
        "HttpBugcrowdTransport", f"p295-{program_id}")
    wf = o.create_workflow(
        program, generate_recommendation=False, run_analysis=False,
        provenance_token=token)
    bp = BoundedResearchPlan(
        task_id=f"task-{program_id}", program_id=program_id,
        decision=DecisionType.APPROVED, reviewer="op", decision_rationale="r",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="r",
        title="t", description="d", category="c", priority="medium",
        rationale="r", evidence_references=[],
        authorized_scope_summary="https://example.test",
        applicable_restrictions=["no_ddos"], provenance_token=token)
    wf = o._with_workflow_updates(
        wf, state=WorkflowState.EVIDENCE_COLLECTED,
        bounded_research_plan=bp,
        parameter_discovery_results={program_id: make_pdr(params, program_id)})
    return o, wf


# ===========================================================================
# Required tests
# ===========================================================================

class TestReplanning(unittest.TestCase):
    def test_evidence_creates_replanning_input(self):
        """New evidence in the workflow produces new candidates through
        the deterministic replan."""
        _, wf = workflow_with([make_param("id")])
        plan1 = replan_hunting_candidates(wf)
        # Enrich: add another parameter discovery result (new evidence)
        from dataclasses import replace
        new_pdr = make_pdr([make_param("id"), make_param("search",
                                                          evid="res-2")])
        wf2 = replace(wf, parameter_discovery_results={
            PROGRAM: new_pdr})
        plan2 = replan_hunting_candidates(wf2)
        self.assertTrue(plan2.candidates)
        self.assertGreaterEqual(len(plan2.candidates), len(plan1.candidates))

    def test_replanning_remains_deterministic(self):
        _, wf = workflow_with([make_param("id"), make_param("q")])
        p1 = replan_hunting_candidates(wf)
        p2 = replan_hunting_candidates(wf)
        self.assertEqual(p1.to_dict(), p2.to_dict())

    def test_previously_converted_evidence_does_not_duplicate(self):
        """After conversion, the replan suppresses the converted
        candidate (no endless loop). 'id' produces both an xss-named and
        sqli-named candidate family here only via 'search' (which matches
        both rows), so we use 'search' to convert one and keep the
        other."""
        _, wf = workflow_with([make_param("search")])
        plan = plan_hunting_candidates(wf)
        xss = [c for c in plan.candidates
               if c.capability == "xss_reflection"][0]
        report = convert_approved_candidate(xss, wf)
        self.assertTrue(report.converted)
        # Attach the converted TC (29.4 attachment is the caller's job)
        wf2 = replace(wf, security_test_cases=[report.test_case])
        replan = replan_hunting_candidates(wf2)
        remaining_xss = [c for c in replan.candidates
                         if c.capability == "xss_reflection"]
        self.assertEqual(remaining_xss, [])
        # Non-converted capabilities still reappear
        self.assertTrue(any(c.capability == "sqli_error_based"
                            for c in replan.candidates))

    def test_candidate_ids_remain_stable(self):
        _, wf = workflow_with([make_param("id"), make_param("q")])
        ids1 = [c.candidate_id for c in plan_hunting_candidates(wf).candidates]
        ids2 = [c.candidate_id for c in replan_hunting_candidates(wf).candidates]
        self.assertEqual(ids1, ids2)

    def test_program_isolation(self):
        """Program B's replan never sees program A's candidates."""
        _, wf_a = workflow_with([make_param("id", program_id="p-a")],
                                program_id="p-a")
        _, wf_b = workflow_with([make_param("search", program_id="p-b")],
                                program_id="p-b")
        plan_b = replan_hunting_candidates(wf_b)
        for c in plan_b.candidates:
            self.assertEqual(c.program_id, "p-b")
        plan_a = replan_hunting_candidates(wf_a)
        for c in plan_a.candidates:
            self.assertEqual(c.program_id, "p-a")

    def test_category_isolation(self):
        _, wf = workflow_with([make_param("q")])  # xss only
        plan = replan_hunting_candidates(wf)
        cats = {c.category for c in plan.candidates}
        self.assertNotIn("excessive_data_exposure", cats)

    def test_restart_reload_behavior(self):
        import tempfile
        from state.workflow_repository import WorkflowRepository
        _, wf = workflow_with([make_param("id"), make_param("q")])
        before = replan_hunting_candidates(wf).to_dict()
        with tempfile.TemporaryDirectory() as tmp:
            repo = WorkflowRepository(Path(tmp))
            repo.create(wf)
            reloaded = repo.get(wf.workflow_id)
            after = replan_hunting_candidates(reloaded).to_dict()
        self.assertEqual(before, after)

    def test_historical_yield_integration_unchanged(self):
        """The EXISTING historical_yield mechanism (inside Discovery
        Intelligence's CandidatePrioritizer) is untouched by the
        feedback module — the planner still produces NO scores, and the
        discovery prioritizer remains the only yield mechanism."""
        import agent.hunting_feedback as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("from agent.discovery", "CandidatePrioritizer(",
                       "priority_score", "sort(key=lambda c: -"):
            self.assertNotIn(banned, src)
        # And the planner output still carries no score fields
        _, wf = workflow_with([make_param("q")])
        for c in replan_hunting_candidates(wf).candidates:
            d = c.to_dict()
            for banned_field in ("score", "confidence", "severity", "priority"):
                self.assertNotIn(banned_field, d)

    def test_no_new_scoring_system(self):
        """The feedback module is a pure filter/record layer."""
        import agent.hunting_feedback as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("import requests", "import socket", "urlopen",
                       "collect_evidence(", ".approve(", ".authorize(",
                       "assess_vulnerabilities", "CONFIRMED"):
            self.assertNotIn(banned, src)

    def test_no_autonomous_execution(self):
        _, wf = workflow_with([make_param("q")])
        replan_hunting_candidates(wf)
        feedback_record(replan_hunting_candidates(wf), wf)
        # workflow untouched
        self.assertEqual(wf.state, WorkflowState.EVIDENCE_COLLECTED)
        self.assertEqual(wf.security_test_cases, [])

    def test_no_autonomous_confirmation(self):
        _, wf = workflow_with([make_param("id"), make_param("q")])
        record = feedback_record(replan_hunting_candidates(wf), wf)
        blob = json.dumps(record.to_dict())
        self.assertNotIn("confirmed", blob)
        self.assertNotIn("status\": \"confirmed", blob)

    def test_human_approval_remains_required(self):
        _, wf = workflow_with([make_param("id")])
        for c in replan_hunting_candidates(wf).candidates:
            self.assertTrue(c.human_approval_required)


# ===========================================================================
# Boundary tests
# ===========================================================================

class TestFeedbackBoundaries(unittest.TestCase):
    def test_feedback_record_lifecycle_counts(self):
        _, wf = workflow_with([make_param("search")])
        plan = plan_hunting_candidates(wf)
        xss = [c for c in plan.candidates
               if c.capability == "xss_reflection"][0]
        report = convert_approved_candidate(xss, wf)
        wf2 = replace(wf, security_test_cases=[report.test_case])
        # The FULL plan (not the suppressed replan) carries the
        # already_converted lifecycle states.
        full_plan = plan_hunting_candidates(wf2)
        record = feedback_record(full_plan, wf2)
        self.assertGreaterEqual(record.already_converted, 1)
        self.assertEqual(
            record.total_candidates,
            record.new_candidates + record.already_converted)
        # And the suppressed replan contains only new candidates
        suppressed = replan_hunting_candidates(wf2)
        record2 = feedback_record(suppressed, wf2)
        self.assertEqual(record2.already_converted, 0)

    def test_feedback_record_deterministic(self):
        _, wf = workflow_with([make_param("id")])
        r1 = feedback_record(replan_hunting_candidates(wf), wf)
        r2 = feedback_record(replan_hunting_candidates(wf), wf)
        self.assertEqual(r1.to_dict(), r2.to_dict())
        self.assertEqual(r1.schema_version, FEEDBACK_SCHEMA_VERSION)

    def test_cross_program_feedback_rejected(self):
        _, wf = workflow_with([make_param("id")])
        plan = plan_hunting_candidates(wf)
        other_wf = replace(wf, program_id="other-program",
                           program=replace(wf.program, program_id="other-program"))
        with self.assertRaises(FeedbackError):
            feedback_record(plan, other_wf)

    def test_type_rejections(self):
        with self.assertRaises(FeedbackError):
            replan_hunting_candidates({"state": "x"})
        with self.assertRaises(FeedbackError):
            feedback_record({"candidates": []}, {"program_id": "x"})

    def test_empty_workflow_empty_plan(self):
        _, wf = workflow_with([])
        plan = replan_hunting_candidates(wf)
        self.assertEqual(plan.candidates, ())


# replace helper used by the tests above
from dataclasses import replace  # noqa: E402


if __name__ == "__main__":
    unittest.main()
