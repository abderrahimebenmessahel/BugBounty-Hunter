"""Phase 29.4 — Candidate → Existing Execution Integration tests.

All offline. Covers the 20 required tests from the Phase 29.4 directive.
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

from agent.approval_packet import build_approval_packet
from agent.hunting_integration import (
    ConversionReport, IntegrationError, convert_approved_candidate,
    convert_hunting_plan)
from agent.hunting_planner import (
    plan_hunting_candidates, RequiredAuthorization)
from agent.approval_gate import (
    AuthorizationDecision, BoundedResearchPlan, DecisionType)
from agent.workflow_orchestration import (
    WorkflowOrchestrator, WorkflowState)
from agent.controlled_evidence import (
    ControlledEvidenceExecutor, EvidenceResult, EvidenceResultStatus)
from agent.controlled_execution import ControlledOperationCategory
from agent.parameter_artifact import (
    DiscoveredParameter, ParameterDiscoveryResult, ParameterLocation,
    ParameterDiscoverySource, generate_parameter_id)
from agent.authorized_test_input import (
    AuthorizedTestInput, AuthorizedTestInputRegistry, TestInputCategory)
from agent.research_planning import EvidenceReference, EvidenceType
from models.program import Program, Platform
from models.scope import Scope, ScopeAsset

PROGRAM = "p294"
BCRYPT = "$2b$12$" + "a" * 53


def make_program(program_id=PROGRAM) -> Program:
    return Program(
        program_id=program_id, name="P294", platform=Platform.BUGCROWD,
        scope=Scope(program_id=program_id,
                    in_scope=[ScopeAsset(value="example.test")]))


def make_bounded_plan(program_id=PROGRAM, token=None) -> BoundedResearchPlan:
    token = token or PROVENANCE_TOKEN_FACTORY.create(
        "HttpBugcrowdTransport", f"bp-{program_id}")
    return BoundedResearchPlan(
        task_id=f"task-{program_id}", program_id=program_id,
        decision=DecisionType.APPROVED, reviewer="op", decision_rationale="r",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="r",
        title="t", description="d", category="c", priority="medium",
        rationale="r", evidence_references=[],
        authorized_scope_summary="https://example.test",
        applicable_restrictions=["no_ddos"],
        provenance_token=token)


def make_workflow(program=None, authorized=True) -> tuple:
    o = WorkflowOrchestrator(
        evidence_executor=ControlledEvidenceExecutor(adapters=[]))
    program = program or make_program()
    token = PROVENANCE_TOKEN_FACTORY.create(
        "HttpBugcrowdTransport", f"p294-{program.program_id}")
    wf = o.create_workflow(
        program, generate_recommendation=False, run_analysis=False,
        provenance_token=token)
    updates = {}
    if authorized:
        updates["bounded_research_plan"] = make_bounded_plan(
            program.program_id, token)
    updates["state"] = WorkflowState.EVIDENCE_COLLECTED
    wf = o._with_workflow_updates(wf, **updates)
    return o, wf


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
        result_id="pdr-294", controlled_request_id="req-294",
        bounded_plan_id="bp-294", program_id=program_id,
        discovered_parameters=list(params))


def workflow_with(params=None, body=None, program_id=PROGRAM,
                  authorized=True):
    """Workflow with parameter results and/or a bootstrap observation."""
    orchestrator, wf = make_workflow(
        program=make_program(program_id), authorized=authorized)
    updates = {"state": WorkflowState.EVIDENCE_COLLECTED}
    if params is not None:
        updates["parameter_discovery_results"] = {
            program_id: make_pdr(params, program_id)}
    if body is not None:
        er = EvidenceResult(
            result_id="res-body", controlled_request_id="tc-body",
            bounded_plan_id="bp-body", program_id=program_id,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            execution_rationale="r", status=EvidenceResultStatus.COMPLETED,
            evidence_collected=[f"Body preview ({len(body)} chars): {body}"],
            evidence_references=[{"source_field": "url",
                                  "source_value": "https://example.test/x",
                                  "evidence_type": "source_fact"}])
        ref = EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="http_body",
            source_value=body, program_id=program_id,
            analyst_type="evidence_body_extractor")
        updates["evidence_result"] = er
        updates["bootstrap_evidence_references"] = [ref]
    wf = orchestrator._with_workflow_updates(wf, **updates)
    plan = plan_hunting_candidates(wf)
    return orchestrator, wf, plan


def by_capability(plan, capability):
    return [c for c in plan.candidates if c.capability == capability]


# ===========================================================================
# 1-2: packet conversion + approval requirement
# ===========================================================================

class TestPacketBridge(unittest.TestCase):
    def test_01_candidate_to_packet(self):
        _, wf, plan = workflow_with(params=[make_param("id")])
        sqli = by_capability(plan, "sqli_error_based")[0]
        pkt = build_approval_packet(sqli, wf)
        self.assertEqual(pkt.candidate_id, sqli.candidate_id)
        self.assertEqual(pkt.execution_route, "http_get_evidence_check")

    def test_02_packet_approval_requirement(self):
        _, wf, plan = workflow_with(params=[make_param("id")])
        for c in plan.candidates:
            self.assertTrue(build_approval_packet(c, wf).human_approval_required)


# ===========================================================================
# 3-7: conversion through existing machinery
# ===========================================================================

class TestConversion(unittest.TestCase):
    def test_03_approved_candidate_converts_to_existing_test_case(self):
        _, wf, plan = workflow_with(params=[make_param("q")])
        xss = by_capability(plan, "xss_reflection")[0]
        report = convert_approved_candidate(xss, wf)
        self.assertTrue(report.converted, report.refusal_reason)
        self.assertEqual(report.validation_status, "valid")
        self.assertIsNotNone(report.test_case)
        # parameter path uses the EXISTING generator's model
        self.assertEqual(report.test_case.generated_by,
                         "security_test_generator")
        self.assertIsNone(report.test_case.task_id)  # per-TC approval required

    def test_04_validation_still_occurs(self):
        _, wf, plan = workflow_with(params=[make_param("q")])
        xss = by_capability(plan, "xss_reflection")[0]
        report = convert_approved_candidate(xss, wf)
        self.assertEqual(report.test_case.validation_status.value, "valid")
        self.assertIn("All validation checks passed",
                      report.test_case.validation_rationale)

    def test_05_authorization_still_required(self):
        """Conversion without the existing AUTHORIZED bounded plan fails
        closed."""
        _, wf, plan = workflow_with(params=[make_param("q")], authorized=False)
        xss = by_capability(plan, "xss_reflection")[0]
        with self.assertRaises(IntegrationError):
            convert_approved_candidate(xss, wf)

    def test_06_scope_still_occurs(self):
        """Out-of-scope parameter URLs never convert."""
        _, wf, plan = workflow_with(params=[
            make_param("q", url="https://other.test/x")])
        xss = by_capability(plan, "xss_reflection")[0]
        report = convert_approved_candidate(xss, wf)
        self.assertFalse(report.converted)

    def test_07_ede_jwt_observation_conversion(self):
        body = json.dumps({"password_hash": BCRYPT,
                           "token": None}) if False else None
        body = json.dumps({"password_hash": BCRYPT})
        _, wf, plan = workflow_with(body=body)
        ede = by_capability(plan, "excessive_data_exposure_analysis")[0]
        report = convert_approved_candidate(ede, wf)
        self.assertTrue(report.converted, report.refusal_reason)
        self.assertEqual(report.test_case.test_parameters["test_profile"],
                         "excessive_data_exposure_analysis")
        self.assertEqual(
            report.test_case.operation_category,
            ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK)

    def test_07b_jwt_observation_conversion(self):
        import base64
        def b64(d):
            return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
        tok = f'{b64({"alg":"none"})}.{b64({"sub":"u"})}.'
        _, wf, plan = workflow_with(body=json.dumps({"token": tok}))
        jwt = by_capability(plan, "jwt_session_analysis")[0]
        report = convert_approved_candidate(jwt, wf)
        self.assertTrue(report.converted, report.refusal_reason)
        self.assertEqual(report.test_case.test_parameters["test_profile"],
                         "jwt_session_analysis")

    def test_18_deterministic_conversion(self):
        _, wf, plan = workflow_with(
            params=[make_param("q"), make_param("id")],
            body=json.dumps({"password_hash": BCRYPT}))
        reports1 = convert_hunting_plan(plan, wf)
        reports2 = convert_hunting_plan(plan, wf)
        self.assertEqual([r.to_dict() for r in reports1],
                         [r.to_dict() for r in reports2])

    def test_20_idempotent(self):
        _, wf, plan = workflow_with(params=[make_param("q")])
        xss = by_capability(plan, "xss_reflection")[0]
        r1 = convert_approved_candidate(xss, wf)
        r2 = convert_approved_candidate(xss, wf)
        self.assertEqual(r1.to_dict(), r2.to_dict())


# ===========================================================================
# 8-13: refusals
# ===========================================================================

class TestRefusals(unittest.TestCase):
    def test_08_unapproved_candidate_cannot_execute(self):
        """Converted TC attached to the workflow in EXECUTING state cannot
        create a controlled request without the human per-TC approval —
        the existing gate yields a fail-closed BLOCKED evidence result
        (the request is never sent)."""
        orchestrator, wf, plan = workflow_with(params=[make_param("q")])
        xss = by_capability(plan, "xss_reflection")[0]
        report = convert_approved_candidate(xss, wf)
        self.assertTrue(report.converted)
        wf_exec = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EXECUTING,
            security_test_cases=[report.test_case])
        wf_res = orchestrator.execute_security_test_cases(wf_exec)
        result = wf_res.test_case_evidence_results[report.test_case_id]
        self.assertEqual(result.status, EvidenceResultStatus.BLOCKED)
        self.assertIn("Missing per-test-case approval", result.status_rationale)
        # No request reached any adapter (empty evidence, blocked)
        self.assertEqual(result.evidence_collected, [])

    def test_approved_then_executes_offline(self):
        """The full existing path: convert → human per-TC approval →
        execution via DeterministicExecutionAdapter (zero network)."""
        from tests.test_doubles.deterministic_execution_adapter import (
            create_deterministic_adapter)
        orchestrator = WorkflowOrchestrator(
            evidence_executor=ControlledEvidenceExecutor(
                adapters=[create_deterministic_adapter(
                    scenario="A_STRONG_XSS")]))
        program = make_program()
        token = PROVENANCE_TOKEN_FACTORY.create(
            "HttpBugcrowdTransport", "p294-e2e")
        wf = orchestrator.create_workflow(
            program, generate_recommendation=False, run_analysis=False,
            provenance_token=token)
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            bounded_research_plan=make_bounded_plan(PROGRAM, token),
            parameter_discovery_results={
                PROGRAM: make_pdr([make_param("q")])})
        plan = plan_hunting_candidates(wf)
        xss = by_capability(plan, "xss_reflection")[0]
        report = convert_approved_candidate(xss, wf)
        self.assertTrue(report.converted)
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EXECUTING,
            security_test_cases=[report.test_case])
        wf = orchestrator.approve_security_test_case(
            wf, test_case_id=report.test_case_id,
            reviewer="op", rationale="p294 offline execution")
        wf = orchestrator.execute_security_test_cases(wf)
        self.assertEqual(wf.state, WorkflowState.EVIDENCE_COLLECTED)
        result = wf.test_case_evidence_results[report.test_case_id]
        self.assertEqual(result.status, EvidenceResultStatus.COMPLETED)

    def test_09_invalid_tc_cannot_execute(self):
        """PENDING/INVALID test cases cannot execute (existing gate)."""
        orchestrator, wf, plan = workflow_with(params=[make_param("q")])
        xss = by_capability(plan, "xss_reflection")[0]
        report = convert_approved_candidate(xss, wf)
        tc = report.test_case
        from agent.security_test_case import SecurityTestCase
        pending_tc = SecurityTestCase(
            test_case_id=tc.test_case_id, program_id=tc.program_id,
            hypothesis_id=tc.hypothesis_id,
            operation_category=tc.operation_category,
            test_objective=tc.test_objective,
            test_parameters=tc.test_parameters,
            authorized_scope_summary=tc.authorized_scope_summary,
            applicable_restrictions=tc.applicable_restrictions,
            evidence_references=tc.evidence_references,
            validation_status=__import__(
                "agent.security_test_case",
                fromlist=["TestCaseValidationStatus"]).TestCaseValidationStatus.PENDING,
            generated_by=tc.generated_by)
        wf_exec = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EXECUTING, security_test_cases=[pending_tc])
        with self.assertRaises(ValueError):
            orchestrator.execute_security_test_cases(wf_exec)

    def test_10_cross_program_candidate_cannot_execute(self):
        _, wf, plan = workflow_with(params=[make_param("q")])
        ghost = json.loads(json.dumps(plan.candidates[0].to_dict()))
        from agent.hunting_planner import HuntingCandidate
        foreign = HuntingCandidate(**{**ghost, "program_id": "prog-other"})
        with self.assertRaises(IntegrationError) as ctx:
            convert_approved_candidate(foreign, wf)
        self.assertIn("cross-program", str(ctx.exception))

    def test_11_ssrf_refused_fail_closed(self):
        _, wf, plan = workflow_with(params=[make_param("url")])
        ssrf = by_capability(plan, "ssrf_response_analysis")[0]
        report = convert_approved_candidate(ssrf, wf)  # no registry/input
        self.assertFalse(report.converted)
        self.assertIn("AuthorizedTestInput", report.refusal_reason)

    def test_11b_pt_refused_fail_closed(self):
        _, wf, plan = workflow_with(params=[
            make_param("file", loc=ParameterLocation.PATH)])
        pt = by_capability(plan, "path_traversal_analysis")[0]
        report = convert_approved_candidate(pt, wf)
        self.assertFalse(report.converted)
        self.assertIn("fail-closed", report.refusal_reason)

    def test_12_and_13_idor_remains_differential(self):
        _, wf, plan = workflow_with(params=[make_param("id")])
        idor = by_capability(plan, "idor_differential")[0]
        report = convert_approved_candidate(idor, wf)
        self.assertFalse(report.converted)
        self.assertIn("ControlledDifferentialDispatcher", report.refusal_reason)
        self.assertIn("is_confirmable('idor') == False", report.refusal_reason)


# ===========================================================================
# 14-17: no fabrication
# ===========================================================================

class TestNoFabrication(unittest.TestCase):
    def test_14_no_credentials_fabricated(self):
        _, wf, plan = workflow_with(
            params=[make_param("q"), make_param("id")],
            body=json.dumps({"password_hash": BCRYPT}))
        reports = convert_hunting_plan(plan, wf)
        blob = json.dumps([r.to_dict() for r in reports])
        for banned in ("Bearer ", "password=", "Authorization:", "AKIA",
                       BCRYPT):
            self.assertNotIn(banned, blob)

    def test_15_no_payloads_fabricated(self):
        """Parameter TC test values are the existing deterministic
        markers; observation TCs carry no payload at all."""
        _, wf, plan = workflow_with(params=[make_param("q")])
        xss = by_capability(plan, "xss_reflection")[0]
        report = convert_approved_candidate(xss, wf)
        binding = report.test_case.test_parameters["parameter_binding"]
        self.assertTrue(binding["test_value"].startswith("bbh_test_marker_"))
        blob = json.dumps(report.test_case.test_parameters)
        self.assertNotIn("<script>", blob)
        self.assertNotIn("UNION SELECT", blob)

    def test_16_no_scope_expansion(self):
        """TC scope summary comes from the existing bounded plan."""
        _, wf, plan = workflow_with(params=[make_param("q")])
        xss = by_capability(plan, "xss_reflection")[0]
        report = convert_approved_candidate(xss, wf)
        self.assertEqual(report.test_case.authorized_scope_summary,
                         wf.bounded_research_plan.authorized_scope_summary)
        self.assertEqual(report.test_case.applicable_restrictions,
                         wf.bounded_research_plan.applicable_restrictions)

    def test_17_no_confirmation_bypass(self):
        import agent.hunting_integration as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("CONFIRMED", "assess_vulnerabilities",
                       "VulnerabilityAssessment("):
            self.assertNotIn(banned, src)


# ===========================================================================
# 19 + structure
# ===========================================================================

class TestRestartAndStructure(unittest.TestCase):
    def test_19_restart_stability(self):
        import tempfile
        from state.workflow_repository import WorkflowRepository
        _, wf, _ = workflow_with(
            params=[make_param("q"), make_param("id")],
            body=json.dumps({"password_hash": BCRYPT}))
        plan = plan_hunting_candidates(wf)
        before = [r.to_dict() for r in convert_hunting_plan(plan, wf)]
        with tempfile.TemporaryDirectory() as tmp:
            repo = WorkflowRepository(Path(tmp))
            repo.create(wf)
            reloaded = repo.get(wf.workflow_id)
            plan2 = plan_hunting_candidates(reloaded)
            after = [r.to_dict() for r in convert_hunting_plan(plan2, reloaded)]
        self.assertEqual(before, after)

    def test_conversion_requires_types(self):
        _, wf, _ = workflow_with()
        with self.assertRaises(IntegrationError):
            convert_approved_candidate({"candidate_id": "x"}, wf)
        with self.assertRaises(IntegrationError):
            convert_approved_candidate(None, wf)
        with self.assertRaises(IntegrationError):
            from agent.hunting_planner import HuntingCandidate
            convert_approved_candidate(
                HuntingCandidate(
                    candidate_id="hc-x", program_id=PROGRAM, category="idor",
                    capability="idor_differential",
                    target_reference="https://example.test/x",
                    evidence_references=("parameter:p",), reason="r",
                    required_authorization=RequiredAuthorization.
                    TEST_ACCOUNTS_PAIR,
                    authorization_details=("d",),
                    execution_route="differential_dispatch",
                    expected_request_count=2,
                    invalidation_conditions=("i",)),
                {"state": "x"})
    def test_structural_no_execution_no_network(self):
        """The module never invokes the executor; only its NAME appears
        in the docstring (prose), so the check is call-shaped."""
        import agent.hunting_integration as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("collect_evidence(", "requests.", "urlopen",
                       "import socket", "self.execute_security_test_cases",
                       "orchestrator.execute", "PROVENANCE_TOKEN_FACTORY.create"):
            self.assertNotIn(banned, src)


if __name__ == "__main__":
    unittest.main()
