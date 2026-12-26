"""Phase 28 — Deterministic report generation suites.

Covers: pipeline completeness guard, assessment status preservation,
severity absolutism ([HUMAN REVIEW REQUIRED]), redaction matrix,
cross-category isolation, byte-identical determinism, bounds/truncation,
workflow bridge, and the 28.3 end-to-end readiness proof (real
orchestrator + deterministic adapter, zero network).
"""
from __future__ import annotations

import json
import unittest
from unittest import mock
from unittest.mock import Mock, patch

from ingestion.transport import PROVENANCE_TOKEN_FACTORY

from agent.report_generation import (
    DeterministicReportGenerator, EvidenceExcerpt, IncompletePipelineError,
    HUMAN_REVIEW_REQUIRED, ReproductionStep, REPORT_SCHEMA_VERSION,
    ReportSanitizer, TargetIdentity, VulnerabilityReportDraft,
    generate_report_from_workflow,
)
from agent.vulnerability_assessment import (
    VulnerabilityAssessment, VulnerabilityAssessmentStatus)
from agent.vulnerability_hypothesis import (
    VulnerabilityCategory, VulnerabilityHypothesis)
from agent.vulnerability_intelligence import (
    VulnerabilityCandidate, VulnerabilityStatus)
from agent.security_test_case import (
    SecurityTestCase, TestCaseValidationStatus)
from agent.controlled_evidence import (
    EvidenceResult, EvidenceResultStatus)
from agent.controlled_execution import ControlledOperationCategory
from agent.research_planning import EvidenceReference, EvidenceType
from agent.excessive_data_exposure_profile import EXCESSIVE_DATA_EXPOSURE_PROFILE

PROGRAM = "prog-p28"
HYP_ID = "hyp-p28-1"


def make_hypothesis(**overrides) -> VulnerabilityHypothesis:
    fields = dict(
        hypothesis_id=HYP_ID, program_id=PROGRAM,
        category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
        title="Stack trace disclosed on error page",
        description="Error responses may expose stack traces",
        rationale="Body evidence contained stack-trace markers",
        confidence=0.8,
    )
    fields.update(overrides)
    return VulnerabilityHypothesis(**fields)


def make_test_case(tc_id="tc-1", hypothesis_id=HYP_ID,
                   operation=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
                   **param_overrides) -> SecurityTestCase:
    params = {
        "test_profile": "xss_reflection",
        "parameter_binding": {
            "discovered_parameter_id": "dp-1",
            "parameter_name": "q",
            "location": "query",
            "source_url": "https://example.test/search?token=abc123",
            "test_value": "bbh_test_marker_28",
        },
    }
    params.update(param_overrides)
    return SecurityTestCase(
        test_case_id=tc_id, program_id=PROGRAM, hypothesis_id=hypothesis_id,
        operation_category=operation,
        test_objective="Observe response behavior for hypothesis",
        test_parameters=params,
        authorized_scope_summary="https://example.test",
        validation_status=TestCaseValidationStatus.VALID,
        validation_rationale="valid",
    )


def make_evidence_result(result_id="res-1", tc_id="tc-1",
                         status=EvidenceResultStatus.COMPLETED,
                         program_id=PROGRAM, lines=None,
                         operation=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
                         ) -> EvidenceResult:
    if lines is None:
        lines = [
            "GET https://example.test/search?token=abc123 -> 200",
            "Server: nginx",
            "Content-Length: 1200 bytes",
            'Body preview (48 chars): {"error": "stack trace here"}',
        ]
    return EvidenceResult(
        result_id=result_id, controlled_request_id=tc_id,
        bounded_plan_id="plan-1", program_id=program_id,
        operation_category=operation,
        execution_rationale="offline test", status=status,
        status_rationale="ok", evidence_collected=lines,
        decision="approved", reviewer="op", decision_rationale="r",
        authorization_decision="authorized", authorization_rationale="r",
        title="t", description="d", category="c", priority="medium",
        rationale="r", evidence_references=[],
        authorized_scope_summary="https://example.test",
        applicable_restrictions=[],
    )


def make_assessment(status=VulnerabilityAssessmentStatus.POTENTIAL,
                    hyp_id=HYP_ID, program_id=PROGRAM,
                    result_ids=("res-1",),
                    supporting=("tc-1",),
                    evidence=("GET https://example.test/search -> 200",),
                    ) -> VulnerabilityAssessment:
    return VulnerabilityAssessment(
        assessment_id=f"as-{hyp_id}", hypothesis_id=hyp_id,
        program_id=program_id, status=status,
        rationale="Supporting evidence found in 1 test case(s).",
        supporting_test_cases=list(supporting),
        supporting_evidence=list(evidence),
        test_case_evidence_result_ids=list(result_ids),
        provenance_notes="decision=approved reviewer=op",
        requires_human_review=True,
    )


def make_report(**kw) -> VulnerabilityReportDraft:
    gen = DeterministicReportGenerator()
    return gen.generate_report(
        kw.get("assessment", make_assessment()),
        kw.get("hypothesis", make_hypothesis()),
        kw.get("test_cases", [make_test_case()]),
        kw.get("evidence_results", [make_evidence_result()]),
    )


# ===========================================================================
# NEGATIVE TESTS — pipeline completeness guard
# ===========================================================================

class TestPipelineCompletenessGuard(unittest.TestCase):
    def test_bare_discovery_candidate_rejected(self):
        """DISCOVERY CANDIDATE ≠ REPORTABLE FINDING."""
        candidate = VulnerabilityCandidate(
            candidate_id="cand-1", program_id=PROGRAM,
            category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
            title="t", description="d")
        gen = DeterministicReportGenerator()
        with self.assertRaises(IncompletePipelineError):
            gen.generate_report(candidate, make_hypothesis(),
                                [make_test_case()], [make_evidence_result()])

    def test_hypothesis_without_assessment_rejected(self):
        gen = DeterministicReportGenerator()
        with self.assertRaises(IncompletePipelineError):
            gen.generate_report(make_hypothesis(), make_hypothesis(),
                                [make_test_case()], [make_evidence_result()])

    def test_evidence_without_completed_assessment_rejected(self):
        gen = DeterministicReportGenerator()
        with self.assertRaises(IncompletePipelineError):
            gen.generate_report(make_evidence_result(), make_hypothesis(),
                                [make_test_case()], [make_evidence_result()])

    def test_empty_test_cases_rejected(self):
        with self.assertRaises(IncompletePipelineError):
            make_report(test_cases=[])

    def test_empty_evidence_results_rejected(self):
        with self.assertRaises(IncompletePipelineError):
            make_report(evidence_results=[])

    def test_non_security_test_case_object_rejected(self):
        with self.assertRaises(IncompletePipelineError):
            make_report(test_cases=["not-a-test-case"])

    def test_non_evidence_result_object_rejected(self):
        with self.assertRaises(IncompletePipelineError):
            make_report(evidence_results=[{"result_id": "x"}])

    def test_cross_category_test_case_rejected(self):
        """A test case from ANOTHER hypothesis can never enter a report."""
        other_tc = make_test_case(tc_id="tc-other", hypothesis_id="hyp-OTHER")
        with self.assertRaises(IncompletePipelineError):
            make_report(test_cases=[other_tc])

    def test_cross_program_evidence_rejected(self):
        other_er = make_evidence_result(program_id="prog-OTHER")
        with self.assertRaises(IncompletePipelineError):
            make_report(evidence_results=[other_er])

    def test_hypothesis_program_mismatch_rejected(self):
        with self.assertRaises(IncompletePipelineError):
            make_report(hypothesis=make_hypothesis(program_id="prog-OTHER"))

    def test_unassessed_evidence_rejected(self):
        """Evidence the assessment never referenced is refused."""
        extra = make_evidence_result(result_id="res-UNASSESSED", tc_id="tc-1")
        with self.assertRaises(IncompletePipelineError):
            make_report(evidence_results=[make_evidence_result(), extra])

    def test_workflow_in_pre_assessment_state_rejected(self):
        from agent.workflow_orchestration import WorkflowState
        wf = Mock()
        wf.state = WorkflowState.PLANNED
        with self.assertRaises(IncompletePipelineError):
            generate_report_from_workflow(wf, HYP_ID)

    def test_workflow_without_assessment_record_rejected(self):
        from agent.workflow_orchestration import WorkflowState
        wf = Mock()
        wf.state = WorkflowState.ASSESSED
        wf.vulnerability_assessments = {}
        with self.assertRaises(IncompletePipelineError):
            generate_report_from_workflow(wf, HYP_ID)


# ===========================================================================
# ASSESSMENT STATUS PRESERVATION (verbatim)
# ===========================================================================

class TestAssessmentStatusPreservation(unittest.TestCase):
    def test_potential_remains_potential(self):
        report = make_report(
            assessment=make_assessment(status=VulnerabilityAssessmentStatus.POTENTIAL))
        self.assertEqual(report.assessment_status, "potential")

    def test_needs_more_evidence_remains_needs_more_evidence(self):
        report = make_report(
            assessment=make_assessment(status=VulnerabilityAssessmentStatus.NEEDS_MORE_EVIDENCE))
        self.assertEqual(report.assessment_status, "needs_more_evidence")

    def test_confirmed_remains_confirmed(self):
        report = make_report(
            assessment=make_assessment(status=VulnerabilityAssessmentStatus.CONFIRMED))
        self.assertEqual(report.assessment_status, "confirmed")

    def test_rejected_remains_rejected(self):
        report = make_report(
            assessment=make_assessment(status=VulnerabilityAssessmentStatus.REJECTED))
        self.assertEqual(report.assessment_status, "rejected")

    def test_inconclusive_remains_inconclusive(self):
        report = make_report(
            assessment=make_assessment(status=VulnerabilityAssessmentStatus.INCONCLUSIVE))
        self.assertEqual(report.assessment_status, "inconclusive")

    def test_no_upgraded_state_field_exists(self):
        """The DTO has no field that could carry an upgraded status."""
        report = make_report()
        d = report.to_dict()
        self.assertEqual(d["assessment_status"], "potential")
        self.assertNotIn("final_status", d)
        self.assertNotIn("verdict", d)


# ===========================================================================
# SEVERITY ABSOLUTISM
# ===========================================================================

class TestSeverityAbsolutism(unittest.TestCase):
    def test_severity_always_human_review_required(self):
        for status in VulnerabilityAssessmentStatus:
            report = make_report(assessment=make_assessment(status=status))
            self.assertEqual(report.severity, HUMAN_REVIEW_REQUIRED)

    def test_no_severity_field_exists_in_source_chain(self):
        """Structural re-check: the assessment chain has no severity field
        (Phase 28.0 audit fact), so none can be projected."""
        self.assertFalse(hasattr(make_assessment(), "severity"))
        self.assertFalse(hasattr(make_hypothesis(), "severity"))

    def test_markdown_carries_human_review_severity(self):
        report = make_report()
        self.assertIn(f"Severity: {HUMAN_REVIEW_REQUIRED}", report.to_markdown())


# ===========================================================================
# NO FABRICATION
# ===========================================================================

class TestNoFabrication(unittest.TestCase):
    def test_missing_reproduction_data_human_review_required(self):
        """LOCAL_VALIDATION evidence with no recorded status lines cannot
        produce reproduction steps."""
        er = make_evidence_result(
            operation=ControlledOperationCategory.LOCAL_VALIDATION,
            lines=["Local validation completed; no request recorded"])
        report = make_report(evidence_results=[er])
        self.assertEqual(len(report.reproduction_steps), 0)
        md = report.to_markdown()
        self.assertIn(HUMAN_REVIEW_REQUIRED, md)

    def test_no_impact_field_exists(self):
        report = make_report()
        d = report.to_dict()
        self.assertNotIn("impact", d)
        self.assertNotIn("business_impact", d)
        self.assertNotIn("exploitability", d)
        self.assertNotIn("remediation", d)
        self.assertNotIn("attack_steps", d)

    def test_remaining_for_review_demands_impact_from_human(self):
        report = make_report()
        text = "\n".join(report.remaining_for_human_review)
        self.assertIn("impact", text.lower())

    def test_missing_rationale_human_review_required(self):
        report = make_report(hypothesis=make_hypothesis(rationale=""))
        self.assertEqual(report.rationale, HUMAN_REVIEW_REQUIRED)

    def test_missing_confidence_human_review_required(self):
        report = make_report(hypothesis=make_hypothesis(confidence=0.0))
        self.assertEqual(report.confidence, HUMAN_REVIEW_REQUIRED)

    def test_missing_target_url_human_review_required(self):
        """No binding source_url and no URL in evidence → HUMAN REVIEW."""
        tc_no_url = SecurityTestCase(
            test_case_id="tc-nourl", program_id=PROGRAM,
            hypothesis_id=HYP_ID,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="local only",
            test_parameters={"test_profile": "xss_reflection"},
            authorized_scope_summary="",
            validation_status=TestCaseValidationStatus.VALID,
        )
        er = make_evidence_result(tc_id="tc-nourl",
                                  operation=ControlledOperationCategory.LOCAL_VALIDATION,
                                  lines=["no url recorded here"])
        report = make_report(test_cases=[tc_no_url], evidence_results=[er])
        self.assertEqual(report.target.primary_url, HUMAN_REVIEW_REQUIRED)


# ===========================================================================
# SENSITIVE DATA REDACTION
# ===========================================================================

class TestRedactionMatrix(unittest.TestCase):
    def _report_with_lines(self, lines):
        return make_report(evidence_results=[make_evidence_result(lines=lines)])

    def test_authorization_header_redacted(self):
        report = self._report_with_lines([
            "Authorization: Bearer synthetic_fixture_sk_live_abcdef1234567890"])
        text = json.dumps(report.to_dict())
        self.assertNotIn("sk_live_abcdef1234567890", text)
        self.assertIn("[REDACTED]", text)

    def test_sensitive_token_redacted(self):
        report = self._report_with_lines(["token=hunter2secretvalue"])
        text = json.dumps(report.to_dict())
        self.assertNotIn("hunter2secretvalue", text)
        self.assertIn("token=[REDACTED]", text)

    def test_cookie_redacted(self):
        report = self._report_with_lines([
            "Cookie: session=synthetic_fixture_supersecret123",
            "Set-Cookie: sid=synthetic_fixture_xyz987; HttpOnly",
        ])
        text = json.dumps(report.to_dict())
        self.assertNotIn("supersecret123", text)
        self.assertNotIn("xyz987", text)

    def test_jwt_redacted(self):
        report = self._report_with_lines([
            'token=eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1In0.sigvalue123'])
        text = json.dumps(report.to_dict())
        self.assertNotIn("eyJhbGciOiJub25lIn0", text)

    def test_bearer_literal_redacted_anywhere(self):
        report = self._report_with_lines([
            "observed header bearer synthetic_fixture_Zx89abcd1234efgh in proxy log"])
        text = json.dumps(report.to_dict())
        self.assertNotIn("Zx89abcd1234efgh", text)

    def test_url_query_param_redacted_name_preserved(self):
        report = self._report_with_lines([
            "GET https://example.test/a?token=abc123&page=2 -> 200"])
        text = json.dumps(report.to_dict())
        self.assertNotIn("abc123", text)
        self.assertIn("token=[REDACTED]", text)
        self.assertIn("page=2", text)  # non-secret params preserved

    def test_exposure_finding_value_preserved(self):
        """Documented policy: observed exposed JSON field values ARE the
        finding and are preserved for human review."""
        report = self._report_with_lines([
            'Body preview: {"password_hash": "$2b$12$abc"}'])
        text = json.dumps(report.to_dict())
        self.assertIn("password_hash", text)
        self.assertIn("$2b$12$abc", text)

    def test_requires_human_review_flag(self):
        report = make_report()
        self.assertTrue(report.requires_human_review)


# ===========================================================================
# CROSS-CATEGORY REPORT ISOLATION
# ===========================================================================

class TestCrossCategoryIsolation(unittest.TestCase):
    def test_report_a_contains_no_evidence_from_b(self):
        hyp_a = make_hypothesis(hypothesis_id="hyp-a",
                                category=VulnerabilityCategory.POTENTIAL_XSS_INDICATOR)
        hyp_b = make_hypothesis(hypothesis_id="hyp-b",
                                category=VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR)
        tc_a = make_test_case(tc_id="tc-a", hypothesis_id="hyp-a")
        tc_b = make_test_case(tc_id="tc-b", hypothesis_id="hyp-b")
        er_a = make_evidence_result(result_id="res-a", tc_id="tc-a",
                                    lines=["Evidence line ONLY FOR A"])
        er_b = make_evidence_result(result_id="res-b", tc_id="tc-b",
                                    lines=["Evidence line ONLY FOR B"])
        asmt_a = make_assessment(hyp_id="hyp-a", result_ids=("res-a",),
                                 supporting=("tc-a",))
        asmt_b = make_assessment(hyp_id="hyp-b", result_ids=("res-b",),
                                 supporting=("tc-b",))
        gen = DeterministicReportGenerator()
        report_a = gen.generate_report(asmt_a, hyp_a, [tc_a], [er_a])
        text_a = report_a.to_json()
        self.assertIn("ONLY FOR A", text_a)
        self.assertNotIn("ONLY FOR B", text_a)
        self.assertNotIn("hyp-b", text_a)
        self.assertNotIn("tc-b", text_a)
        # and vice versa
        report_b = gen.generate_report(asmt_b, hyp_b, [tc_b], [er_b])
        text_b = report_b.to_json()
        self.assertNotIn("ONLY FOR A", text_b)
        self.assertNotIn("hyp-a", text_b)

    def test_no_global_state_contamination(self):
        """A, B, A generation sequence with CONSISTENT separate trails:
        second A is byte-identical to the first A (no mutable module
        state), and B differs. Inconsistent cross-category trails are
        rejected outright (see test_cross_category_test_case_rejected)."""
        gen = DeterministicReportGenerator()
        hyp_a = make_hypothesis(hypothesis_id="hyp-a",
                                category=VulnerabilityCategory.POTENTIAL_XSS_INDICATOR)
        hyp_b = make_hypothesis(hypothesis_id="hyp-b",
                                category=VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR)
        tc_a = make_test_case(tc_id="tc-a", hypothesis_id="hyp-a")
        tc_b = make_test_case(tc_id="tc-b", hypothesis_id="hyp-b")
        er_a = make_evidence_result(result_id="res-a", tc_id="tc-a",
                                    lines=["A evidence"])
        er_b = make_evidence_result(result_id="res-b", tc_id="tc-b",
                                    lines=["B evidence"])
        asmt_a = make_assessment(hyp_id="hyp-a", result_ids=("res-a",),
                                 supporting=("tc-a",))
        asmt_b = make_assessment(hyp_id="hyp-b", result_ids=("res-b",),
                                 supporting=("tc-b",),
                                 status=VulnerabilityAssessmentStatus.CONFIRMED)

        r1 = gen.generate_report(asmt_a, hyp_a, [tc_a], [er_a])
        r_b = gen.generate_report(asmt_b, hyp_b, [tc_b], [er_b])
        r2 = gen.generate_report(asmt_a, hyp_a, [tc_a], [er_a])
        self.assertEqual(r1.to_json(), r2.to_json())
        self.assertNotEqual(r1.to_json(), r_b.to_json())

    def test_inputs_not_mutated(self):
        assessment = make_assessment()
        hypothesis = make_hypothesis()
        tc = make_test_case()
        er = make_evidence_result()
        gen = DeterministicReportGenerator()
        gen.generate_report(assessment, hypothesis, [tc], [er])
        # frozen dataclasses would raise on mutation; verify values intact
        self.assertEqual(assessment.status, VulnerabilityAssessmentStatus.POTENTIAL)
        self.assertEqual(tc.test_parameters["parameter_binding"]["test_value"],
                         "bbh_test_marker_28")
        self.assertEqual(er.status, EvidenceResultStatus.COMPLETED)


# ===========================================================================
# DETERMINISM
# ===========================================================================

class TestDeterminism(unittest.TestCase):
    def test_identical_input_byte_identical_json(self):
        r1 = make_report()
        r2 = make_report()
        self.assertEqual(r1.to_json(), r2.to_json())

    def test_identical_input_byte_identical_markdown(self):
        r1 = make_report()
        r2 = make_report()
        self.assertEqual(r1.to_markdown(), r2.to_markdown())

    def test_report_id_deterministic_content_digest(self):
        r1 = make_report()
        r2 = make_report()
        self.assertEqual(r1.report_id, r2.report_id)
        self.assertTrue(r1.report_id.startswith("rpt-"))
        # different content -> different id
        r3 = make_report(assessment=make_assessment(
            status=VulnerabilityAssessmentStatus.CONFIRMED))
        self.assertNotEqual(r1.report_id, r3.report_id)

    def test_no_nondeterministic_fields(self):
        d = make_report().to_dict()
        blob = json.dumps(d)
        for banned in ("timestamp", "generated_at", "created_at", "now",
                       "uuid", "random"):
            self.assertNotIn(banned, blob)


# ===========================================================================
# BOUNDS AND TRUNCATION
# ===========================================================================

class TestBoundsAndTruncation(unittest.TestCase):
    def test_evidence_line_cap_explicit_marker(self):
        lines = [f"line {i} GET https://example.test/x -> 200" for i in range(80)]
        report = make_report(evidence_results=[make_evidence_result(lines=lines)])
        trunc = [e for e in report.evidence_excerpts if "TRUNCATED" in e.text]
        self.assertEqual(len(trunc), 1)
        self.assertIn("50 of 80", trunc[0].text)

    def test_long_line_truncated_explicitly(self):
        long_line = "x" * 3000
        report = make_report(evidence_results=[make_evidence_result(lines=[long_line])])
        text = report.evidence_excerpts[0].text
        self.assertLessEqual(len(text), 2000 + 64)
        self.assertIn("TRUNCATED", text)

    def test_repro_step_cap(self):
        lines = [f"GET https://example.test/p{i} -> 200" for i in range(30)]
        report = make_report(evidence_results=[make_evidence_result(lines=lines)])
        self.assertEqual(len(report.reproduction_steps), 12 + 1)  # cap + truncation marker
        self.assertIn("TRUNCATED", report.reproduction_steps[-1].description)


# ===========================================================================
# WORKFLOW BRIDGE
# ===========================================================================

class TestWorkflowBridge(unittest.TestCase):
    def test_bridge_rejects_non_workflow_object(self):
        with self.assertRaises(IncompletePipelineError):
            generate_report_from_workflow({"state": "assessed"}, HYP_ID)


# ===========================================================================
# 28.3 — CONTROLLED LIVE EXECUTION READINESS (offline end-to-end proof)
# ===========================================================================

class TestReadinessEndToEnd(unittest.TestCase):
    """The existing controlled path (Phase 20/21 mechanisms, unchanged)
    feeds the report layer: orchestrator → approval → authorization →
    controlled execution (deterministic adapter, zero network) →
    assessment → report draft. This proves an operator can take one
    human-selected authorized test to a report draft without manual
    re-entry."""

    def _build_assessed_workflow(self):
        from agent.workflow_orchestration import (
            WorkflowOrchestrator, WorkflowState)
        from agent.controlled_evidence import ControlledEvidenceExecutor
        from agent.approval_gate import (
            AuthorizationGate, AuthorizationDecision, DecisionType)
        from models.program import Program, Platform, ProgramStatus
        from models.scope import Scope, ScopeAsset, AssetType, ScopeRestriction
        from tests.test_doubles.deterministic_execution_adapter import (
            create_deterministic_adapter)

        program = Program(
            program_id=PROGRAM, name="P28 Test Program",
            platform=Platform.BUGCROWD, status=ProgramStatus.ACTIVE,
            url="https://bugcrowd.com/p28",
            scope=Scope(program_id=PROGRAM,
                        in_scope=[ScopeAsset(value="example.test",
                                             asset_type=AssetType.DOMAIN)],
                        out_of_scope=[]),
            restrictions=[ScopeRestriction.NO_DDOS])

        hypothesis = make_hypothesis()
        marker = "bbh_test_marker_28_e2e"
        test_case = SecurityTestCase(
            test_case_id="tc-e2e-1", program_id=PROGRAM,
            hypothesis_id=hypothesis.hypothesis_id,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_objective="P28 readiness: observe response for hypothesis",
            test_parameters={
                "check_type": "http_get_evidence",
                "target_url": "https://example.test/search",
                "test_profile": "xss_reflection",
                "parameter_binding": {
                    "discovered_parameter_id": "dp-e2e",
                    "parameter_name": "q", "location": "query",
                    "source_url": "https://example.test/search",
                    "test_value": marker,
                },
            },
            authorized_scope_summary="https://example.test",
            applicable_restrictions=["no_ddos"],
            evidence_references=[EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="https://example.test/search",
                program_id=PROGRAM)],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="valid",
        )

        mock_auth_gate = Mock(spec=AuthorizationGate)
        mock_auth_gate.authorize.return_value = AuthorizationDecision.AUTHORIZED
        orchestrator = WorkflowOrchestrator(
            authorization_gate=mock_auth_gate,
            evidence_executor=ControlledEvidenceExecutor(
                adapters=[create_deterministic_adapter(
                    scenario="A_STRONG_XSS")]))

        provenance_token = PROVENANCE_TOKEN_FACTORY.create(
            "HttpBugcrowdTransport", "p28-readiness")
        wf = orchestrator.create_workflow(
            program, generate_recommendation=False, run_analysis=False,
            provenance_token=provenance_token)
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EXECUTING,
            hypotheses=[hypothesis], security_test_cases=[test_case])
        wf = orchestrator.approve_security_test_case(
            wf, test_case_id=test_case.test_case_id,
            reviewer="p28-operator", rationale="readiness proof")
        wf = orchestrator.execute_security_test_cases(wf)
        self.assertEqual(wf.state, WorkflowState.EVIDENCE_COLLECTED)
        wf = orchestrator.assess_vulnerabilities(wf)
        self.assertEqual(wf.state, WorkflowState.ASSESSED)
        return wf, hypothesis

    def test_end_to_end_report_from_real_workflow(self):
        wf, hypothesis = self._build_assessed_workflow()
        report = generate_report_from_workflow(wf, hypothesis.hypothesis_id)
        self.assertIsInstance(report, VulnerabilityReportDraft)
        # Status is verbatim from the deterministic assessment — and the
        # POTENTIAL ceiling holds end-to-end (never CONFIRMED).
        wf_status = wf.vulnerability_assessments[hypothesis.hypothesis_id].status.value
        self.assertEqual(report.assessment_status, wf_status)
        self.assertNotEqual(report.assessment_status, "confirmed")
        self.assertEqual(report.severity, HUMAN_REVIEW_REQUIRED)
        self.assertTrue(report.requires_human_review)
        md = report.to_markdown()
        self.assertIn("What was tested", md)
        self.assertIn("Observed behavior", md)
        self.assertIn("Reproduction", md)
        # Determinism via the workflow path too
        report2 = generate_report_from_workflow(wf, hypothesis.hypothesis_id)
        self.assertEqual(report.to_json(), report2.to_json())

    def test_end_to_end_profile_observation_reaches_report(self):
        wf, hypothesis = self._build_assessed_workflow()
        report = generate_report_from_workflow(wf, hypothesis.hypothesis_id)
        text = report.to_json()
        self.assertIn("test_case:tc-e2e-1", text)


# ===========================================================================
# STRUCTURAL BOUNDARY AUDITS
# ===========================================================================

class TestStructuralBoundaries(unittest.TestCase):
    def test_report_module_has_no_network_imports(self):
        import agent.report_generation as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("import requests", "import socket", "import http",
                       "import urllib", "requests.get", "urlopen"):
            self.assertNotIn(banned, src)

    def test_report_module_has_no_credential_access(self):
        import agent.report_generation as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("credential_resolution", "credential_source",
                       "CredentialCapabilityStore", "getpass"):
            self.assertNotIn(banned, src)

    def test_no_submission_capability(self):
        """No network transport is even loadable by the report module: the
        module imports no network/HTTP library at all, and its source has
        no call-shaped submission patterns."""
        import agent.report_generation as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("import requests", "import socket", "import http",
                       "import urllib", "requests.get", "requests.post",
                       "urlopen", ".post(", ".get(http"):
            self.assertNotIn(banned, src)


if __name__ == "__main__":
    unittest.main()
