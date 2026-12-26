"""Phase 19.2 Test Suite — IDOR assessment-pipeline integration & gated
confirmation policy.

Covers §17 (A-AA) + the §18 critical negative test + §20 (no double
confirmation) + §21 (no duplicate findings) + parity (§16).

All offline; deterministic; no AI; no credentials; sentinel markers only.
"""

from __future__ import annotations

import json
import unittest
from unittest import mock

from agent.auth_differential import (
    AccessBasis,
    AuthorizationOutcome,
    DifferentialRole,
)
from agent.differential_assessment import (
    DeclaredRelationship,
    DifferentialAssessmentBridgeError,
    DifferentialSideRecord,
    DifferentialVerdictStatus,
    assess_authorization_differential,
    build_vulnerability_assessment,
    format_observation_line,
)
from agent.vulnerability_assessment import (
    VulnerabilityAssessmentEngine,
    VulnerabilityAssessmentStatus,
)
from agent.vulnerability_intelligence import VulnerabilityCategory
from agent.vulnerability_hypothesis import VulnerabilityHypothesis

PAIR = "a" * 32
PROGRAM = "program-1"
TC_BASE = "testcase-base000000000000000000000001"
TC_VAR = "testcase-vari000000000000000000000001"
PRINCIPAL_A = "principal-a"
PRINCIPAL_B = "principal-b"
RESOURCE = "https://example.com/api/items"
MARKER = "PROTECTED-RESOURCE-ID-42"
DENY = AuthorizationOutcome.DENY
ALLOW = AuthorizationOutcome.ALLOW
OWNER_DENY = DeclaredRelationship(AccessBasis.OWNER, DENY)

OBS_LINE = format_observation_line(PAIR, DENY, ALLOW, DifferentialRole.VARIANT)


def _hypothesis():
    return VulnerabilityHypothesis(
        hypothesis_id="hyp-idor-19x2", program_id=PROGRAM,
        category=VulnerabilityCategory.IDOR,
        title="IDOR differential", description="d")


def _pair(variant_evidence=(OBS_LINE,), variant_outcome=ALLOW,
          result_ids=("res-variant-1", "res-base-1")):
    return (
        DifferentialSideRecord(
            differential_pair_id=PAIR, role=DifferentialRole.BASELINE,
            test_case_id=TC_BASE, program_id=PROGRAM, resource_url=RESOURCE,
            operation_category="http_get_evidence_check",
            principal_ref=PRINCIPAL_A, observed_outcome=DENY,
            evidence_lines=("GET " + RESOURCE + " -> 403",),
            evidence_result_id=result_ids[1]),
        DifferentialSideRecord(
            differential_pair_id=PAIR, role=DifferentialRole.VARIANT,
            test_case_id=TC_VAR, program_id=PROGRAM, resource_url=RESOURCE,
            operation_category="http_get_evidence_check",
            principal_ref=PRINCIPAL_B, observed_outcome=variant_outcome,
            evidence_lines=tuple(variant_evidence),
            evidence_result_id=result_ids[0]),
    )


def _verdict(variant_evidence=(OBS_LINE,), marker=None, variant_outcome=ALLOW):
    base, var = _pair(variant_evidence=variant_evidence,
                      variant_outcome=variant_outcome)
    return assess_authorization_differential(
        PAIR, base, var, OWNER_DENY, exposure_marker=marker), base, var


class TestPipelineIntegration(unittest.TestCase):
    """§17 A-B: verdicts reach VulnerabilityAssessment."""

    def test_a_valid_potential_reaches_assessment(self):
        verdict, base, var = _verdict()
        self.assertEqual(verdict.status, DifferentialVerdictStatus.POTENTIAL)
        assessment = build_vulnerability_assessment(
            verdict, _hypothesis(), base, var)
        self.assertEqual(assessment.status, VulnerabilityAssessmentStatus.POTENTIAL)
        self.assertEqual(assessment.hypothesis_id, "hyp-idor-19x2")
        self.assertEqual(assessment.program_id, PROGRAM)
        self.assertEqual(assessment.supporting_test_cases, [TC_VAR])
        self.assertEqual(assessment.supporting_evidence, [OBS_LINE])
        self.assertIn(f"differential_pair_id={PAIR}", assessment.provenance_notes)
        self.assertTrue(assessment.requires_human_review)

    def test_b_valid_confirmed_reaches_assessment(self):
        evidence = (OBS_LINE, f"resource body: {MARKER}")
        verdict, base, var = _verdict(variant_evidence=evidence)
        v2 = assess_authorization_differential(
            PAIR, base, var, OWNER_DENY, exposure_marker=MARKER)
        self.assertEqual(v2.status, DifferentialVerdictStatus.CONFIRMED)
        assessment = build_vulnerability_assessment(
            v2, _hypothesis(), base, var, exposure_marker=MARKER)
        self.assertEqual(assessment.status, VulnerabilityAssessmentStatus.CONFIRMED)
        self.assertTrue(assessment.requires_human_review)
        # supporting evidence is variant-side only and includes the marker line
        self.assertIn(f"resource body: {MARKER}", assessment.supporting_evidence)
        self.assertNotIn("GET " + RESOURCE + " -> 403",
                         " ".join(assessment.supporting_evidence))
        # provenance result ids preserved
        self.assertIn("res-variant-1", assessment.test_case_evidence_result_ids)
        self.assertIn("res-base-1", assessment.test_case_evidence_result_ids)

    def test_needs_more_evidence_verdict_maps(self):
        rel = DeclaredRelationship(AccessBasis.UNKNOWN, DENY)
        base, var = _pair()
        verdict = assess_authorization_differential(PAIR, base, var, rel)
        self.assertEqual(verdict.status,
                         DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE)
        assessment = build_vulnerability_assessment(
            verdict, _hypothesis(), base, var)
        self.assertEqual(assessment.status,
                         VulnerabilityAssessmentStatus.NEEDS_MORE_EVIDENCE)
        # no artificial upgrade: status stays NEEDS_MORE_EVIDENCE and no
        # supporting test cases are claimed (evidence lines, if any, are the
        # variant's real lines — never fabricated)
        self.assertEqual(assessment.supporting_test_cases, [])

    def test_no_finding_produces_no_assessment(self):
        rel = DeclaredRelationship(AccessBasis.PUBLIC, ALLOW)
        base, var = _pair()
        verdict = assess_authorization_differential(PAIR, base, var, rel)
        self.assertEqual(verdict.status, DifferentialVerdictStatus.NO_FINDING)
        with self.assertRaises(DifferentialAssessmentBridgeError):
            build_vulnerability_assessment(verdict, _hypothesis(), base, var)


class TestGatedConfirmation(unittest.TestCase):
    """§17 C-N: fail-closed confirmation."""

    def _build(self, variant_evidence=(OBS_LINE,), marker=None, **pair_kw):
        base, var = _pair(variant_evidence=variant_evidence, **pair_kw)
        verdict = assess_authorization_differential(
            PAIR, base, var, OWNER_DENY, exposure_marker=marker)
        return verdict, base, var

    def test_c_http200_without_marker_potential_never_confirmed(self):
        verdict, base, var = self._build(variant_evidence=("GET https://x -> 200",))
        self.assertEqual(verdict.status, DifferentialVerdictStatus.POTENTIAL)
        assessment = build_vulnerability_assessment(
            verdict, _hypothesis(), base, var)
        self.assertNotEqual(assessment.status,
                            VulnerabilityAssessmentStatus.CONFIRMED)

    def test_d_marker_wrong_resource_never_confirmed(self):
        # marker declared on a DIFFERENT pair/resource cannot validate here
        base, var = _pair(variant_evidence=("body: PROTECTED-RESOURCE-ID-42",))
        verdict = assess_authorization_differential(
            "b" * 32, base, var, OWNER_DENY, exposure_marker=MARKER)
        # pair mismatch → NEEDS_MORE_EVIDENCE before any marker check
        self.assertNotEqual(verdict.status,
                            DifferentialVerdictStatus.CONFIRMED)
        with self.assertRaises(DifferentialAssessmentBridgeError):
            build_vulnerability_assessment(verdict, _hypothesis(), base, var,
                                           exposure_marker=MARKER)

    def test_e_marker_on_baseline_never_confirmed(self):
        # baseline evidence contains the marker; variant does not
        base = DifferentialSideRecord(
            differential_pair_id=PAIR, role=DifferentialRole.BASELINE,
            test_case_id=TC_BASE, program_id=PROGRAM, resource_url=RESOURCE,
            operation_category="http_get_evidence_check",
            principal_ref=PRINCIPAL_A, observed_outcome=DENY,
            evidence_lines=(f"body: {MARKER}",))
        var = DifferentialSideRecord(
            differential_pair_id=PAIR, role=DifferentialRole.VARIANT,
            test_case_id=TC_VAR, program_id=PROGRAM, resource_url=RESOURCE,
            operation_category="http_get_evidence_check",
            principal_ref=PRINCIPAL_B, observed_outcome=ALLOW,
            evidence_lines=(OBS_LINE,))
        verdict = assess_authorization_differential(
            PAIR, base, var, OWNER_DENY, exposure_marker=MARKER)
        self.assertEqual(verdict.status, DifferentialVerdictStatus.POTENTIAL)
        self.assertNotEqual(verdict.status, DifferentialVerdictStatus.CONFIRMED)

    def test_f_wrong_test_case_never_confirmed(self):
        # §5.4 binding: the caller declares the variant test-case identity;
        # evidence keyed to a DIFFERENT test case never confirms.
        var_wrong = DifferentialSideRecord(
            differential_pair_id=PAIR, role=DifferentialRole.VARIANT,
            test_case_id="testcase-other", program_id=PROGRAM,
            resource_url=RESOURCE,
            operation_category="http_get_evidence_check",
            principal_ref=PRINCIPAL_B, observed_outcome=ALLOW,
            evidence_lines=(f"body: {MARKER}",))
        verdict = assess_authorization_differential(
            PAIR, _pair()[0], var_wrong, OWNER_DENY, exposure_marker=MARKER,
            declared_variant_test_case_id=TC_VAR)
        self.assertEqual(verdict.status,
                         DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE)
        # correctly-bound record still confirms
        verdict_ok = assess_authorization_differential(
            PAIR, _pair()[0],
            DifferentialSideRecord(
                differential_pair_id=PAIR, role=DifferentialRole.VARIANT,
                test_case_id=TC_VAR, program_id=PROGRAM,
                resource_url=RESOURCE,
                operation_category="http_get_evidence_check",
                principal_ref=PRINCIPAL_B, observed_outcome=ALLOW,
                evidence_lines=(f"body: {MARKER}",)),
            OWNER_DENY, exposure_marker=MARKER,
            declared_variant_test_case_id=TC_VAR)
        self.assertEqual(verdict_ok.status, DifferentialVerdictStatus.CONFIRMED)

    def test_g_wrong_pair_never_confirmed(self):
        base, var = _pair(variant_evidence=(f"body: {MARKER}",))
        verdict = assess_authorization_differential(
            "c" * 32, base, var, OWNER_DENY, exposure_marker=MARKER)
        self.assertNotEqual(verdict.status, DifferentialVerdictStatus.CONFIRMED)

    def test_h_wrong_program_never_confirmed(self):
        base, var = _pair()
        var_other = DifferentialSideRecord(
            differential_pair_id=PAIR, role=DifferentialRole.VARIANT,
            test_case_id=TC_VAR, program_id="program-9", resource_url=RESOURCE,
            operation_category="http_get_evidence_check",
            principal_ref=PRINCIPAL_B, observed_outcome=ALLOW,
            evidence_lines=(f"body: {MARKER}",))
        verdict = assess_authorization_differential(
            PAIR, base, var_other, OWNER_DENY, exposure_marker=MARKER)
        self.assertNotEqual(verdict.status, DifferentialVerdictStatus.CONFIRMED)

    def test_i_untrusted_operation_never_confirmed(self):
        base, var = _pair(variant_evidence=(f"body: {MARKER}",))
        var_local = DifferentialSideRecord(
            differential_pair_id=PAIR, role=DifferentialRole.VARIANT,
            test_case_id=TC_VAR, program_id=PROGRAM, resource_url=RESOURCE,
            operation_category="local_validation",
            principal_ref=PRINCIPAL_B, observed_outcome=ALLOW,
            evidence_lines=(f"body: {MARKER}",))
        verdict = assess_authorization_differential(
            PAIR, base, var_local, OWNER_DENY, exposure_marker=MARKER)
        self.assertNotEqual(verdict.status, DifferentialVerdictStatus.CONFIRMED)

    def test_j_malformed_provenance_never_confirmed(self):
        base, var = _pair(variant_evidence=(f"body: {MARKER}",))
        var_bad = DifferentialSideRecord(
            differential_pair_id=PAIR, role=DifferentialRole.VARIANT,
            test_case_id=TC_VAR, program_id=PROGRAM, resource_url=RESOURCE,
            operation_category="", principal_ref=PRINCIPAL_B,
            observed_outcome=ALLOW, evidence_lines=(f"body: {MARKER}",))
        verdict = assess_authorization_differential(
            PAIR, base, var_bad, OWNER_DENY, exposure_marker=MARKER)
        self.assertNotEqual(verdict.status, DifferentialVerdictStatus.CONFIRMED)

    def test_k_incomplete_pair_never_confirmed(self):
        base = DifferentialSideRecord(
            differential_pair_id=PAIR, role=DifferentialRole.BASELINE,
            test_case_id=TC_BASE, program_id=PROGRAM, resource_url=RESOURCE,
            operation_category="http_get_evidence_check",
            principal_ref=PRINCIPAL_A, observed_outcome=DENY,
            evidence_lines=("GET x -> 403",))
        var = DifferentialSideRecord(
            differential_pair_id=PAIR, role=DifferentialRole.BASELINE,  # wrong role
            test_case_id=TC_VAR, program_id=PROGRAM, resource_url=RESOURCE,
            operation_category="http_get_evidence_check",
            principal_ref=PRINCIPAL_B, observed_outcome=ALLOW,
            evidence_lines=(f"body: {MARKER}",))
        verdict = assess_authorization_differential(
            PAIR, base, var, OWNER_DENY, exposure_marker=MARKER)
        self.assertNotEqual(verdict.status, DifferentialVerdictStatus.CONFIRMED)

    def test_l_missing_expectation_never_confirmed(self):
        base, var = _pair(variant_evidence=(f"body: {MARKER}",))
        verdict = assess_authorization_differential(
            PAIR, base, var, DeclaredRelationship(AccessBasis.OWNER, ALLOW))
        self.assertNotEqual(verdict.status, DifferentialVerdictStatus.CONFIRMED)

    def test_m_unknown_relationship_never_confirmed(self):
        base, var = _pair(variant_evidence=(f"body: {MARKER}",))
        verdict = assess_authorization_differential(
            PAIR, base, var, DeclaredRelationship(AccessBasis.UNKNOWN, DENY),
            exposure_marker=MARKER)
        self.assertNotEqual(verdict.status, DifferentialVerdictStatus.CONFIRMED)

    def test_n_o_p_public_shared_admin_no_finding(self):
        for basis in (AccessBasis.PUBLIC, AccessBasis.SHARED,
                      AccessBasis.ADMINISTRATIVE):
            base, var = _pair(variant_evidence=(f"body: {MARKER}",))
            verdict = assess_authorization_differential(
                PAIR, base, var, DeclaredRelationship(basis, ALLOW),
                exposure_marker=MARKER)
            self.assertEqual(verdict.status, DifferentialVerdictStatus.NO_FINDING,
                             basis.value)

    def test_q_delegated_allow_no_finding_unless_deny(self):
        base, var = _pair(variant_evidence=(f"body: {MARKER}",))
        v1 = assess_authorization_differential(
            PAIR, base, var, DeclaredRelationship(AccessBasis.DELEGATED, ALLOW))
        self.assertEqual(v1.status, DifferentialVerdictStatus.NO_FINDING)
        v2 = assess_authorization_differential(
            PAIR, base, var, DeclaredRelationship(AccessBasis.DELEGATED, DENY))
        self.assertEqual(v2.status, DifferentialVerdictStatus.POTENTIAL)

    def test_r_role_based_confirmation_path(self):
        base, var = _pair(variant_evidence=(f"body: {MARKER}",))
        verdict = assess_authorization_differential(
            PAIR, base, var, DeclaredRelationship(AccessBasis.ROLE_BASED, DENY),
            exposure_marker=MARKER)
        self.assertEqual(verdict.status, DifferentialVerdictStatus.CONFIRMED)
        assessment = build_vulnerability_assessment(
            verdict, _hypothesis(), base, var,
            exposure_marker=MARKER)
        self.assertEqual(assessment.status, VulnerabilityAssessmentStatus.CONFIRMED)

    def test_s_same_observation_changed_expectation_changed_assessment(self):
        base, var = _pair(variant_evidence=(f"body: {MARKER}",))
        v1 = assess_authorization_differential(
            PAIR, base, var, DeclaredRelationship(AccessBasis.OWNER, DENY),
            exposure_marker=MARKER)
        v2 = assess_authorization_differential(
            PAIR, base, var, DeclaredRelationship(AccessBasis.OWNER, ALLOW))
        self.assertEqual(v1.status, DifferentialVerdictStatus.CONFIRMED)
        self.assertEqual(v2.status, DifferentialVerdictStatus.NO_FINDING)


class TestGenericPathCannotConfirm(unittest.TestCase):
    """§18 critical negative + §20 single authoritative path."""

    def _assess_generic_200(self, evidence_collected):
        """Drive the REAL assess_hypothesis pipeline with a generic 200-only
        EvidenceResult (no observation line, no marker)."""
        from agent.controlled_execution import ControlledOperationCategory
        from agent.security_test_case import (
            SecurityTestCase, TestCaseValidationStatus)
        from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
        engine = VulnerabilityAssessmentEngine()
        hyp = _hypothesis()
        tc = SecurityTestCase(
            test_case_id=TC_VAR, program_id=PROGRAM, hypothesis_id=hyp.hypothesis_id,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_parameters={"check_type": "http_get_evidence"},
            evidence_references=[], validation_status=TestCaseValidationStatus.VALID)
        er = EvidenceResult(
            result_id="res-generic-1",
            controlled_request_id="req-generic-1",
            bounded_plan_id="plan-1",
            program_id=PROGRAM,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            execution_rationale="generic get",
            status=EvidenceResultStatus.COMPLETED,
            evidence_collected=list(evidence_collected))
        return engine.assess_hypothesis(hyp, {TC_VAR: er}, [tc])

    def test_generic_evidence_result_200_never_confirms(self):
        """§18: a generic EvidenceResult (IDOR hypothesis, 200, non-empty
        body, no observation line, no marker) MUST NOT produce CONFIRMED."""
        assessment = self._assess_generic_200(
            ["GET https://x -> 200", "body: hello world"])
        self.assertNotEqual(assessment.status,
                            VulnerabilityAssessmentStatus.CONFIRMED)
        # no supporting evidence exists for a generic 200 (no observation
        # line) → no violation signal was manufactured
        self.assertEqual(assessment.supporting_test_cases, [])

    def test_generic_observation_line_reaches_potential_not_confirmed(self):
        """Even WITH the deterministic observation line, the generic engine
        (default policy) stops at POTENTIAL — CONFIRMED requires the bridge."""
        assessment = self._assess_generic_200([OBS_LINE])
        self.assertEqual(assessment.status,
                         VulnerabilityAssessmentStatus.POTENTIAL)
        self.assertNotEqual(assessment.status,
                            VulnerabilityAssessmentStatus.CONFIRMED)

    def test_single_authoritative_path_generic_idor_cannot_confirm(self):
        """The default policy must NOT include idor as confirmable — the
        bridge's re-validated verdict is the only admission ticket (§20)."""
        from agent.trust_gate import DEFAULT_CONFIRMATION_TRUST_POLICY
        self.assertFalse(DEFAULT_CONFIRMATION_TRUST_POLICY.is_confirmable("idor"))


class TestFabricatedVerdicts(unittest.TestCase):
    """§2/§19: re-validation blocks fabricated/stale verdict objects."""

    def test_stale_verdict_rejected(self):
        # A CONFIRMED verdict computed against marker-bearing records, then
        # handed to the bridge with CLEAN records (no marker in evidence):
        # recomputation yields POTENTIAL ≠ CONFIRMED → the overclaimed/stale
        # verdict is rejected.
        verdict, base_m, var_m = _verdict(
            variant_evidence=(OBS_LINE, f"resource body: {MARKER}"))
        confirmed = assess_authorization_differential(
            PAIR, base_m, var_m, OWNER_DENY, exposure_marker=MARKER)
        self.assertEqual(confirmed.status, DifferentialVerdictStatus.CONFIRMED)
        base_clean, var_clean = _pair(variant_evidence=(OBS_LINE,))
        with self.assertRaises(DifferentialAssessmentBridgeError):
            build_vulnerability_assessment(
                confirmed, _hypothesis(), base_clean, var_clean,
                exposure_marker=MARKER)

    def test_wrong_pair_verdict_rejected(self):
        base, var = _pair(variant_evidence=(OBS_LINE,))
        verdict = assess_authorization_differential(PAIR, base, var, OWNER_DENY)
        other = DifferentialSideRecord(
            differential_pair_id="d" * 32, role=DifferentialRole.BASELINE,
            test_case_id=TC_BASE, program_id=PROGRAM, resource_url=RESOURCE,
            operation_category="http_get_evidence_check",
            principal_ref=PRINCIPAL_A, observed_outcome=DENY)
        with self.assertRaises(DifferentialAssessmentBridgeError):
            build_vulnerability_assessment(verdict, _hypothesis(), other, var)

    def test_non_idor_hypothesis_rejected(self):
        verdict, base, var = _verdict()
        other_hyp = VulnerabilityHypothesis(
            hypothesis_id="hyp-xss", program_id=PROGRAM,
            category=VulnerabilityCategory.POTENTIAL_XSS_INDICATOR,
            title="t", description="d")
        with self.assertRaises(DifferentialAssessmentBridgeError):
            build_vulnerability_assessment(verdict, other_hyp, base, var,
                                           OWNER_DENY)


class TestDuplicatePreventionAndSafety(unittest.TestCase):
    """§21 + §10/§13 + §23 X-Z."""

    def test_deterministic_assessment_id_no_duplicates(self):
        evidence = (OBS_LINE, f"resource body: {MARKER}")
        v1, b1, r1 = _verdict(variant_evidence=evidence)
        v2, b2, r2 = _verdict(variant_evidence=evidence)
        a1 = build_vulnerability_assessment(
            assess_authorization_differential(PAIR, b1, r1, OWNER_DENY,
                                              exposure_marker=MARKER),
            _hypothesis(), b1, r1, exposure_marker=MARKER)
        a2 = build_vulnerability_assessment(
            assess_authorization_differential(PAIR, b2, r2, OWNER_DENY,
                                              exposure_marker=MARKER),
            _hypothesis(), b2, r2, exposure_marker=MARKER)
        self.assertEqual(a1.assessment_id, a2.assessment_id)

    def test_w_requires_human_review_all_idor_statuses(self):
        evidence = (OBS_LINE, f"resource body: {MARKER}")
        v_c, b, r = _verdict(variant_evidence=evidence)
        confirmed = assess_authorization_differential(
            PAIR, b, r, OWNER_DENY, exposure_marker=MARKER)
        potential = assess_authorization_differential(PAIR, b, r, OWNER_DENY)
        # needs-more-evidence: verdict computed WITH the same marker context
        # the bridge will re-supply (recomputation must agree)
        rel_unknown = assess_authorization_differential(
            PAIR, b, r, DeclaredRelationship(AccessBasis.UNKNOWN, DENY),
            exposure_marker=MARKER)
        for v, marker in ((confirmed, MARKER), (potential, None),
                          (rel_unknown, MARKER)):
            a = build_vulnerability_assessment(
                v, _hypothesis(), b, r, exposure_marker=marker)
            self.assertTrue(a.requires_human_review)

    def test_x_credential_safety(self):
        # credential-shaped variant evidence fails closed at the verdict level
        base, var = _pair(variant_evidence=(f"body {MARKER}",
                                            "Authorization: Bearer xyz"))
        verdict = assess_authorization_differential(
            PAIR, base, var, OWNER_DENY, exposure_marker=MARKER)
        self.assertNotEqual(verdict.status, DifferentialVerdictStatus.CONFIRMED)

    def test_y_serialization_safety(self):
        evidence = (OBS_LINE, f"resource body: {MARKER}")
        verdict, base, var = _verdict(variant_evidence=evidence)
        confirmed = assess_authorization_differential(
            PAIR, base, var, OWNER_DENY, exposure_marker=MARKER)
        assessment = build_vulnerability_assessment(
            confirmed, _hypothesis(), base, var,
            exposure_marker=MARKER)
        blob = json.dumps(assessment.to_dict())
        self.assertNotIn("Bearer", blob)
        self.assertNotIn("credential_ref", blob)
        self.assertIn("differential_pair_id=", assessment.provenance_notes)

    def test_z_no_ai_no_network(self):
        def boom(*a, **k):
            raise AssertionError("NETWORK/AI ATTEMPTED")
        evidence = (OBS_LINE, f"resource body: {MARKER}")
        verdict, base, var = _verdict(variant_evidence=evidence)
        with mock.patch("socket.socket", boom), \
                mock.patch("socket.create_connection", boom), \
                mock.patch("socket.getaddrinfo", boom):
            confirmed = assess_authorization_differential(
                PAIR, base, var, OWNER_DENY, exposure_marker=MARKER)
            assessment = build_vulnerability_assessment(
                confirmed, _hypothesis(), base, var,
                exposure_marker=MARKER)
        self.assertEqual(assessment.status, VulnerabilityAssessmentStatus.CONFIRMED)

    def test_no_generic_confirmation_abstractions_added(self):
        # §1: no generic AIOutputGate / confirmation framework introduced
        import agent.differential_assessment as mod
        public = [n for n in dir(mod) if not n.startswith("_")]
        for banned in ("AIOutputGate", "ConfirmationPolicy", "TrustGate",
                       "generic_confirm", "LLMAnalyst"):
            self.assertNotIn(banned, public)


class TestSelfContainedVerdict(unittest.TestCase):
    """Phase 19.2 design fix: verdict stamps its declared relationship; the
    bridge recomputes with the verdict's own frame — a caller cannot
    re-validate a verdict under a different declared frame."""

    def test_verdict_stamps_relationship(self):
        base, var = _pair(variant_evidence=(OBS_LINE,))
        verdict = assess_authorization_differential(PAIR, base, var, OWNER_DENY)
        self.assertEqual(verdict.access_basis, AccessBasis.OWNER)
        self.assertEqual(verdict.expected_outcome, DENY)
        rel2 = DeclaredRelationship(AccessBasis.PUBLIC, ALLOW)
        v2 = assess_authorization_differential(PAIR, base, var, rel2)
        self.assertEqual(v2.access_basis, AccessBasis.PUBLIC)
        self.assertEqual(v2.expected_outcome, ALLOW)
        self.assertNotEqual(verdict.expected_outcome, v2.expected_outcome)

    def test_bridge_uses_verdict_frame_not_caller_frame(self):
        # CONFIRMED verdict (OWNER+DENY) + marker-bearing variant records;
        # recomputation inside the bridge uses the stamped OWNER+DENY frame
        # regardless of what any caller might prefer.
        verdict, base, var = _verdict(
            variant_evidence=(OBS_LINE, f"resource body: {MARKER}"))
        confirmed = assess_authorization_differential(
            PAIR, base, var, OWNER_DENY, exposure_marker=MARKER)
        self.assertEqual(confirmed.status, DifferentialVerdictStatus.CONFIRMED)
        assessment = build_vulnerability_assessment(
            confirmed, _hypothesis(), base, var, exposure_marker=MARKER)
        self.assertEqual(assessment.status,
                         VulnerabilityAssessmentStatus.CONFIRMED)
        self.assertIn("access_basis=owner", assessment.provenance_notes)


class TestExistingParity192(unittest.TestCase):
    """§16: existing categories unchanged after the 19.2 bridge."""

    def test_u_existing_missing_security_header_confirmation_unchanged(self):
        engine = VulnerabilityAssessmentEngine()
        hyp = VulnerabilityHypothesis(
            hypothesis_id="hyp-msh", program_id=PROGRAM,
            category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
            title="t", description="d")
        status, _ = engine._determine_assessment_status(
            hyp, supporting_tcs=[TC_VAR], contradicting_tcs=[],
            inconclusive_tcs=[], failed_tcs=[],
            supporting_evidence={"x-frame-options header missing"},
            contradicting_evidence=set(), expected_patterns=[],
            missing_expected=set(),
            supporting_tc_categories={TC_VAR: "http_head_check"})
        self.assertEqual(status, VulnerabilityAssessmentStatus.CONFIRMED)

    def test_v_existing_information_disclosure_confirmation_unchanged(self):
        engine = VulnerabilityAssessmentEngine()
        hyp = VulnerabilityHypothesis(
            hypothesis_id="hyp-id", program_id=PROGRAM,
            category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
            title="t", description="d")
        status, _ = engine._determine_assessment_status(
            hyp, supporting_tcs=[TC_VAR], contradicting_tcs=[],
            inconclusive_tcs=[], failed_tcs=[],
            supporting_evidence={"server version disclosed: nginx/1.4"},
            contradicting_evidence=set(), expected_patterns=[],
            missing_expected=set(),
            supporting_tc_categories={TC_VAR: "http_get_evidence_check"})
        self.assertEqual(status, VulnerabilityAssessmentStatus.CONFIRMED)

    def test_policy_object_unchanged(self):
        from agent.trust_gate import (DEFAULT_CONFIRMATION_TRUST_POLICY,
                                      CONFIRMABLE_CATEGORIES)
        self.assertEqual(
            {c.value for c in CONFIRMABLE_CATEGORIES},
            {"missing_security_header", "information_disclosure"})
        self.assertFalse(DEFAULT_CONFIRMATION_TRUST_POLICY.is_confirmable("idor"))


if __name__ == "__main__":
    unittest.main()
