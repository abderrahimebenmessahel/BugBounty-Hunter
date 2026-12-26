"""Phase 16.1: Assessment CONFIRMED Provenance Enforcement — Focused Regression.

Fixes the remaining security-correctness gap in
VulnerabilityAssessmentEngine._determine_assessment_status():

the CONFIRMABLE_CATEGORIES branch collapsed to ``if supporting_evidence:
CONFIRMED`` with a dead ``http_head_supported`` variable, so evidence from any
operation category (e.g. PARAMETER_DISCOVERY, LOCAL_VALIDATION) could reach
CONFIRMED.

Hardened contract (CONFIRMED now requires BOTH):
A) Trustworthy operation provenance — supporting evidence must originate from
   HTTP_HEAD_CHECK or HTTP_GET_EVIDENCE_CHECK (the two operations the module
   docstring and the Phase 15F trusted-source logic recognize as able to
   verify network-observable conditions).
B) Independent support — support is counted per distinct test case (dict-keyed
   by test_case_id); multiple evidence strings from one test case count once.

Fail-closed: missing, ambiguous, malformed, or untrusted provenance never
produces CONFIRMED (falls through to the existing POTENTIAL path).

Phase 15F evidence-selection logic in _evidence_supports_hypothesis() is
untouched and regression-guarded here (TEST 4).

No network requests. No AI calls. No execution.
"""

import pytest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from agent.vulnerability_assessment import (
    VulnerabilityAssessmentEngine,
    VulnerabilityAssessmentStatus,
    CONFIRMABLE_CATEGORIES,
    TRUSTED_CONFIRMATION_OPERATION_CATEGORIES,
    _TRUSTED_CONFIRMATION_CATEGORY_VALUES,
)
from agent.vulnerability_hypothesis import VulnerabilityCategory
from agent.controlled_execution import ControlledOperationCategory
from agent.controlled_evidence import EvidenceResultStatus
from tests.test_v62_vulnerability_assessment import (
    make_vulnerability_hypothesis, make_security_test_case, make_evidence_result,
)


GENUINE_DISCLOSURE_TEXT = [
    "Stack trace disclosed in error response: java.lang.NullPointerException "
    "at com.example.Controller.method(Controller.java:42)",
]
GENUINE_DISCLOSURE_TEXT_B = [
    "Server version revealed in response: Apache/2.4.41 (Unix) OpenSSL/1.0.2k",
]


def assess(hypothesis_category, operation_category, evidence_collected,
           second_operation_category=None, second_evidence=None,
           hypothesis_id="hyp-p161"):
    """Drive the REAL production flow: engine.assess_hypothesis with real
    SecurityTestCase + EvidenceResult objects (no mocks bypassing provenance)."""
    engine = VulnerabilityAssessmentEngine()
    hypothesis = make_vulnerability_hypothesis(
        hypothesis_id=hypothesis_id, category=hypothesis_category)
    tc = make_security_test_case(
        hypothesis_id=hypothesis.hypothesis_id,
        operation_category=operation_category)
    er = make_evidence_result(
        test_case_id=tc.test_case_id,
        operation_category=operation_category,
        status=EvidenceResultStatus.COMPLETED,
        evidence_collected=evidence_collected)
    tcs = [tc]
    results = {tc.test_case_id: er}
    if second_operation_category is not None:
        tc2 = make_security_test_case(
            hypothesis_id=hypothesis.hypothesis_id,
            operation_category=second_operation_category)
        er2 = make_evidence_result(
            test_case_id=tc2.test_case_id,
            operation_category=second_operation_category,
            status=EvidenceResultStatus.COMPLETED,
            evidence_collected=second_evidence or [])
        tcs.append(tc2)
        results[tc2.test_case_id] = er2
    return engine.assess_hypothesis(
        hypothesis=hypothesis,
        test_case_evidence_results=results,
        workflow_security_test_cases=tcs,
    )


class TestConfirmedRequiresTrustedProvenance:

    # ------------------------------------------------------------------
    # TEST 1 — UNTRUSTED PROVENANCE MUST NOT CONFIRM
    # ------------------------------------------------------------------

    @pytest.mark.parametrize("op_category", [
        ControlledOperationCategory.PARAMETER_DISCOVERY,
        ControlledOperationCategory.LOCAL_VALIDATION,
        ControlledOperationCategory.PROVENANCE_CHECK,
        ControlledOperationCategory.SCOPE_VERIFICATION,
    ])
    def test_untrusted_provenance_not_confirmed(self, op_category):
        """Evidence text that passes the Phase 15F evidence-selection gate
        (disclosure language + sensitive context) still cannot CONFIRM when its
        EvidenceResult originates from an untrusted operation category."""
        assessment = assess(
            VulnerabilityCategory.INFORMATION_DISCLOSURE,
            op_category,
            GENUINE_DISCLOSURE_TEXT,
        )
        assert assessment.status != VulnerabilityAssessmentStatus.CONFIRMED, \
            f"Untrusted provenance {op_category.value} reached CONFIRMED: {assessment.rationale}"
        # Falls through to the existing non-confirmed supporting path
        assert assessment.status == VulnerabilityAssessmentStatus.POTENTIAL
        assert assessment.requires_human_review is True
        print(f"TEST 1: {op_category.value} -> {assessment.status.value}")

    # ------------------------------------------------------------------
    # TEST 2 — SINGLE WEAK SUPPORT MUST NOT CONFIRM (no fake independence)
    # ------------------------------------------------------------------

    def test_single_weak_tc_multiple_evidence_strings_not_confirmed(self):
        """One LOCAL_VALIDATION test case contributing MULTIPLE supporting
        evidence strings is still one test case: evidence-string count must not
        substitute for independent test-case support."""
        assessment = assess(
            VulnerabilityCategory.INFORMATION_DISCLOSURE,
            ControlledOperationCategory.LOCAL_VALIDATION,
            GENUINE_DISCLOSURE_TEXT + GENUINE_DISCLOSURE_TEXT_B,
        )
        # Both strings were selected as supporting evidence (weak provenance)
        assert len(assessment.supporting_evidence) >= 2
        assert len(assessment.supporting_test_cases) == 1
        assert assessment.status != VulnerabilityAssessmentStatus.CONFIRMED
        print(f"TEST 2: 1 weak TC / {len(assessment.supporting_evidence)} evidence "
              f"strings -> {assessment.status.value}")

    # ------------------------------------------------------------------
    # TEST 3 — VALID STRONG SUPPORT STILL CONFIRMS
    # ------------------------------------------------------------------

    def test_single_trusted_head_check_confirms(self):
        """Canonical positive: single HTTP_HEAD_CHECK TC confirms MISSING_SECURITY_HEADER
        (mirrors v62 test_assess_hypothesis_with_supporting_evidence_confirmable_category)."""
        assessment = assess(
            VulnerabilityCategory.MISSING_SECURITY_HEADER,
            ControlledOperationCategory.HTTP_HEAD_CHECK,
            ["X-Frame-Options header missing from response"],
        )
        assert assessment.status == VulnerabilityAssessmentStatus.CONFIRMED
        assert len(assessment.supporting_test_cases) == 1
        print(f"TEST 3a: HTTP_HEAD_CHECK single TC -> CONFIRMED")

    def test_single_trusted_get_evidence_check_confirms(self):
        """Canonical Phase 15F positive: single HTTP_GET_EVIDENCE_CHECK TC with
        genuine body disclosure confirms INFORMATION_DISCLOSURE."""
        assessment = assess(
            VulnerabilityCategory.INFORMATION_DISCLOSURE,
            ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            GENUINE_DISCLOSURE_TEXT,
        )
        assert assessment.status == VulnerabilityAssessmentStatus.CONFIRMED, \
            f"Trusted provenance must still confirm: {assessment.rationale}"
        print(f"TEST 3b: HTTP_GET_EVIDENCE_CHECK genuine disclosure -> CONFIRMED")

    def test_trusted_plus_local_mix_still_confirms(self):
        """Mixed provenance (mirrors v62 test_multiple_test_cases_one_hypothesis):
        one trusted + one untrusted supporting TC -> CONFIRMED via the trusted one;
        supporting_test_cases still lists both."""
        assessment = assess(
            VulnerabilityCategory.MISSING_SECURITY_HEADER,
            ControlledOperationCategory.HTTP_HEAD_CHECK,
            ["X-Frame-Options header missing"],
            second_operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            second_evidence=["Local validation: header missing"],
        )
        assert assessment.status == VulnerabilityAssessmentStatus.CONFIRMED
        assert len(assessment.supporting_test_cases) == 2
        print(f"TEST 3c: 1 trusted + 1 local -> CONFIRMED (support={len(assessment.supporting_test_cases)})")

    # ------------------------------------------------------------------
    # TEST 4 — PHASE 15F INFORMATION_DISCLOSURE REGRESSION (untouched logic)
    # ------------------------------------------------------------------

    @pytest.mark.parametrize("op_category", [
        ControlledOperationCategory.PARAMETER_DISCOVERY,
        ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
    ])
    def test_phase15f_parameter_discovery_text_rejected(self, op_category):
        """Phase 15F evidence-selection intact: 'discovered parameter:' evidence
        is rejected for confirmation regardless of operation provenance."""
        assessment = assess(
            VulnerabilityCategory.INFORMATION_DISCLOSURE,
            op_category,
            ["Discovered parameter: exposed (location=query, source=html_link, "
             "url=https://example.com/page?exposed=true, confidence=0.80)"],
        )
        assert assessment.status != VulnerabilityAssessmentStatus.CONFIRMED
        assert "Discovered parameter: exposed" not in assessment.supporting_evidence
        print(f"TEST 4a: discovered-parameter text via {op_category.value} "
              f"-> {assessment.status.value}")

    def test_phase15f_generic_parameter_existence_not_disclosure(self):
        """Generic parameter existence is not disclosure confirmation."""
        assessment = assess(
            VulnerabilityCategory.INFORMATION_DISCLOSURE,
            ControlledOperationCategory.PARAMETER_DISCOVERY,
            ["Discovered parameter: version (location=json_body_reference, "
             "source=http_evidence_body, confidence=0.55)",
             "ParameterArtifacts: [{\"parameter_name\": \"version\"}]"],
        )
        assert assessment.status != VulnerabilityAssessmentStatus.CONFIRMED
        print(f"TEST 4b: generic parameter existence -> {assessment.status.value}")

    # ------------------------------------------------------------------
    # TEST 5 — MISSING / AMBIGUOUS PROVENANCE FAILS CLOSED
    # ------------------------------------------------------------------

    @pytest.mark.parametrize("bad_category", [None, "", "unknown_operation", "HTTP_HEAD"])
    def test_ambiguous_provenance_values_fail_closed(self, bad_category):
        """Provenance values that cannot be reliably associated with a trusted
        confirmation operation (missing, empty, unknown, or ambiguous strings)
        must fail closed at the status decision. The decision method is the
        production provenance boundary; malformed category values arriving
        there must never produce CONFIRMED."""
        engine = VulnerabilityAssessmentEngine()
        hypothesis = make_vulnerability_hypothesis(
            hypothesis_id="hyp-p161-amb", category=VulnerabilityCategory.INFORMATION_DISCLOSURE)
        status, rationale = engine._determine_assessment_status(
            hypothesis=hypothesis,
            supporting_tcs=["tc-1"],
            contradicting_tcs=[],
            inconclusive_tcs=[],
            failed_tcs=[],
            supporting_evidence=set(GENUINE_DISCLOSURE_TEXT),
            contradicting_evidence=set(),
            expected_patterns=[],
            missing_expected=set(),
            supporting_tc_categories={"tc-1": bad_category},
        )
        assert status != VulnerabilityAssessmentStatus.CONFIRMED, \
            f"Ambiguous provenance {bad_category!r} produced CONFIRMED"
        assert status == VulnerabilityAssessmentStatus.POTENTIAL
        print(f"TEST 5a: category {bad_category!r} -> {status.value} (fail-closed)")

    def test_missing_provenance_argument_fails_closed(self):
        """Direct status decision without provenance map (legacy/absent) must
        fail closed: no CONFIRMED without verifiable operation provenance."""
        engine = VulnerabilityAssessmentEngine()
        hypothesis = make_vulnerability_hypothesis(
            hypothesis_id="hyp-p161-missing", category=VulnerabilityCategory.INFORMATION_DISCLOSURE)
        status, rationale = engine._determine_assessment_status(
            hypothesis=hypothesis,
            supporting_tcs=["tc-1"],
            contradicting_tcs=[],
            inconclusive_tcs=[],
            failed_tcs=[],
            supporting_evidence={"Stack trace disclosed in error response"},
            contradicting_evidence=set(),
            expected_patterns=[],
            missing_expected=set(),
            supporting_tc_categories=None,  # provenance unavailable
        )
        assert status != VulnerabilityAssessmentStatus.CONFIRMED
        assert status == VulnerabilityAssessmentStatus.POTENTIAL
        print(f"TEST 5b: missing provenance map -> {status.value} (fail-closed)")

    # ------------------------------------------------------------------
    # Contract invariants
    # ------------------------------------------------------------------

    def test_trusted_categories_match_phase15f_logic(self):
        """The trusted set must be exactly the two operations named by the
        module docstring and used by the Phase 15F trusted-source logic."""
        assert TRUSTED_CONFIRMATION_OPERATION_CATEGORIES == {
            ControlledOperationCategory.HTTP_HEAD_CHECK,
            ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        }
        assert _TRUSTED_CONFIRMATION_CATEGORY_VALUES == frozenset(
            {"http_head_check", "http_get_evidence_check"})
        assert CONFIRMABLE_CATEGORIES == {
            VulnerabilityCategory.MISSING_SECURITY_HEADER,
            VulnerabilityCategory.INFORMATION_DISCLOSURE,
        }
        print("Contract: trusted set = {HTTP_HEAD_CHECK, HTTP_GET_EVIDENCE_CHECK}; "
              "CONFIRMABLE_CATEGORIES unchanged")

    def test_assessment_deterministic(self):
        """Assessment behavior remains deterministic under the new rule."""
        a1 = assess(VulnerabilityCategory.INFORMATION_DISCLOSURE,
                    ControlledOperationCategory.LOCAL_VALIDATION,
                    GENUINE_DISCLOSURE_TEXT)
        a2 = assess(VulnerabilityCategory.INFORMATION_DISCLOSURE,
                    ControlledOperationCategory.LOCAL_VALIDATION,
                    GENUINE_DISCLOSURE_TEXT)
        assert a1.status == a2.status == VulnerabilityAssessmentStatus.POTENTIAL
        assert a1.rationale == a2.rationale
        assert a1.assessment_id == a2.assessment_id
        print("Determinism: identical inputs -> identical status/rationale/id")


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short", "-s"])
