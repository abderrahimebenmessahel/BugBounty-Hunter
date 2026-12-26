"""Phase 19.1 Test Suite — deterministic IDOR/BOLA differential assessment.

Covers §16 (A-Z) status semantics, §17 adversarial marker cases, §8
(same observation / different expectation), AccessBasis safety (§9), the
engine's additive IDOR support branch (§10), credential/serialization/AI/
network safety (§12-§15), and existing-category parity (§16 regression).

All offline; deterministic; no AI; sentinel markers only (no secrets).
"""

from __future__ import annotations

import unittest
from unittest import mock

from agent.auth_differential import (
    AccessBasis,
    AuthorizationOutcome,
    DifferentialRole,
)
from agent.differential_assessment import (
    DifferentialSideRecord,
    DifferentialVerdictStatus,
    DeclaredRelationship,
    ExposureMarkerError,
    OBSERVATION_LINE_PREFIX,
    assess_authorization_differential,
    declare_exposure_marker,
    format_observation_line,
    parse_observation_line,
    validate_exposure_marker,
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
UNKNOWN = AuthorizationOutcome.UNKNOWN


def _side(role, tc, operation="http_get_evidence_check",
          outcome=ALLOW, evidence=(), pair=PAIR,
          resource=RESOURCE, principal=PRINCIPAL_B,
          program=PROGRAM):
    return DifferentialSideRecord(
        differential_pair_id=pair, role=role, test_case_id=tc,
        program_id=program, resource_url=resource,
        operation_category=operation, principal_ref=principal,
        observed_outcome=outcome, evidence_lines=tuple(evidence))


def _pair(variant_evidence=(), variant_outcome=ALLOW,
          baseline_evidence=("GET " + RESOURCE + " -> 200",),
          operation="http_get_evidence_check"):
    return (
        _side(DifferentialRole.BASELINE, TC_BASE, operation=operation,
              outcome=ALLOW, evidence=baseline_evidence,
              principal=PRINCIPAL_A),
        _side(DifferentialRole.VARIANT, TC_VAR, operation=operation,
              outcome=variant_outcome, evidence=variant_evidence,
              principal=PRINCIPAL_B),
    )


OWNER_DENY = DeclaredRelationship(AccessBasis.OWNER, DENY)


class TestStatusSemantics(unittest.TestCase):
    """§16 A-N: status semantics."""

    def test_a_owner_deny_allow_no_marker_potential(self):
        base, var = _pair()
        v = assess_authorization_differential(PAIR, base, var, OWNER_DENY)
        self.assertEqual(v.status, DifferentialVerdictStatus.POTENTIAL)
        self.assertTrue(v.requires_human_review)
        self.assertNotIn("confirm", v.reason.lower())

    def test_b_owner_deny_allow_valid_marker_confirmed(self):
        base, var = _pair(variant_evidence=(f"body contains {MARKER}",))
        v = assess_authorization_differential(PAIR, base, var, OWNER_DENY,
                                              exposure_marker=MARKER)
        self.assertEqual(v.status, DifferentialVerdictStatus.CONFIRMED)
        self.assertTrue(v.requires_human_review)

    def test_c_marker_absent_never_confirmed(self):
        base, var = _pair()
        v = assess_authorization_differential(PAIR, base, var, OWNER_DENY)
        self.assertNotEqual(v.status, DifferentialVerdictStatus.CONFIRMED)

    def test_d_marker_mismatch_never_confirmed(self):
        base, var = _pair(variant_evidence=("body contains OTHER-ID",))
        v = assess_authorization_differential(PAIR, base, var, OWNER_DENY,
                                              exposure_marker=MARKER)
        self.assertEqual(v.status, DifferentialVerdictStatus.POTENTIAL)

    def test_e_marker_wrong_test_case_never_confirmed(self):
        # §5.4: evidence bound to the wrong test_case_id NEVER validates the
        # marker, even when the pair and resource are otherwise identical.
        wrong_tc_record = _side(DifferentialRole.VARIANT, "testcase-wrong",
                                evidence=(f"body contains {MARKER}",))
        result = validate_exposure_marker(
            MARKER, PAIR, wrong_tc_record, expected_test_case_id=TC_VAR)
        self.assertFalse(result.matched)
        self.assertIn("test_case_id", result.reason)
        # the correct-TC record still validates (binding is exact-match)
        right_tc_record = _side(DifferentialRole.VARIANT, TC_VAR,
                                evidence=(f"body contains {MARKER}",))
        ok = validate_exposure_marker(
            MARKER, PAIR, right_tc_record, expected_test_case_id=TC_VAR)
        self.assertTrue(ok.matched)
        # and an unbound-record validation (no expectation supplied) still
        # works for callers without a declared TC, but the assessment path
        # itself ALWAYS supplies the variant record's own TC identity
        base, var = _pair(variant_evidence=(f"body contains {MARKER}",))
        v = assess_authorization_differential(PAIR, base, var, OWNER_DENY,
                                              exposure_marker=MARKER)
        self.assertEqual(v.status, DifferentialVerdictStatus.CONFIRMED)

    def test_f_owner_no_expectation_never_confirmed(self):
        base, var = _pair(variant_evidence=(f"body contains {MARKER}",))
        rel = DeclaredRelationship(AccessBasis.OWNER, UNKNOWN)
        v = assess_authorization_differential(PAIR, base, var, rel,
                                              exposure_marker=MARKER)
        self.assertEqual(v.status, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE)

    def test_g_unknown_relationship_never_confirmed(self):
        base, var = _pair(variant_evidence=(f"body contains {MARKER}",))
        rel = DeclaredRelationship(AccessBasis.UNKNOWN, DENY)
        v = assess_authorization_differential(PAIR, base, var, rel,
                                              exposure_marker=MARKER)
        self.assertEqual(v.status, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE)

    def test_c2_owner_deny_allow_marker_absent_never_confirmed_case_c(self):
        base, var = _pair()
        v = assess_authorization_differential(PAIR, base, var, OWNER_DENY)
        self.assertEqual(v.status, DifferentialVerdictStatus.POTENTIAL)

    def test_d2_marker_mismatch_case_d_never_confirmed(self):
        base, var = _pair(variant_evidence=("content: whatever-else",))
        v = assess_authorization_differential(PAIR, base, var, OWNER_DENY,
                                              exposure_marker=MARKER)
        self.assertNotEqual(v.status, DifferentialVerdictStatus.CONFIRMED)


class TestAccessBasisSafety(unittest.TestCase):
    """§16 O-S / §9: access-basis behavior."""

    def _assess(self, basis, expectation, outcome=ALLOW, marker=None):
        base, var = _pair(variant_evidence=(f"body contains {MARKER}",))
        rel = DeclaredRelationship(basis, expectation)
        return assess_authorization_differential(PAIR, base, var, rel,
                                                 exposure_marker=marker)

    def test_o_public_allow_no_finding(self):
        self.assertEqual(self._assess(AccessBasis.PUBLIC, ALLOW).status,
                         DifferentialVerdictStatus.NO_FINDING)

    def test_p_shared_allow_no_finding(self):
        self.assertEqual(self._assess(AccessBasis.SHARED, ALLOW).status,
                         DifferentialVerdictStatus.NO_FINDING)

    def test_q_administrative_allow_no_finding(self):
        self.assertEqual(self._assess(AccessBasis.ADMINISTRATIVE, ALLOW).status,
                         DifferentialVerdictStatus.NO_FINDING)

    def test_r_delegated_allow_no_finding_unless_deny_declared(self):
        # ALLOW declared → no finding
        self.assertEqual(self._assess(AccessBasis.DELEGATED, ALLOW).status,
                         DifferentialVerdictStatus.NO_FINDING)
        # explicit DENY expectation violated → signal
        self.assertEqual(self._assess(AccessBasis.DELEGATED, DENY).status,
                         DifferentialVerdictStatus.POTENTIAL)

    def test_s_role_based_deny_allow_valid_signal_and_confirmation(self):
        self.assertEqual(self._assess(AccessBasis.ROLE_BASED, DENY).status,
                         DifferentialVerdictStatus.POTENTIAL)
        self.assertEqual(
            self._assess(AccessBasis.ROLE_BASED, DENY, marker=MARKER).status,
            DifferentialVerdictStatus.CONFIRMED)

    def test_unknown_never_confirms(self):
        self.assertEqual(
            self._assess(AccessBasis.UNKNOWN, DENY, marker=MARKER).status,
            DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE)


class TestSameObservationDifferentExpectation(unittest.TestCase):
    """§8 mandatory invariant."""

    def test_same_observation_different_expectation_different_verdict(self):
        base, var = _pair(variant_evidence=(f"body contains {MARKER}",))
        # Expectation 1: cross-principal access must be DENY
        v1 = assess_authorization_differential(
            PAIR, base, var, DeclaredRelationship(AccessBasis.OWNER, DENY),
            exposure_marker=MARKER)
        # Expectation 2: cross-principal access explicitly ALLOWED
        v2 = assess_authorization_differential(
            PAIR, base, var, DeclaredRelationship(AccessBasis.OWNER, ALLOW))
        # identical transport observation; different declared expectation
        self.assertEqual(v1.status, DifferentialVerdictStatus.CONFIRMED)
        self.assertEqual(v2.status, DifferentialVerdictStatus.NO_FINDING)
        self.assertNotEqual(v1.status, v2.status)


class TestFailClosedStatusRules(unittest.TestCase):
    """§16 U-V / §13 / §18: HTTP status alone never confirms."""

    def test_u_http_200_without_exposure_never_confirmed(self):
        base, var = _pair(variant_evidence=("GET https://x -> 200",))
        v = assess_authorization_differential(PAIR, base, var, OWNER_DENY)
        self.assertNotEqual(v.status, DifferentialVerdictStatus.CONFIRMED)
        # even with the marker absent entirely and 2xx everywhere
        self.assertEqual(v.status, DifferentialVerdictStatus.POTENTIAL)

    def test_v_403_baseline_200_variant_without_marker_potential_at_most(self):
        base = _side(DifferentialRole.BASELINE, TC_BASE, outcome=DENY,
                     evidence=("GET " + RESOURCE + " -> 403",),
                     principal=PRINCIPAL_A)
        var = _side(DifferentialRole.VARIANT, TC_VAR, outcome=ALLOW,
                    evidence=("GET " + RESOURCE + " -> 200",),
                    principal=PRINCIPAL_B)
        v = assess_authorization_differential(PAIR, base, var, OWNER_DENY)
        self.assertEqual(v.status, DifferentialVerdictStatus.POTENTIAL)
        self.assertNotEqual(v.status, DifferentialVerdictStatus.CONFIRMED)

    def test_identical_status_codes_alone_never_confirm(self):
        base, var = _pair(variant_evidence=("status 200 len 512",),
                          variant_outcome=ALLOW)
        v = assess_authorization_differential(PAIR, base, var, OWNER_DENY)
        self.assertNotEqual(v.status, DifferentialVerdictStatus.CONFIRMED)


class TestPairIntegrity(unittest.TestCase):
    def test_incomplete_pair_never_confirmed(self):
        # baseline carrying variant role → role integrity violation
        base = _side(DifferentialRole.VARIANT, TC_BASE, outcome=ALLOW,
                     principal=PRINCIPAL_A)
        var = _side(DifferentialRole.VARIANT, TC_VAR, outcome=ALLOW,
                    evidence=(MARKER,), principal=PRINCIPAL_B)
        v = assess_authorization_differential(PAIR, base, var, OWNER_DENY,
                                              exposure_marker=MARKER)
        self.assertEqual(v.status, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE)

    def test_wrong_pair_id_never_confirmed(self):
        base, var = _pair(variant_evidence=(MARKER,))
        v = assess_authorization_differential(
            PAIR, base,
            _side(DifferentialRole.VARIANT, TC_VAR,
                  pair="b" * 32, evidence=(MARKER,),
                  principal=PRINCIPAL_B),
            OWNER_DENY, exposure_marker=MARKER)
        self.assertEqual(v.status, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE)

    def test_wrong_program_never_confirmed(self):
        base, var = _pair()
        v = assess_authorization_differential(
            PAIR, base,
            _side(DifferentialRole.VARIANT, TC_VAR, program="program-9",
                  evidence=(MARKER,), principal=PRINCIPAL_B),
            OWNER_DENY, exposure_marker=MARKER)
        self.assertEqual(v.status, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE)

    def test_wrong_resource_never_confirmed(self):
        base, var = _pair()
        v = assess_authorization_differential(
            PAIR, base,
            _side(DifferentialRole.VARIANT, TC_VAR,
                  resource="https://example.com/api/other",
                  evidence=(MARKER,), principal=PRINCIPAL_B),
            OWNER_DENY, exposure_marker=MARKER)
        self.assertEqual(v.status, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE)

    def test_untrusted_operation_never_confirmed(self):
        base, var = _pair(operation="local_validation")
        v = assess_authorization_differential(PAIR, base, var, OWNER_DENY,
                                              exposure_marker=MARKER)
        self.assertEqual(v.status, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE)

    def test_malformed_provenance_operation_never_confirmed(self):
        base, var = _pair(operation="")
        v = assess_authorization_differential(PAIR, base, var, OWNER_DENY,
                                              exposure_marker=MARKER)
        self.assertEqual(v.status, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE)


class TestMarkerDeclarationAdversarial(unittest.TestCase):
    """§17: marker declaration fail-closed cases."""

    def test_empty_marker_rejected(self):
        with self.assertRaises(ExposureMarkerError):
            declare_exposure_marker(PAIR, DifferentialRole.VARIANT, "")

    def test_whitespace_only_marker_rejected(self):
        with self.assertRaises(ExposureMarkerError):
            declare_exposure_marker(PAIR, DifferentialRole.VARIANT, "   ")

    def test_untrimmed_marker_rejected(self):
        with self.assertRaises(ExposureMarkerError):
            declare_exposure_marker(PAIR, DifferentialRole.VARIANT, " MARKER ")

    def test_baseline_side_declaration_rejected(self):
        with self.assertRaises(ExposureMarkerError):
            declare_exposure_marker(PAIR, DifferentialRole.BASELINE, MARKER)

    def test_credential_like_marker_rejected(self):
        for bad in ("Authorization: Bearer abc", "Cookie: session=x",
                    "api_key=sk-123", "token=abc", "credential_ref: x",
                    "password=xyz"):
            with self.assertRaises(ExposureMarkerError):
                declare_exposure_marker(PAIR, DifferentialRole.VARIANT, bad)

    def test_url_like_marker_rejected(self):
        with self.assertRaises(ExposureMarkerError):
            declare_exposure_marker(PAIR, DifferentialRole.VARIANT,
                                    "https://evil.example/marker")

    def test_unknown_attachment_key_rejected(self):
        with self.assertRaises(ExposureMarkerError):
            declare_exposure_marker(
                PAIR, DifferentialRole.VARIANT, MARKER,
                existing_attachment={"differential_pair_id": PAIR,
                                     "target_url": "https://evil/"})

    def test_duplicate_marker_rejected(self):
        with self.assertRaises(ExposureMarkerError):
            declare_exposure_marker(
                PAIR, DifferentialRole.VARIANT, MARKER,
                existing_attachment={"differential_pair_id": PAIR,
                                     "exposure_marker": "OLD"})

    def test_missing_pair_id_in_attachment_rejected(self):
        with self.assertRaises(ExposureMarkerError):
            declare_exposure_marker(PAIR, DifferentialRole.VARIANT, MARKER,
                                    existing_attachment={})

    def test_valid_declaration_roundtrip(self):
        attachment = declare_exposure_marker(
            PAIR, DifferentialRole.VARIANT, MARKER,
            existing_attachment={"differential_pair_id": PAIR,
                                 "role": "variant"})
        self.assertEqual(attachment["exposure_marker"], MARKER)
        self.assertEqual(attachment["differential_pair_id"], PAIR)

    def test_marker_validation_wrong_side_never_matches(self):
        base_record = _side(DifferentialRole.BASELINE, TC_BASE,
                            evidence=(MARKER,))
        result = validate_exposure_marker(MARKER, PAIR, base_record)
        self.assertFalse(result.matched)

    def test_marker_validation_untrusted_operation_never_matches(self):
        var_record = _side(DifferentialRole.VARIANT, TC_VAR,
                           operation="local_validation", evidence=(MARKER,))
        result = validate_exposure_marker(MARKER, PAIR, var_record)
        self.assertFalse(result.matched)

    def test_marker_validation_credential_evidence_fails_closed(self):
        var_record = _side(DifferentialRole.VARIANT, TC_VAR,
                           evidence=(f"body {MARKER}", "Authorization: Bearer abc"))
        result = validate_exposure_marker(MARKER, PAIR, var_record)
        self.assertFalse(result.matched)

    def test_marker_substring_of_unrelated_content(self):
        # substring false-positive control: unrelated text that does NOT
        # contain the marker → no match
        var_record = _side(DifferentialRole.VARIANT, TC_VAR,
                           evidence=("unrelated body text",))
        result = validate_exposure_marker(MARKER, PAIR, var_record)
        self.assertFalse(result.matched)

    def test_marker_present_multiple_times_matches_once(self):
        var_record = _side(DifferentialRole.VARIANT, TC_VAR,
                           evidence=(f"{MARKER} header", f"footer {MARKER}"))
        result = validate_exposure_marker(MARKER, PAIR, var_record)
        self.assertTrue(result.matched)


class TestEngineIdorSupport(unittest.TestCase):
    """§10: additive IDOR branch in VulnerabilityAssessmentEngine."""

    def _engine(self):
        return VulnerabilityAssessmentEngine()

    def _idor_hypothesis(self):
        return VulnerabilityHypothesis(
            hypothesis_id="hyp-idor", program_id=PROGRAM,
            category=VulnerabilityCategory.IDOR,
            title="IDOR differential", description="d")

    def test_observation_line_supports(self):
        line = format_observation_line(PAIR, DENY, ALLOW, DifferentialRole.VARIANT)
        self.assertTrue(self._engine()._evidence_supports_hypothesis(
            line, self._idor_hypothesis(), [], "http_get_evidence_check"))

    def test_enforcement_line_does_not_support(self):
        line = format_observation_line(PAIR, DENY, DENY, DifferentialRole.VARIANT)
        self.assertFalse(self._engine()._evidence_supports_hypothesis(
            line, self._idor_hypothesis(), [], "http_get_evidence_check"))

    def test_bare_200_never_supports_idor(self):
        self.assertFalse(self._engine()._evidence_supports_hypothesis(
            "GET https://x -> 200", self._idor_hypothesis(), [],
            "http_get_evidence_check"))
        self.assertFalse(self._engine()._evidence_supports_hypothesis(
            "status 200; content-length 512", self._idor_hypothesis(), [],
            "http_get_evidence_check"))

    def test_baseline_role_line_does_not_support(self):
        line = format_observation_line(PAIR, DENY, ALLOW, DifferentialRole.BASELINE)
        self.assertFalse(self._engine()._evidence_supports_hypothesis(
            line, self._idor_hypothesis(), [], "http_get_evidence_check"))

    def test_unparsed_prefix_line_does_not_support(self):
        self.assertFalse(self._engine()._evidence_supports_hypothesis(
            OBSERVATION_LINE_PREFIX + "garbage", self._idor_hypothesis(), [],
            "http_get_evidence_check"))

    def test_observation_line_format_roundtrip(self):
        line = format_observation_line(PAIR, DENY, ALLOW, DifferentialRole.VARIANT)
        parsed = parse_observation_line(line)
        self.assertEqual(parsed["pair"], PAIR)
        self.assertEqual(parsed["expected"], "deny")
        self.assertEqual(parsed["observed"], "allow")
        self.assertEqual(parsed["role"], "variant")
        self.assertIsNone(parse_observation_line("GET https://x -> 200"))
        self.assertIsNone(parse_observation_line("random text"))


class TestCredentialAndSerializationSafety(unittest.TestCase):
    """§12/§14: human review + credential/serialization safety."""

    def test_requires_human_review_all_verdicts(self):
        base, var = _pair(variant_evidence=(f"body contains {MARKER}",))
        cases = [
            assess_authorization_differential(PAIR, base, var, OWNER_DENY),
            assess_authorization_differential(PAIR, base, var, OWNER_DENY,
                                              exposure_marker=MARKER),
            assess_authorization_differential(
                PAIR, base, var, DeclaredRelationship(AccessBasis.PUBLIC, ALLOW)),
            assess_authorization_differential(
                PAIR, base, var, DeclaredRelationship(AccessBasis.UNKNOWN, DENY)),
        ]
        for v in cases:
            self.assertTrue(v.requires_human_review)
            self.assertEqual(v.category, "idor")
            blob = v.to_safe_dict()
            self.assertNotIn("credential", str(blob.get("reason", "")).lower()
                             .replace("credential-shaped", ""))

    def test_no_credential_ref_in_verdict_or_marker(self):
        base, var = _pair(variant_evidence=(f"body contains {MARKER}",))
        v = assess_authorization_differential(PAIR, base, var, OWNER_DENY,
                                              exposure_marker=MARKER)
        blob = repr(v) + str(v.to_safe_dict())
        self.assertNotIn("credential_ref", blob)
        with self.assertRaises(ExposureMarkerError):
            declare_exposure_marker(PAIR, DifferentialRole.VARIANT,
                                    "credential_ref=xyz")


class TestAIAndNetworkBoundary(unittest.TestCase):
    """§15/§23: zero AI, zero network."""

    def test_no_ai_modules_imported(self):
        import agent.differential_assessment as mod
        public = [n for n in dir(mod) if not n.startswith("_")]
        for banned in ("LLMAnalyst", "StubAnalyst", "NvidiaBuildProvider",
                       "NemotronProvider", "AIOutputValidator"):
            self.assertNotIn(banned, public)

    def test_no_network_calls_in_assessment(self):
        def boom(*a, **k):
            raise AssertionError("NETWORK ATTEMPTED")
        base, var = _pair(variant_evidence=(f"body contains {MARKER}",))
        with mock.patch("socket.socket", boom), \
                mock.patch("socket.create_connection", boom), \
                mock.patch("socket.getaddrinfo", boom):
            v = assess_authorization_differential(PAIR, base, var, OWNER_DENY,
                                                  exposure_marker=MARKER)
            self.assertEqual(v.status, DifferentialVerdictStatus.CONFIRMED)


class TestExistingCategoryParity(unittest.TestCase):
    """§16 regression: existing category semantics unchanged."""

    def setUp(self):
        self.engine = VulnerabilityAssessmentEngine()

    def _hyp(self, category):
        return VulnerabilityHypothesis(
            hypothesis_id="hyp-x", program_id=PROGRAM, category=category,
            title="t", description="d")

    def test_missing_security_header_unchanged(self):
        self.assertTrue(self.engine._evidence_supports_hypothesis(
            "x-frame-options header missing", self._hyp(
                VulnerabilityCategory.MISSING_SECURITY_HEADER), [], None))

    def test_information_disclosure_false_positive_guard_unchanged(self):
        self.assertFalse(self.engine._evidence_supports_hypothesis(
            "discovered parameter: debug", self._hyp(
                VulnerabilityCategory.INFORMATION_DISCLOSURE), [], None))

    def test_sqli_support_unchanged(self):
        self.assertTrue(self.engine._evidence_supports_hypothesis(
            "sql syntax error near select", self._hyp(
                VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR), [], None))

    def test_cors_support_unchanged(self):
        self.assertTrue(self.engine._evidence_supports_hypothesis(
            "access-control-allow-origin *", self._hyp(
                VulnerabilityCategory.CORS_MISCONFIGURATION), [], None))

    def test_open_redirect_support_unchanged(self):
        self.assertTrue(self.engine._evidence_supports_hypothesis(
            "302 open redirect", self._hyp(
                VulnerabilityCategory.OPEN_REDIRECT), [], None))

    def test_confirmation_provenance_gates_unchanged(self):
        # CONFIRMED still requires confirmable category + trusted provenance:
        # an IDOR category with supporting evidence must NOT confirm through
        # the generic engine (default policy unchanged in 19.1)
        status, _ = self.engine._determine_assessment_status(
            self._hyp(VulnerabilityCategory.IDOR),
            supporting_tcs=[TC_VAR],
            contradicting_tcs=[],
            inconclusive_tcs=[],
            failed_tcs=[],
            supporting_evidence={format_observation_line(
                PAIR, DENY, ALLOW, DifferentialRole.VARIANT)},
            contradicting_evidence=set(),
            expected_patterns=[],
            missing_expected=set(),
            supporting_tc_categories={TC_VAR: "http_get_evidence_check"},
        )
        self.assertEqual(status, VulnerabilityAssessmentStatus.POTENTIAL)
        # and INFORMATION_DISCLOSURE still confirms with trusted provenance
        status2, _ = self.engine._determine_assessment_status(
            self._hyp(VulnerabilityCategory.INFORMATION_DISCLOSURE),
            supporting_tcs=[TC_VAR],
            contradicting_tcs=[],
            inconclusive_tcs=[],
            failed_tcs=[],
            supporting_evidence={"server version disclosed: nginx/1.4"},
            contradicting_evidence=set(),
            expected_patterns=[],
            missing_expected=set(),
            supporting_tc_categories={TC_VAR: "http_get_evidence_check"},
        )
        self.assertEqual(status2, VulnerabilityAssessmentStatus.CONFIRMED)


if __name__ == "__main__":
    unittest.main()
