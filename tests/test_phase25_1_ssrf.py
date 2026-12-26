"""Phase 25.1 — SSRF Response-Based Analysis: adversarial suite.

Covers mission §13 (authorization, value grammar, execution, evidence,
false-positive, AI boundary). All offline. No real network.
"""

from __future__ import annotations

import json
import unittest
from unittest import mock

from agent.authorized_test_input import (
    AuthorizedTestInput,
    AuthorizedTestInputError,
    AuthorizedTestInputRegistry,
    TestInputCategory,
)
from agent.ssrf_profile import (
    SSRF_RESPONSE_PROFILE,
    _analyze_ssrf_response,
    _ssrf_assess_evidence_support,
    _ssrf_assess_evidence_contradiction,
    _ssrf_validate_test_case,
    _ssrf_check_parameter_relevance,
)
from agent.vulnerability_hypothesis import VulnerabilityCategory, VulnerabilityHypothesis
from agent.vulnerability_profile import VulnerabilityProfileRegistry
from agent.evidence_intelligence import EvidenceInsight
from agent.trust_gate import DEFAULT_CONFIRMATION_TRUST_POLICY

HOST = 'head-target.test'
EVIL = 'evil.test'
ENDPOINT = f'https://{HOST}/api/status'
PROGRAM = 'p24-head-program'

PROGRAM = "p25-ssrf-program"
OPERATOR = "p25-operator"
AUTH_REF = "P25-SSRF-AUTH-001"
INDICATOR = "http://169.254.169.254/latest/meta-data/"

# High-specificity evidence bodies
_AWS_IMDS_BODY = (
    'ami-id: ami-0123456789abcdef0\n'
    'instance-id: i-0abc123def456789\n'
    'instance-type: t2.micro\n'
    'local-ipv4: 172.31.16.139\n'
    'availability-zone: us-east-1a\n'
    'reservation-id: r-0123456789abcdef0\n'
)
_AWS_CREDS_BODY = json.dumps({
    "AccessKeyId": "ASIA-test", "SecretAccessKey": "secret",
    "Token": "tok", "Expiration": "2026-09-06T00:00:00Z",
    "Type": "AWS-HMAC"})
_GCP_BODY = (
    'computeMetadata/v1/instance/service-accounts/default/token\n'
    'computeMetadata/v1/project/project-id: my-project\n'
    'computeMetadata/v1/instance/machine-type: n1-standard-1\n'
)
_NORMAL_BODY = "<html><head><title>Welcome</title></head><body>Our products</body></html>"
_REFLECTION_BODY = (
    f"Error: unable to fetch {INDICATOR} - connection refused. "
    f"The URL {INDICATOR} is not accessible."
)
_DOC_BODY = (
    "<html><body><h1>AWS Documentation</h1>"
    "<p>The ami-id is a unique identifier. The instance-id identifies your instance.</p>"
    "</body></html>"
)


def _make(category=TestInputCategory.SSRF, param="target_url",
          value=INDICATOR, program=PROGRAM, by=OPERATOR, ref=AUTH_REF):
    """Create an AuthorizedTestInput with category-appropriate defaults."""
    # Provide category-appropriate default values when the caller doesn't
    # explicitly supply a value
    if value == INDICATOR and category is TestInputCategory.PATH_TRAVERSAL:
        value = "../../etc/passwd"
    elif value == INDICATOR and category is TestInputCategory.CORS_MISCONFIGURATION:
        value = "https://evil-origin.test"
    return AuthorizedTestInput.create(
        category=category, parameter_name=param,
        authorized_value=value, program_id=program,
        authorized_by=by, authorization_reference=ref)


def _make_registry(inputs=None, program=PROGRAM):
    reg = AuthorizedTestInputRegistry(program)
    for inp in (inputs or []):
        reg.register(inp)
    return reg


def _make_hypothesis():
    return VulnerabilityHypothesis(
        hypothesis_id="hyp-ssrf-1", program_id=PROGRAM,
        category=VulnerabilityCategory.SERVER_SIDE_REQUEST_FORGERY,
        title="SSRF test", description="d")


def _make_insight(metadata):
    ins = mock.Mock(spec=EvidenceInsight)
    ins.extracted_metadata = metadata
    return ins


# ===========================================================================
# AUTHORIZATION (§13 items 1–10)
# ===========================================================================

class TestSSRFAuthorization(unittest.TestCase):
    def test_01_missing_input(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.SSRF, parameter_name="target_url",
            value=INDICATOR)
        self.assertFalse(ok)

    def test_02_wrong_category(self):
        reg = _make_registry([_make(category=TestInputCategory.PATH_TRAVERSAL)])
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.SSRF, parameter_name="target_url",
            value=INDICATOR)
        self.assertFalse(ok)

    def test_03_wrong_parameter(self):
        reg = _make_registry([_make(param="different_param")])
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.SSRF, parameter_name="target_url",
            value=INDICATOR)
        self.assertFalse(ok)

    def test_04_wrong_program(self):
        reg = _make_registry(program="other-program")
        inp = _make(program=PROGRAM)
        with self.assertRaises(AuthorizedTestInputError):
            reg.register(inp)

    def test_05_mutated_indicator(self):
        reg = _make_registry([_make(value="http://safe.test/")])
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.SSRF, parameter_name="target_url",
            value=INDICATOR)
        self.assertFalse(ok)

    def test_06_forged_dict(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        fake = {"category": "ssrf", "parameter_name": "target_url",
                "authorized_value": INDICATOR, "program_id": PROGRAM}
        with self.assertRaises((AuthorizedTestInputError, AttributeError, TypeError)):
            reg.register(fake)

    def test_07_unregistered_input(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        inp = _make()  # created but NOT registered
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.SSRF, parameter_name="target_url",
            value=INDICATOR)
        self.assertFalse(ok)

    def test_08_duplicate_registration(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        inp = _make()
        reg.register(inp)
        with self.assertRaises(AuthorizedTestInputError):
            reg.register(_make())

    def test_09_missing_authorization_metadata(self):
        with self.assertRaises(AuthorizedTestInputError):
            AuthorizedTestInput.create(
                category=TestInputCategory.SSRF, parameter_name="target_url",
                authorized_value=INDICATOR, program_id=PROGRAM,
                authorized_by="", authorization_reference=AUTH_REF)

    def test_10_invalid_authorization_reference(self):
        with self.assertRaises(AuthorizedTestInputError):
            AuthorizedTestInput.create(
                category=TestInputCategory.SSRF, parameter_name="target_url",
                authorized_value=INDICATOR, program_id=PROGRAM,
                authorized_by=OPERATOR, authorization_reference="")


# ===========================================================================
# VALUE GRAMMAR (§13 items 11–18)
# ===========================================================================

class TestSSRFValueGrammar(unittest.TestCase):
    def test_11_file_scheme_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(value="file:///etc/passwd")

    def test_12_gopher_scheme_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(value="gopher://internal:70/")

    def test_13_ftp_scheme_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(value="ftp://internal/")

    def test_14_dict_scheme_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(value="dict://internal:11211/")

    def test_15_userinfo_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(value="http://admin:pass@internal.test/")

    def test_16_malformed_url_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(value="not a url at all")

    def test_17_empty_url_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(value="")

    def test_18_unsupported_scheme_rejected(self):
        for scheme in ("data:", "blob:", "ws:", "view-source:"):
            with self.assertRaises(AuthorizedTestInputError):
                _make(value=f"{scheme}//x/")


# ===========================================================================
# EXECUTION BOUNDARIES (§13 items 19–27)
# ===========================================================================

class TestSSRFExecutionBoundaries(unittest.TestCase):
    def test_19_out_of_scope_target(self):
        """The adapter connects only to the in-scope target, not the indicator."""
        # This is enforced by the existing GET adapter's scope validation
        # (already proven by test_v64_http_get_evidence.py).
        # Here we verify the SSRF indicator is a parameter VALUE, not the
        # adapter's connection destination.
        src = open("agent/http_get_evidence_adapter.py", encoding="utf-8").read()
        # the GET adapter connects to the URL from evidence_references
        # the SSRF indicator is in test_parameters["parameter_binding"]["test_value"]
        self.assertIn("evidence_references", src)
        self.assertIn("parameter_binding", src)
        # the adapter does NOT use the indicator as a connection target
        self.assertNotIn("test_value", src.split("requests.get")[1].split(")")[0]
                         if "requests.get" in src else "")

    def test_20_scope_revalidation_present(self):
        src = open("agent/http_get_evidence_adapter.py", encoding="utf-8").read()
        self.assertIn("scope_validator.validate", src)

    def test_21_profile_validates_authorized_input_id(self):
        """The SSRF profile validates that authorized_test_input_id is present."""
        from agent.security_test_case import TestCaseValidationStatus
        # build a mock test case WITHOUT authorized_test_input_id
        tc = mock.Mock()
        tc.test_parameters = {
            "test_profile": "ssrf_response_analysis",
            "parameter_binding": {"parameter_name": "target_url",
                                  "test_value": INDICATOR},
            # NO authorized_test_input_id
        }
        hyp = _make_hypothesis()
        result = _ssrf_validate_test_case(tc, hyp)
        self.assertEqual(result, TestCaseValidationStatus.INVALID_MISSING_PARAMETERS)

    def test_22_profile_accepts_valid_input_id(self):
        from agent.security_test_case import TestCaseValidationStatus
        inp = _make()
        tc = mock.Mock()
        tc.test_parameters = {
            "test_profile": "ssrf_response_analysis",
            "parameter_binding": {"parameter_name": "target_url",
                                  "test_value": INDICATOR},
            "authorized_test_input_id": inp.input_id,
        }
        hyp = _make_hypothesis()
        result = _ssrf_validate_test_case(tc, hyp)
        self.assertEqual(result, TestCaseValidationStatus.VALID)

    def test_23_indicator_not_connection_target(self):
        """The SSRF indicator URL is a parameter value, NOT the adapter's
        connection destination. Structural proof from source."""
        src = open("agent/http_get_evidence_adapter.py", encoding="utf-8").read()
        # the adapter connects to `url` (from evidence_references)
        # NOT to `test_value` (the SSRF indicator)
        self.assertIn("url = self._extract_url(request)", src)
        self.assertNotIn("requests.get(test_value", src)

    def test_24_redirects_disabled(self):
        src = open("agent/http_get_evidence_adapter.py", encoding="utf-8").read()
        self.assertIn("allow_redirects=False", src)

    def test_25_network_guard_pattern(self):
        """The GET adapter has scope validation + rate limiter (defense-in-depth)."""
        src = open("agent/http_get_evidence_adapter.py", encoding="utf-8").read()
        self.assertIn("scope_validator.validate", src)
        self.assertIn("rate_limiter.try_acquire", src)

    def test_26_rate_limiter_active(self):
        from agent.http_get_evidence_adapter import PerDomainRateLimiter
        limiter = PerDomainRateLimiter()
        allowed, _ = limiter.try_acquire(HOST)
        self.assertTrue(allowed)  # first request allowed

    def test_27_request_accounting_active(self):
        """The existing PerDomainRateLimiter tracks requests."""
        from agent.http_get_evidence_adapter import PerDomainRateLimiter
        limiter = PerDomainRateLimiter()
        results = [limiter.try_acquire(HOST)[0] for _ in range(15)]
        self.assertEqual(results[:4], [True] * 4)
        self.assertTrue(all(not r for r in results[4:]))


# ===========================================================================
# EVIDENCE + FALSE-POSITIVE (§13 items 28–39, §12)
# ===========================================================================

class TestSSRFEvidenceModel(unittest.TestCase):
    def _analyze(self, body):
        return _analyze_ssrf_response(body, INDICATOR)

    def test_28_url_reflection_only_not_ssrf(self):
        obs = self._analyze(f"Error fetching {INDICATOR}")
        self.assertFalse(obs["ssrf_detected"])
        self.assertTrue(obs["is_reflection"])

    def test_29_generic_ip_only_not_ssrf(self):
        obs = self._analyze("Server at 169.254.169.254 responded")
        self.assertFalse(obs["ssrf_detected"])

    def test_30_http_200_no_ssrf_evidence(self):
        obs = self._analyze("<html><body><h1>Welcome</h1></body></html>")
        self.assertFalse(obs["ssrf_detected"])

    def test_31_http_500_no_ssrf_evidence(self):
        obs = self._analyze("Internal Server Error")
        self.assertFalse(obs["ssrf_detected"])

    def test_32_generic_timeout_not_ssrf(self):
        obs = self._analyze("Request timed out after 30 seconds")
        self.assertFalse(obs["ssrf_detected"])

    def test_33_generic_error_not_ssrf(self):
        obs = self._analyze("An error occurred while processing your request")
        self.assertFalse(obs["ssrf_detected"])

    def test_34_static_page_with_metadata_strings_not_ssrf(self):
        obs = self._analyze(_DOC_BODY)
        self.assertFalse(obs["ssrf_detected"])

    def test_35_aws_imds_evidence_detected(self):
        obs = self._analyze(_AWS_IMDS_BODY)
        self.assertTrue(obs["ssrf_detected"])
        self.assertEqual(obs["matched_pattern"], "aws_imds_metadata")
        self.assertGreaterEqual(len(obs["matched_tokens"]), 2)

    def test_35b_aws_credentials_evidence_detected(self):
        obs = self._analyze(_AWS_CREDS_BODY)
        self.assertTrue(obs["ssrf_detected"])
        self.assertEqual(obs["matched_pattern"], "aws_imds_credentials")

    def test_35c_gcp_evidence_detected(self):
        obs = self._analyze(_GCP_BODY)
        self.assertTrue(obs["ssrf_detected"])

    def test_36_baseline_comparison(self):
        """Normal response vs SSRF response: only SSRF response triggers."""
        normal = self._analyze(_NORMAL_BODY)
        ssrf = self._analyze(_AWS_IMDS_BODY)
        self.assertFalse(normal["ssrf_detected"])
        self.assertTrue(ssrf["ssrf_detected"])

    def test_37_ambiguous_response_needs_more_evidence(self):
        """Single metadata token (not 2+) is insufficient."""
        body = "The ami-id is used for instance identification."
        obs = self._analyze(body)
        self.assertFalse(obs["ssrf_detected"])

    def test_38_strong_evidence_potential_max(self):
        """Strong evidence → POTENTIAL via assess_evidence_support."""
        obs = _analyze_ssrf_response(_AWS_IMDS_BODY, INDICATOR)
        insight = _make_insight(obs)
        hyp = _make_hypothesis()
        self.assertTrue(_ssrf_assess_evidence_support(insight, hyp))

    def test_39_confirmation_ceiling_enforced(self):
        """SSRF is NOT in the confirmable categories."""
        from agent.trust_gate import DEFAULT_CONFIRMATION_TRUST_POLICY
        self.assertFalse(
            DEFAULT_CONFIRMATION_TRUST_POLICY.is_confirmable(
                "server_side_request_forgery"))


class TestSSRFFalsePositives(unittest.TestCase):
    """§12: explicit false-positive defense."""

    def _assert_not_ssrf(self, body):
        obs = _analyze_ssrf_response(body, INDICATOR)
        self.assertFalse(obs["ssrf_detected"],
                         f"FALSE POSITIVE: {body[:80]} → {obs}")

    def test_url_param_normal_response(self):
        self._assert_not_ssrf("<html><body>Search results for query</body></html>")

    def test_url_reflected_in_html(self):
        self._assert_not_ssrf(f'<a href="{INDICATOR}">click here</a>')

    def test_url_reflected_in_json(self):
        self._assert_not_ssrf(json.dumps({"fetched_url": INDICATOR, "status": 200}))

    def test_generic_internal_ip(self):
        self._assert_not_ssrf("Connected to 10.0.0.1:8080")

    def test_generic_metadata_keyword(self):
        self._assert_not_ssrf("metadata: {key: value}")

    def test_generic_timeout_error(self):
        self._assert_not_ssrf("Gateway timeout: 504")

    def test_http_200_no_ssrf_evidence(self):
        self._assert_not_ssrf("<html><body><h1>OK</h1></body></html>")

    def test_http_500_no_ssrf_evidence(self):
        self._assert_not_ssrf("500 Internal Server Error")

    def test_redirect_like_content(self):
        self._assert_not_ssrf('<meta http-equiv="refresh" content="0;url=/home">')

    def test_documentation_with_cloud_metadata(self):
        self._assert_not_ssrf(_DOC_BODY)

    def test_static_page_with_internal_urls(self):
        self._assert_not_ssrf(
            '<html><body>Internal URLs: http://localhost:8080, '
            'http://192.168.1.1/admin</body></html>')


# ===========================================================================
# AI BOUNDARY (§13 items 40–43)
# ===========================================================================

class TestSSRFAIBoundary(unittest.TestCase):
    def test_40_ai_cannot_bypass_authorized_input(self):
        """An AI-generated value that doesn't match a registered input
        is rejected by the registry."""
        reg = AuthorizedTestInputRegistry(PROGRAM)
        reg.register(_make(value=INDICATOR))
        # AI-generated different URL
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.SSRF, parameter_name="target_url",
            value="http://ai-generated.test/steal-data")
        self.assertFalse(ok)

    def test_41_ai_ssrf_destination_not_auto_authorized(self):
        """AI cannot create an AuthorizedTestInput — only the human can."""
        # structural proof: the create() factory requires authorized_by
        # and authorization_reference (human-provided fields)
        with self.assertRaises(AuthorizedTestInputError):
            AuthorizedTestInput.create(
                category=TestInputCategory.SSRF, parameter_name="target_url",
                authorized_value=INDICATOR, program_id=PROGRAM,
                authorized_by="", authorization_reference="")

    def test_42_ai_parameter_value_cannot_bypass_registry(self):
        """An AI-generated parameter value that is not registered is
        rejected by the registry's verify function."""
        reg = AuthorizedTestInputRegistry(PROGRAM)  # empty
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.SSRF, parameter_name="target_url",
            value="http://ai-chosen.test/")
        self.assertFalse(ok)

    def test_43_ai_cannot_introduce_arbitrary_schemes(self):
        """The AuthorizedTestInput validation rejects non-http/https schemes
        regardless of who attempts to create them."""
        for scheme in ("file://", "gopher://", "dict://", "ftp://"):
            with self.assertRaises(AuthorizedTestInputError):
                AuthorizedTestInput.create(
                    category=TestInputCategory.SSRF,
                    parameter_name="target_url",
                    authorized_value=f"{scheme}//internal/",
                    program_id=PROGRAM, authorized_by=OPERATOR,
                    authorization_reference=AUTH_REF)


# ===========================================================================
# INTEGRATION (profile registration + assessment)
# ===========================================================================

class TestSSRFProfileIntegration(unittest.TestCase):
    def test_profile_registered(self):
        p = VulnerabilityProfileRegistry.get("ssrf_response_analysis")
        self.assertIsNotNone(p)
        self.assertEqual(p.profile_id, "ssrf_response_analysis")

    def test_source7_count_unchanged(self):
        """Source enum count is 7 (unchanged by Phase 25.1)."""
        from agent.parameter_artifact import ParameterDiscoverySource
        self.assertEqual(len(ParameterDiscoverySource), 7)

    def test_operation_category_unchanged(self):
        """The SSRF profile uses the existing HTTP_GET_EVIDENCE_CHECK."""
        self.assertEqual(
            SSRF_RESPONSE_PROFILE.supported_operation_categories,
            frozenset({__import__(
                "agent.controlled_execution",
                fromlist=["ControlledOperationCategory"]
            ).ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK}))

    def test_confirmation_ceiling(self):
        """SSRF is NOT confirmable."""
        self.assertFalse(
            DEFAULT_CONFIRMATION_TRUST_POLICY.is_confirmable(
                "server_side_request_forgery"))

    def test_parameter_relevance(self):
        self.assertTrue(_ssrf_check_parameter_relevance(
            "target_url", "server_side_request_forgery"))
        self.assertFalse(_ssrf_check_parameter_relevance(
            "username", "server_side_request_forgery"))

    def test_contradiction_on_reflection(self):
        """Reflection-only evidence CONTRADICTS SSRF."""
        obs = _analyze_ssrf_response(
            f"Cannot fetch {INDICATOR}", INDICATOR)
        insight = _make_insight(obs)
        hyp = _make_hypothesis()
        self.assertTrue(_ssrf_assess_evidence_contradiction(insight, hyp))



if __name__ == "__main__":
    unittest.main()
