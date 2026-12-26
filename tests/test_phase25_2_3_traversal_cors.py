"""Phase 25.2 + 25.3 — Path Traversal & CORS adversarial suites.

All offline. Injected transports/mocks only.
"""
from __future__ import annotations

import json
import unittest
from unittest import mock

from agent.controlled_execution import (
    ControlledOperationCategory, ControlledResearchRequest)
from ingestion.transport import PROVENANCE_TOKEN_FACTORY

from agent.authorized_test_input import (
    AuthorizedTestInput, AuthorizedTestInputError,
    AuthorizedTestInputRegistry, TestInputCategory)
from agent.path_traversal_profile import (
    PATH_TRAVERSAL_PROFILE, _analyze_traversal_response,
    _pt_assess_evidence_support, _pt_assess_evidence_contradiction,
)
from agent.cors_profile import (
    CORS_MISCONFIGURATION_PROFILE, _analyze_cors_response,
    _cors_assess_evidence_support, _cors_assess_evidence_contradiction,
)
from agent.vulnerability_hypothesis import (
    VulnerabilityCategory, VulnerabilityHypothesis)
from agent.vulnerability_profile import VulnerabilityProfileRegistry
from agent.trust_gate import DEFAULT_CONFIRMATION_TRUST_POLICY

PROGRAM = "p25b-program"
OPERATOR = "p25b-op"
AUTH_REF = "P25B-REF-001"

_TRAVERSAL_PAYLOAD = "../../etc/passwd"
_CORS_ORIGIN = "https://evil-origin.test"

_ETC_PASSWD_BODY = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "bin:x:1:1:bin:/bin:/usr/sbin/nologin\n"
    "daemon:x:2:2:daemon:/usr/sbin:/usr/sbin/nologin\n"
)


def _make_input(category, param, value, program=PROGRAM):
    return AuthorizedTestInput.create(
        category=category, parameter_name=param,
        authorized_value=value, program_id=program,
        authorized_by=OPERATOR, authorization_reference=AUTH_REF)


def _make_hyp(category_value):
    return VulnerabilityHypothesis(
        hypothesis_id="hyp-test", program_id=PROGRAM,
        category=VulnerabilityCategory(category_value),
        title="t", description="d")


def _make_insight(metadata):
    ins = mock.Mock()
    ins.extracted_metadata = metadata
    return ins


# ===========================================================================
# PHASE 25.2 — PATH TRAVERSAL
# ===========================================================================

class TestPTAuthorization(unittest.TestCase):
    def test_missing_input(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.PATH_TRAVERSAL,
            parameter_name="payload", value=_TRAVERSAL_PAYLOAD)
        self.assertFalse(ok)

    def test_wrong_category(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        reg.register(_make_input(TestInputCategory.SSRF, "payload",
                                 "http://evil.test/"))
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.PATH_TRAVERSAL,
            parameter_name="payload", value=_TRAVERSAL_PAYLOAD)
        self.assertFalse(ok)

    def test_cross_category_ssrf_to_traversal(self):
        """An SSRF-authorized input cannot be reused as traversal."""
        reg = AuthorizedTestInputRegistry(PROGRAM)
        reg.register(_make_input(TestInputCategory.SSRF, "payload",
                                 "http://internal.test/file"))
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.PATH_TRAVERSAL,
            parameter_name="payload", value="http://internal.test/file")
        self.assertFalse(ok)


class TestPTEvidence(unittest.TestCase):
    def test_etc_passwd_detected(self):
        obs = _analyze_traversal_response(_ETC_PASSWD_BODY, _TRAVERSAL_PAYLOAD)
        self.assertTrue(obs["traversal_detected"])
        self.assertEqual(obs["matched_pattern"], "etc_passwd")

    def test_win_ini_detected(self):
        body = "[fonts]\nTahoma=120\n[extensions]\n[ mci extensions]\n"
        obs = _analyze_traversal_response(body, "..\\..\\windows\\win.ini")
        self.assertTrue(obs["traversal_detected"])

    def test_reflection_not_traversal(self):
        obs = _analyze_traversal_response(
            f"Error: file {TEST_PAYLOAD_ERR if False else _TRAVERSAL_PAYLOAD} not found",
            _TRAVERSAL_PAYLOAD)
        self.assertFalse(obs["traversal_detected"])
        self.assertTrue(obs["is_reflection"])

    def test_assessment_potential(self):
        obs = _analyze_traversal_response(_ETC_PASSWD_BODY, _TRAVERSAL_PAYLOAD)
        insight = _make_insight(obs)
        hyp = _make_hyp("path_traversal")
        self.assertTrue(_pt_assess_evidence_support(insight, hyp))
        # CONTRADICTION when reflection
        obs_r = _analyze_traversal_response(
            f"Error: {_TRAVERSAL_PAYLOAD} not found", _TRAVERSAL_PAYLOAD)
        insight_r = _make_insight(obs_r)
        self.assertTrue(_pt_assess_evidence_contradiction(insight_r, hyp))

    def test_confirmation_ceiling(self):
        self.assertFalse(
            DEFAULT_CONFIRMATION_TRUST_POLICY.is_confirmable("path_traversal"))

    def test_profile_registered(self):
        p = VulnerabilityProfileRegistry.get("path_traversal_analysis")
        self.assertIsNotNone(p)

    def test_no_local_fs_access(self):
        src = open("agent/path_traversal_profile.py", encoding="utf-8").read()
        self.assertNotIn("open(", src)
        self.assertNotIn("os.path", src)
        self.assertNotIn("Path(", src)

    def test_zero_network(self):
        src = open("agent/path_traversal_profile.py", encoding="utf-8").read()
        self.assertNotIn("import requests", src)
        self.assertNotIn("import socket", src)

    def test_generic_error_not_traversal(self):
        obs = _analyze_traversal_response(
            "Error: file not found", _TRAVERSAL_PAYLOAD)
        self.assertFalse(obs["traversal_detected"])

    def test_http_200_no_evidence(self):
        obs = _analyze_traversal_response("<html><body>OK</body></html>",
                                          _TRAVERSAL_PAYLOAD)
        self.assertFalse(obs["traversal_detected"])


# ===========================================================================
# PHASE 25.3 — CORS
# ===========================================================================

class TestCORSAuthorization(unittest.TestCase):
    def test_missing_input(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.CORS_MISCONFIGURATION,
            parameter_name="origin", value=_CORS_ORIGIN)
        self.assertFalse(ok)

    def test_cross_category_ssrf_to_cors(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        reg.register(_make_input(TestInputCategory.SSRF, "origin",
                                 _CORS_ORIGIN))
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.CORS_MISCONFIGURATION,
            parameter_name="origin", value=_CORS_ORIGIN)
        self.assertFalse(ok)

    def test_cors_origin_valid(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        reg.register(_make_input(TestInputCategory.CORS_MISCONFIGURATION,
                                 "origin", _CORS_ORIGIN))
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.CORS_MISCONFIGURATION,
            parameter_name="origin", value=_CORS_ORIGIN)
        self.assertTrue(ok)


class TestCORSEvidenceModel(unittest.TestCase):
    def _analyze(self, acao="", acac="", origin=_CORS_ORIGIN):
        return _analyze_cors_response(
            "", _CORS_ORIGIN,
            response_headers={"Access-Control-Allow-Origin": acao,
                              "Access-Control-Allow-Credentials": acac},
            sent_origin=origin)

    def test_no_cors_policy(self):
        obs = self._analyze()
        self.assertEqual(obs["classification"], "no_cors_policy")
        self.assertFalse(obs["cors_misconfiguration_detected"])

    def test_wildcard_no_creds_not_vuln(self):
        obs = self._analyze(acao="*", acac="")
        self.assertEqual(obs["classification"], "wildcard_no_credentials")
        self.assertFalse(obs["cors_misconfiguration_detected"])

    def test_wildcard_with_creds_potential(self):
        obs = self._analyze(acao="*", acac="true")
        self.assertEqual(obs["classification"], "wildcard_with_credentials")
        self.assertTrue(obs["cors_misconfiguration_detected"])

    def test_reflected_origin_no_creds(self):
        obs = self._analyze(acao=_CORS_ORIGIN, acac="")
        self.assertEqual(obs["classification"], "reflected_origin_no_credentials")
        self.assertFalse(obs["cors_misconfiguration_detected"])

    def test_reflected_origin_with_creds(self):
        obs = self._analyze(acao=_CORS_ORIGIN, acac="true")
        self.assertEqual(obs["classification"], "reflected_origin_with_credentials")
        self.assertTrue(obs["cors_misconfiguration_detected"])

    def test_null_origin_with_creds(self):
        obs = self._analyze(acao="null", acac="true")
        self.assertEqual(obs["classification"], "null_origin_with_credentials")
        self.assertTrue(obs["cors_misconfiguration_detected"])

    def test_properly_restricted(self):
        obs = self._analyze(acao="https://trusted.test", acac="true")
        self.assertEqual(obs["classification"], "properly_restricted")
        self.assertFalse(obs["cors_misconfiguration_detected"])

    def test_acao_mismatch_not_vuln(self):
        obs = self._analyze(acao="https://different.test", acac="")
        self.assertEqual(obs["classification"], "properly_restricted")
        self.assertFalse(obs["cors_misconfiguration_detected"])

    def test_assessment_support(self):
        obs = self._analyze(acao=_CORS_ORIGIN, acac="true")
        insight = _make_insight(obs)
        hyp = _make_hyp("cors_misconfiguration")
        self.assertTrue(_cors_assess_evidence_support(insight, hyp))

    def test_assessment_contradiction(self):
        obs = self._analyze()  # no CORS
        insight = _make_insight(obs)
        hyp = _make_hyp("cors_misconfiguration")
        self.assertTrue(_cors_assess_evidence_contradiction(insight, hyp))

    def test_confirmation_ceiling(self):
        self.assertFalse(
            DEFAULT_CONFIRMATION_TRUST_POLICY.is_confirmable(
                "cors_misconfiguration"))

    def test_profile_registered(self):
        p = VulnerabilityProfileRegistry.get("cors_analysis")
        self.assertIsNotNone(p)

    def test_zero_network(self):
        src = open("agent/cors_profile.py", encoding="utf-8").read()
        self.assertNotIn("import requests", src)
        self.assertNotIn("import socket", src)

    def test_safe_headers_include_acac(self):
        from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
        adapter = HttpGetEvidenceAdapter()
        self.assertIn("Access-Control-Allow-Credentials",
                      adapter.safe_headers)
        self.assertIn("Access-Control-Allow-Origin", adapter.safe_headers)

    def test_origin_header_default_off(self):
        """Origin header is NOT sent when cors_origin is absent."""
        from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
        from scope_validator import ScopeValidator
        sv = ScopeValidator()
        sv.load_scope_from_dict(PROGRAM, {
            "program_id": PROGRAM,
            "in_scope": [{"value": HOST, "asset_type": "domain"}],
        })
        adapter = HttpGetEvidenceAdapter(scope_validator=sv)
        from agent.research_planning import EvidenceReference, EvidenceType
        ref = EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT,
            source_field="url", source_value=f"https://{HOST}/api",
            program_id=PROGRAM)
        from agent.controlled_execution import ControlledResearchRequest
        from ingestion.transport import ProvenanceClassification, PROVENANCE_TOKEN_FACTORY
        prov = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test")
        req = ControlledResearchRequest(
            request_id="test-cors-off", bounded_plan_id="bp",
            program_id=PROGRAM, decision=type("D", (), {"value": "approved"})(),
            reviewer="t", decision_rationale="d",
            authorization_decision=type("A", (), {"value": "authorized"})(),
            authorization_rationale="a",
            title="t", description="d", category="c", priority="p", rationale="r",
            evidence_references=[ref],
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_parameters={"test_profile": "cors_analysis"},
            provenance_token=prov,
        )
        import requests as rq
        with mock.patch("agent.http_get_evidence_adapter.requests") as m:
            mock_resp = mock.Mock()
            mock_resp.status_code = 200
            mock_resp.headers = {"Access-Control-Allow-Origin": "*",
                                 "Content-Length": "10"}
            mock_resp.iter_content.return_value = iter([b"<html>ok</html>"])
            m.get.return_value = mock_resp
            m.exceptions.Timeout = rq.exceptions.Timeout
            m.exceptions.RequestException = rq.exceptions.RequestException
            result, _ = adapter.collect_evidence(req)
            # Origin is absent; ordinary transparent request metadata remains.
            args, kwargs = m.get.call_args
            self.assertEqual(kwargs.get("headers"),
                             HttpGetEvidenceAdapter.DEFAULT_REQUEST_HEADERS)


HOST = "p25-cors.test"


class TestCORSHeaderInjection(unittest.TestCase):
    def test_cors_origin_sent_when_present(self):
        from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
        from scope_validator import ScopeValidator
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledResearchRequest
        from ingestion.transport import PROVENANCE_TOKEN_FACTORY
        sv = ScopeValidator()
        sv.load_scope_from_dict(PROGRAM, {
            "program_id": PROGRAM,
            "in_scope": [{"value": HOST, "asset_type": "domain"}],
        })
        adapter = HttpGetEvidenceAdapter(scope_validator=sv)
        ref = EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT,
            source_field="url", source_value=f"https://{HOST}/api",
            program_id=PROGRAM)
        prov = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "t")
        req = ControlledResearchRequest(
            request_id="test-cors-on", bounded_plan_id="bp",
            program_id=PROGRAM, decision=type("D", (), {"value": "approved"})(),
            reviewer="t", decision_rationale="d",
            authorization_decision=type("A", (), {"value": "authorized"})(),
            authorization_rationale="a",
            title="t", description="d", category="c", priority="p", rationale="r",
            evidence_references=[ref],
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_parameters={"test_profile": "cors_analysis",
                             "cors_origin": "https://evil-origin.test"},
            provenance_token=prov,
        )
        import requests as rq
        with mock.patch("agent.http_get_evidence_adapter.requests") as m:
            mock_resp = mock.Mock()
            mock_resp.status_code = 200
            mock_resp.headers = {"Access-Control-Allow-Origin": "https://evil-origin.test",
                                 "Access-Control-Allow-Credentials": "true",
                                 "Content-Length": "10"}
            mock_resp.iter_content.return_value = iter([b"<html>cors</html>"])
            m.get.return_value = mock_resp
            m.exceptions.Timeout = rq.exceptions.Timeout
            m.exceptions.RequestException = rq.exceptions.RequestException
            result, _ = adapter.collect_evidence(req)
            args, kwargs = m.get.call_args
            expected = dict(HttpGetEvidenceAdapter.DEFAULT_REQUEST_HEADERS)
            expected["Origin"] = "https://evil-origin.test"
            self.assertEqual(kwargs.get("headers"), expected)
