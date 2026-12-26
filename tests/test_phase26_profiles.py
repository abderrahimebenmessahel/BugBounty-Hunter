"""Phase 26 — Excessive Data Exposure & JWT/Session structural analysis suites.

All offline. Mocked transports/mocks only. POTENTIAL ceiling enforced.

26.1  EDE evidence model: high-specificity field-name + value-shape
      correlation; field names alone insufficient.
26.2  JWT structural analysis only: OBSERVED TOKEN ≠ CREDENTIAL CAPABILITY
      ≠ AUTHORIZED TEST INPUT ≠ EXECUTION AUTHORIZATION.
26.3  Explainable prioritization: deterministic reasons, unchanged scores.
26.4  Cross-category adversarial: category isolation, ceiling, parse
      roundtrips, adapter integration, insight path.
"""
from __future__ import annotations

import base64
import json
import time
import unittest
from unittest import mock
from types import SimpleNamespace

from ingestion.transport import PROVENANCE_TOKEN_FACTORY

from agent.excessive_data_exposure_profile import (
    EXCESSIVE_DATA_EXPOSURE_PROFILE, _analyze_excessive_data_exposure,
    _ede_assess_evidence_support, _ede_assess_evidence_contradiction,
)
from agent.jwt_session_profile import (
    JWT_SESSION_ANALYSIS_PROFILE, _analyze_jwt_structure,
    _jwt_assess_evidence_support, _jwt_assess_evidence_contradiction,
)
from agent.vulnerability_hypothesis import (
    VulnerabilityCategory, VulnerabilityHypothesis)
from agent.vulnerability_profile import VulnerabilityProfileRegistry
# Explicit profile imports: registration happens on module import; importing
# here makes registry-count assertions deterministic regardless of test order.
from agent import xss_reflection_profile  # noqa: F401
from agent import sqli_error_based_profile  # noqa: F401
from agent import ssrf_profile  # noqa: F401
from agent import path_traversal_profile  # noqa: F401
from agent import cors_profile  # noqa: F401
from agent.vulnerability_intelligence import VulnerabilityCategory as VC2
from agent.trust_gate import DEFAULT_CONFIRMATION_TRUST_POLICY
from agent.evidence_intelligence import (
    create_evidence_insight, _extract_profile_from_evidence)
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.controlled_execution import (
    ControlledOperationCategory, ControlledResearchRequest)
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
from agent.research_planning import EvidenceReference, EvidenceType
from agent.approval_gate import AuthorizationDecision, DecisionType
from agent.discovery.confidence_scorer import (
    ConfidenceScorer, ConfidenceBreakdown)
from agent.discovery.prioritizer import (
    CandidatePrioritizer, PrioritizationBreakdown)
from agent.discovery.normalizer import NormalizedParameter
from agent.discovery.deduplicator import DeduplicatedParameter
from agent.parameter_artifact import ParameterLocation, ParameterDiscoverySource

PROGRAM = "p26-program"
OPERATOR = "p26-op"

_BCRYPT = "$2b$12$" + "a" * 53
_MD5_LIKE = "a" * 32
_SECRET = "sk_live_abcdef1234567890abcd"


def _b64(d) -> str:
    return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")


def _make_jwt(header, payload, sig="sig") -> str:
    return f"{_b64(header)}.{_b64(payload)}.{sig}"


def _make_hyp(category: VulnerabilityCategory) -> VulnerabilityHypothesis:
    return VulnerabilityHypothesis(
        hypothesis_id="hyp-p26", program_id=PROGRAM,
        category=category, title="t", description="d")


def _make_insight(metadata):
    ins = mock.Mock()
    ins.extracted_metadata = metadata
    return ins


def _make_controlled_request(url: str, test_parameters: dict) -> ControlledResearchRequest:
    token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", f"p26-{url}")
    return ControlledResearchRequest(
        request_id="req-p26-1",
        bounded_plan_id="plan-p26",
        program_id=PROGRAM,
        decision=DecisionType.APPROVED,
        reviewer=OPERATOR,
        decision_rationale="offline test",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="offline test",
        title="P26 test",
        description="P26 test",
        category="info_disclosure",
        priority="medium",
        rationale="offline test",
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url", source_value=url, program_id=PROGRAM)
        ],
        authorized_scope_summary=url,
        applicable_restrictions=[],
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="offline test",
        provenance_token=token,
        test_parameters=test_parameters,
    )


def _mock_get_response(status_code=200, headers=None, body=""):
    resp = mock.Mock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.text = body
    resp.content = body.encode("utf-8", errors="replace")
    resp.iter_content = lambda chunk_size=8192: iter(
        [body.encode("utf-8", errors="replace")])
    resp.close = lambda: None
    return resp


# ===========================================================================
# 26.1 — EDE ANALYZER
# ===========================================================================

class TestEDEAnalyzer(unittest.TestCase):
    def test_password_hash_bcrypt_detected(self):
        obs = _analyze_excessive_data_exposure(
            '{"user": "x", "password_hash": "%s"}' % _BCRYPT)
        self.assertTrue(obs["exposure_detected"])
        self.assertEqual(obs["matched_patterns"][0]["pattern_label"],
                         "password_hash_field")
        self.assertEqual(obs["matched_patterns"][0]["severity"], "high")

    def test_password_hash_md5_detected(self):
        obs = _analyze_excessive_data_exposure(
            '{"passwd_hash": "%s"}' % _MD5_LIKE)
        self.assertTrue(obs["exposure_detected"])

    def test_api_secret_detected(self):
        obs = _analyze_excessive_data_exposure(
            '{"client_secret": "%s"}' % _SECRET)
        self.assertTrue(obs["exposure_detected"])
        self.assertEqual(obs["matched_patterns"][0]["pattern_label"],
                         "api_secret_field")

    def test_session_token_detected(self):
        obs = _analyze_excessive_data_exposure(
            '{"access_token": "synthetic_fixture_tok_abcdefghijklmnopqrstuvwxyz123456"}')
        self.assertTrue(obs["exposure_detected"])

    def test_internal_id_detected(self):
        obs = _analyze_excessive_data_exposure(
            '{"internal_id": "a1b2c3d4e5f67890"}')
        self.assertTrue(obs["exposure_detected"])
        self.assertEqual(obs["matched_patterns"][0]["severity"], "medium")

    def test_security_metadata_detected(self):
        obs = _analyze_excessive_data_exposure(
            '{"password_policy": {"min_len": 12, "require_sym": true}}')
        self.assertTrue(obs["exposure_detected"])

    def test_jwt_in_response_detected(self):
        tok = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "u"})
        obs = _analyze_excessive_data_exposure('{"access_token": "%s"}' % tok)
        self.assertTrue(obs["exposure_detected"])
        self.assertEqual(obs["matched_patterns"][0]["pattern_label"],
                         "jwt_in_response")

    def test_multi_pattern_single_pass(self):
        body = ('{"password_hash": "%s", "access_token": '
                '"tok_abcdefghijklmnopqrstuvwxyz123456"}' % _BCRYPT)
        obs = _analyze_excessive_data_exposure(body)
        self.assertTrue(obs["exposure_detected"])
        labels = {p["pattern_label"] for p in obs["matched_patterns"]}
        self.assertEqual(labels, {"password_hash_field", "session_token_field"})

    # -- negative controls: field names ALONE are insufficient -------------

    def test_benign_body_not_detected(self):
        obs = _analyze_excessive_data_exposure(
            '{"username": "alice", "email": "a@b.com"}')
        self.assertFalse(obs["exposure_detected"])

    def test_field_name_without_value_shape(self):
        obs = _analyze_excessive_data_exposure('{"password_hash": "none"}')
        self.assertFalse(obs["exposure_detected"])

    def test_value_shape_without_field_name(self):
        obs = _analyze_excessive_data_exposure('{"note": "%s"}' % _BCRYPT)
        self.assertFalse(obs["exposure_detected"])

    def test_empty_body(self):
        self.assertFalse(_analyze_excessive_data_exposure("")["exposure_detected"])
        self.assertFalse(_analyze_excessive_data_exposure("   ")["exposure_detected"])
        self.assertFalse(_analyze_excessive_data_exposure(None)["exposure_detected"])

    def test_short_value_below_min_len(self):
        obs = _analyze_excessive_data_exposure('{"api_secret": "x"}')
        self.assertFalse(obs["exposure_detected"])

    def test_bounded_scope_metadata(self):
        obs = _analyze_excessive_data_exposure('{"a": 1}')
        self.assertTrue(obs["bounded_preview"])
        self.assertEqual(obs["analysis_scope"], "bounded_body_preview_2048_bytes")

    def test_analyzer_two_arg_contract(self):
        """Adapter calls evidence_analyzer(body, test_value)."""
        obs = _analyze_excessive_data_exposure(
            '{"password_hash": "%s"}' % _BCRYPT, "bound-value-ignored")
        self.assertTrue(obs["exposure_detected"])

    def test_format_parse_roundtrip(self):
        obs = _analyze_excessive_data_exposure(
            '{"password_hash": "%s"}' % _BCRYPT)
        fmt = EXCESSIVE_DATA_EXPOSURE_PROFILE.format_observation(obs)
        parsed = EXCESSIVE_DATA_EXPOSURE_PROFILE.parse_observation(fmt)
        self.assertTrue(parsed["exposure_detected"])
        self.assertEqual(parsed["matched_patterns"][0]["pattern_label"],
                         "password_hash_field")
        self.assertEqual(parsed["matched_patterns"][0]["severity"], "high")

    def test_parse_unknown_label_fails_closed(self):
        """Unknown pattern labels parse as severity=unknown (never high)."""
        parsed = EXCESSIVE_DATA_EXPOSURE_PROFILE.parse_observation(
            "EXPOSURE: exposure_detected=true; patterns=bogus; x=true")
        self.assertTrue(parsed["exposure_detected"])
        self.assertEqual(parsed["matched_patterns"][0]["severity"], "unknown")


# ===========================================================================
# 26.2 — JWT STRUCTURAL ANALYZER
# ===========================================================================

class TestJWTAnalyzer(unittest.TestCase):
    def test_alg_none_detected(self):
        tok = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "u"})
        obs = _analyze_jwt_structure('{"token": "%s"}' % tok)
        self.assertTrue(obs["jwt_found"])
        self.assertTrue(obs["alg_none_detected"])

    def test_expired_token_detected(self):
        tok = _make_jwt({"alg": "HS256"}, {"sub": "u",
                        "exp": int(time.time()) - 1000})
        obs = _analyze_jwt_structure('{"token": "%s"}' % tok)
        self.assertTrue(obs["expired_token"])

    def test_missing_expiration_detected(self):
        tok = _make_jwt({"alg": "HS256"}, {"sub": "u"})
        obs = _analyze_jwt_structure('{"token": "%s"}' % tok)
        self.assertTrue(obs["missing_expiration"])

    def test_sensitive_claim_detected(self):
        tok = _make_jwt({"alg": "HS256"}, {"sub": "u", "password": "hunter2"})
        obs = _analyze_jwt_structure('{"token": "%s"}' % tok)
        self.assertIn("password", obs["sensitive_payload_claims"])

    def test_valid_token_not_flagged(self):
        tok = _make_jwt({"alg": "HS256"},
                        {"sub": "u", "exp": int(time.time()) + 100000})
        obs = _analyze_jwt_structure('{"token": "%s"}' % tok)
        self.assertTrue(obs["jwt_found"])
        self.assertFalse(obs["alg_none_detected"])
        self.assertFalse(obs["expired_token"])
        self.assertFalse(obs["missing_expiration"])
        self.assertEqual(obs["sensitive_payload_claims"], [])

    def test_no_jwt_in_body(self):
        obs = _analyze_jwt_structure('{"plain": "body"}')
        self.assertFalse(obs["jwt_found"])

    def test_empty_body(self):
        self.assertFalse(_analyze_jwt_structure("")["jwt_found"])
        self.assertFalse(_analyze_jwt_structure(None)["jwt_found"])

    def test_analyzer_two_arg_contract(self):
        tok = _make_jwt({"alg": "none"}, {"sub": "u"})
        obs = _analyze_jwt_structure('{"token": "%s"}' % tok, "ignored-value")
        self.assertTrue(obs["alg_none_detected"])

    def test_bounded_token_count(self):
        """At most 5 JWTs analyzed per body."""
        tok = _make_jwt({"alg": "none"}, {"sub": "u"})
        body = json.dumps({"tokens": [tok] * 9})
        obs = _analyze_jwt_structure(body)
        self.assertEqual(obs["jwt_count"], 5)

    def test_oversized_token_skipped(self):
        long_payload = _b64({"sub": "u" * 6000})
        tok = _make_jwt({"alg": "none"}, {"sub": "u"})  # placeholder
        token = f"{_b64({'alg': 'none'})}.{long_payload}."
        obs = _analyze_jwt_structure('{"token": "%s"}' % token)
        # Oversized token is skipped entirely (never crashes, never flagged)
        self.assertFalse(obs["alg_none_detected"])

    def test_format_parse_roundtrip_preserves_support_flags(self):
        """alg:none with no expiry/sensitive claims must remain supportive
        after the format->parse roundtrip."""
        tok = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "u"})
        obs = _analyze_jwt_structure('{"token": "%s"}' % tok)
        fmt = JWT_SESSION_ANALYSIS_PROFILE.format_observation(obs)
        parsed = JWT_SESSION_ANALYSIS_PROFILE.parse_observation(fmt)
        self.assertTrue(parsed["jwt_found"])
        self.assertTrue(parsed["alg_none_detected"])
        self.assertTrue(parsed["missing_expiration"])

    def test_parse_negative(self):
        parsed = JWT_SESSION_ANALYSIS_PROFILE.parse_observation(
            "JWT: jwt_found=false; nothing")
        self.assertFalse(parsed["jwt_found"])


# ===========================================================================
# 26.4 — CATEGORY CEILING (POTENTIAL STRUCTURAL GUARANTEE)
# ===========================================================================

class TestPotentialCeiling(unittest.TestCase):
    def test_ede_category_not_confirmable(self):
        self.assertFalse(
            DEFAULT_CONFIRMATION_TRUST_POLICY.is_confirmable(
                "excessive_data_exposure"))

    def test_jwt_category_not_confirmable(self):
        self.assertFalse(
            DEFAULT_CONFIRMATION_TRUST_POLICY.is_confirmable(
                "jwt_session_weakness"))

    def test_ede_no_trusted_confirmation_operations(self):
        self.assertEqual(
            DEFAULT_CONFIRMATION_TRUST_POLICY.trusted_confirmation_operations(
                "excessive_data_exposure"), frozenset())

    def test_jwt_no_trusted_confirmation_operations(self):
        self.assertEqual(
            DEFAULT_CONFIRMATION_TRUST_POLICY.trusted_confirmation_operations(
                "jwt_session_weakness"), frozenset())

    def test_new_enum_members_exist_and_equal_values(self):
        self.assertEqual(VulnerabilityCategory.EXCESSIVE_DATA_EXPOSURE.value,
                         "excessive_data_exposure")
        self.assertEqual(VulnerabilityCategory.JWT_SESSION_WEAKNESS.value,
                         "jwt_session_weakness")
        self.assertIs(VulnerabilityCategory, VC2)  # re-export consistency

    def test_profiles_bound_to_dedicated_categories(self):
        self.assertEqual(
            EXCESSIVE_DATA_EXPOSURE_PROFILE.supported_hypothesis_categories,
            frozenset({VulnerabilityCategory.EXCESSIVE_DATA_EXPOSURE}))
        self.assertEqual(
            JWT_SESSION_ANALYSIS_PROFILE.supported_hypothesis_categories,
            frozenset({VulnerabilityCategory.JWT_SESSION_WEAKNESS}))


# ===========================================================================
# 26.4 — CROSS-CATEGORY ISOLATION (ADVERSARIAL)
# ===========================================================================

class TestCrossCategoryIsolation(unittest.TestCase):
    def test_jwt_evidence_cannot_support_ede_hypothesis(self):
        tok = _make_jwt({"alg": "none"}, {"sub": "u"})
        meta = _analyze_jwt_structure('{"token": "%s"}' % tok)
        self.assertFalse(_ede_assess_evidence_support(
            _make_insight(meta), _make_hyp(
                VulnerabilityCategory.EXCESSIVE_DATA_EXPOSURE)))

    def test_ede_evidence_cannot_support_jwt_hypothesis(self):
        meta = _analyze_excessive_data_exposure(
            '{"password_hash": "%s"}' % _BCRYPT)
        self.assertFalse(_jwt_assess_evidence_support(
            _make_insight(meta), _make_hyp(
                VulnerabilityCategory.JWT_SESSION_WEAKNESS)))

    def test_ede_evidence_cannot_support_information_disclosure(self):
        """EDE evidence must not drive the confirmable INFORMATION_DISCLOSURE
        category (Phase 15F regression: parameter/discovery evidence never
        confirms disclosure)."""
        meta = _analyze_excessive_data_exposure(
            '{"password_hash": "%s"}' % _BCRYPT)
        self.assertFalse(_ede_assess_evidence_support(
            _make_insight(meta), _make_hyp(
                VulnerabilityCategory.INFORMATION_DISCLOSURE)))

    def test_jwt_evidence_cannot_support_information_disclosure(self):
        meta = _analyze_jwt_structure(
            '{"token": "%s"}' % _make_jwt({"alg": "none"}, {"sub": "u"}))
        self.assertFalse(_jwt_assess_evidence_support(
            _make_insight(meta), _make_hyp(
                VulnerabilityCategory.INFORMATION_DISCLOSURE)))

    def test_medium_severity_alone_insufficient_for_ede_support(self):
        """Only a medium pattern matched -> no support (high required)."""
        meta = {"exposure_detected": True,
                "matched_patterns": [{"pattern_label": "internal_id_field",
                                      "severity": "medium"}]}
        self.assertFalse(_ede_assess_evidence_support(
            _make_insight(meta), _make_hyp(
                VulnerabilityCategory.EXCESSIVE_DATA_EXPOSURE)))

    def test_parsed_unknown_severity_insufficient_for_ede_support(self):
        meta = EXCESSIVE_DATA_EXPOSURE_PROFILE.parse_observation(
            "EXPOSURE: exposure_detected=true; patterns=bogus; x=true")
        self.assertFalse(_ede_assess_evidence_support(
            _make_insight(meta), _make_hyp(
                VulnerabilityCategory.EXCESSIVE_DATA_EXPOSURE)))

    def test_contradiction_on_negative_evidence(self):
        meta = {"exposure_detected": False}
        self.assertTrue(_ede_assess_evidence_contradiction(
            _make_insight(meta), _make_hyp(
                VulnerabilityCategory.EXCESSIVE_DATA_EXPOSURE)))
        meta2 = {"jwt_found": False}
        self.assertTrue(_jwt_assess_evidence_contradiction(
            _make_insight(meta2), _make_hyp(
                VulnerabilityCategory.JWT_SESSION_WEAKNESS)))

    def test_registry_category_resolution_is_isolated(self):
        ede = VulnerabilityProfileRegistry.get_for_hypothesis(
            VulnerabilityCategory.EXCESSIVE_DATA_EXPOSURE)
        self.assertEqual([p.profile_id for p in ede],
                         ["excessive_data_exposure_analysis"])
        jwt = VulnerabilityProfileRegistry.get_for_hypothesis(
            VulnerabilityCategory.JWT_SESSION_WEAKNESS)
        self.assertEqual([p.profile_id for p in jwt],
                         ["jwt_session_analysis"])
        info = VulnerabilityProfileRegistry.get_for_hypothesis(
            VulnerabilityCategory.INFORMATION_DISCLOSURE)
        self.assertEqual(info, [])  # no profile claims the confirmable category


# ===========================================================================
# 26.4 — ADAPTER INTEGRATION (MOCKED TRANSPORT)
# ===========================================================================

class TestAdapterIntegration(unittest.TestCase):
    def _run(self, body: str, test_parameters: dict):
        from scope_validator import ScopeValidator
        from models.scope import Scope, ScopeAsset, AssetType
        validator = ScopeValidator()
        validator.load_scope_from_dict(PROGRAM, {
            "program_id": PROGRAM,
            "in_scope": [{"value": "example.test"}],
            "out_of_scope": [],
        })
        adapter = HttpGetEvidenceAdapter(scope_validator=validator)
        request = _make_controlled_request(
            "https://example.test/api", test_parameters)
        with mock.patch("agent.http_get_evidence_adapter.requests.get",
                        return_value=_mock_get_response(body=body)):
            return adapter.collect_evidence(request)

    def test_ede_profile_observation_reaches_evidence(self):
        body = '{"user": "x", "password_hash": "%s"}' % _BCRYPT
        result, _ = self._run(body, {
            "test_profile": "excessive_data_exposure_analysis",
            "parameter_binding": {
                "discovered_parameter_id": "dp-1",
                "parameter_name": "user",
                "location": "query",
                "source_url": "https://example.test/api",
                "test_value": "x",
            },
        })
        self.assertEqual(result.status, EvidenceResultStatus.COMPLETED)
        self.assertTrue(any("EXPOSURE: exposure_detected=true" in e
                            for e in result.evidence_collected))

    def test_jwt_profile_observation_reaches_evidence(self):
        tok = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "u"})
        body = json.dumps({"token": tok})
        result, _ = self._run(body, {
            "test_profile": "jwt_session_analysis",
            "parameter_binding": {
                "discovered_parameter_id": "dp-1",
                "parameter_name": "token",
                "location": "query",
                "source_url": "https://example.test/api",
                "test_value": "x",
            },
        })
        self.assertEqual(result.status, EvidenceResultStatus.COMPLETED)
        self.assertTrue(any("JWT: jwt_found=true" in e
                            for e in result.evidence_collected))
        self.assertTrue(any("alg_none=True" in e
                            for e in result.evidence_collected))

    def test_negative_body_still_emits_observation(self):
        result, _ = self._run('{"benign": "ok"}', {
            "test_profile": "excessive_data_exposure_analysis",
            "parameter_binding": {
                "discovered_parameter_id": "dp-1",
                "parameter_name": "user",
                "location": "query",
                "source_url": "https://example.test/api",
                "test_value": "x",
            },
        })
        self.assertTrue(any("EXPOSURE: exposure_detected=false" in e
                            for e in result.evidence_collected))

    def test_no_binding_no_profile_run(self):
        """Without parameter_binding, no analyzer runs and nothing fails."""
        result, _ = self._run('{"password_hash": "%s"}' % _BCRYPT, {
            "test_profile": "excessive_data_exposure_analysis"})
        self.assertEqual(result.status, EvidenceResultStatus.COMPLETED)
        self.assertFalse(any("EXPOSURE:" in e for e in result.evidence_collected))


# ===========================================================================
# 26.4 — INSIGHT PATH (EVIDENCE -> METADATA -> ASSESS HOOKS)
# ===========================================================================

class TestInsightPath(unittest.TestCase):
    def _result(self, profile_id: str, observation: str) -> EvidenceResult:
        return EvidenceResult(
            result_id="res-p26-1",
            controlled_request_id="req-tc-p26-http_get_evidence_check",
            bounded_plan_id="plan-p26",
            program_id=PROGRAM,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            execution_rationale="offline test",
            status=EvidenceResultStatus.COMPLETED,
            status_rationale="ok",
            evidence_collected=[observation],
            decision="approved",
            reviewer=OPERATOR,
            decision_rationale="r",
            authorization_decision="authorized",
            authorization_rationale="r",
            title="t", description="d", category="c", priority="medium",
            rationale="r", evidence_references=[],
            authorized_scope_summary="s", applicable_restrictions=[],
        )

    def test_ede_observation_extracts_metadata(self):
        obs = EXCESSIVE_DATA_EXPOSURE_PROFILE.format_observation(
            _analyze_excessive_data_exposure(
                '{"password_hash": "%s"}' % _BCRYPT))
        insight = create_evidence_insight(
            self._result("excessive_data_exposure_analysis", obs))
        self.assertEqual(insight.test_profile,
                         "excessive_data_exposure_analysis")
        self.assertTrue(insight.extracted_metadata.get("exposure_detected"))
        self.assertEqual(
            insight.extracted_metadata["matched_patterns"][0]["severity"],
            "high")

    def test_ede_metadata_supports_hypothesis(self):
        obs = EXCESSIVE_DATA_EXPOSURE_PROFILE.format_observation(
            _analyze_excessive_data_exposure(
                '{"password_hash": "%s"}' % _BCRYPT))
        insight = create_evidence_insight(
            self._result("excessive_data_exposure_analysis", obs))
        self.assertTrue(_ede_assess_evidence_support(
            insight, _make_hyp(VulnerabilityCategory.EXCESSIVE_DATA_EXPOSURE)))

    def test_jwt_observation_extracts_metadata_and_supports(self):
        tok = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "u"})
        obs = JWT_SESSION_ANALYSIS_PROFILE.format_observation(
            _analyze_jwt_structure(json.dumps({"token": tok})))
        insight = create_evidence_insight(
            self._result("jwt_session_analysis", obs))
        self.assertEqual(insight.test_profile, "jwt_session_analysis")
        self.assertTrue(insight.extracted_metadata.get("alg_none_detected"))
        self.assertTrue(_jwt_assess_evidence_support(
            insight, _make_hyp(VulnerabilityCategory.JWT_SESSION_WEAKNESS)))

    def test_profile_prefix_recognition(self):
        self.assertEqual(
            _extract_profile_from_evidence(
                "EXPOSURE: exposure_detected=true; patterns=x; y=true"),
            "excessive_data_exposure_analysis")
        self.assertEqual(
            _extract_profile_from_evidence("JWT: jwt_found=true; count=1"),
            "jwt_session_analysis")
        self.assertIsNone(
            _extract_profile_from_evidence("unrelated evidence string"))


# ===========================================================================
# 26.3 — EXPLAINABLE PRIORITIZATION
# ===========================================================================

def _make_param(name, source=ParameterDiscoverySource.HTML_FORM, eid="ev-1"):
    norm = NormalizedParameter(
        original_name=name, name=name, normalized_name=name.lower(),
        canonical_location=ParameterLocation.QUERY, location=ParameterLocation.QUERY,
        source_evidence_id=eid, source_url="https://example.test/x",
        discovery_source=source.value if isinstance(source, ParameterDiscoverySource) else source,
        raw_context="", confidence_hint=0.8,
    )
    return DeduplicatedParameter(
        primary=norm, all_sources=[norm.discovery_source],
        all_source_evidence_ids=[eid],
    )


class TestExplainableBreakdown(unittest.TestCase):
    def _fixtures(self):
        return [_make_param("user_id"),
                _make_param("search_query",
                            source=ParameterDiscoverySource.OPENAPI_SPEC,
                            eid="ev-2")]

    def test_confidence_reasons_deterministic(self):
        params = self._fixtures()
        s1 = ConfidenceScorer().score_batch(params)
        s2 = ConfidenceScorer().score_batch(params)
        for (pa, b1), (_, b2) in zip(s1, s2):
            self.assertEqual(b1.reasons, b2.reasons)
            self.assertEqual(b1.final_confidence, b2.final_confidence)
            self.assertTrue(b1.reasons)
            self.assertIsInstance(b1.explain(), str)

    def test_confidence_to_dict_schema_unchanged(self):
        params = self._fixtures()
        _, bd = ConfidenceScorer().score_batch(params)[0]
        self.assertEqual(len(bd.to_dict()), 7)
        self.assertNotIn("reasons", bd.to_dict())

    def test_prioritization_reasons_deterministic(self):
        params = self._fixtures()
        scores = ConfidenceScorer().score_batch(params)
        hyp = _make_hyp(VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR)
        p1 = CandidatePrioritizer().prioritize(params, scores, hypothesis=hyp)
        p2 = CandidatePrioritizer().prioritize(params, scores, hypothesis=hyp)
        for a, b in zip(p1, p2):
            self.assertEqual(a.prioritization_breakdown.reasons,
                             b.prioritization_breakdown.reasons)
            self.assertEqual(a.final_priority, b.final_priority)
            self.assertTrue(a.prioritization_breakdown.reasons)

    def test_prioritization_reasons_content(self):
        params = self._fixtures()
        scores = ConfidenceScorer().score_batch(params)
        hyp = _make_hyp(VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR)
        top = CandidatePrioritizer().prioritize(
            params, scores, hypothesis=hyp)[0]
        text = top.prioritization_breakdown.explain()
        self.assertIn("potential_sqli_indicator", text)
        self.assertIn("attack surface breadth", text)

    def test_prioritization_to_dict_schema_unchanged(self):
        params = self._fixtures()
        scores = ConfidenceScorer().score_batch(params)
        hyp = _make_hyp(VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR)
        top = CandidatePrioritizer().prioritize(
            params, scores, hypothesis=hyp)[0]
        d = top.prioritization_breakdown.to_dict()
        self.assertEqual(len(d), 5)
        self.assertNotIn("reasons", d)

    def test_legacy_positional_construction(self):
        pb = PrioritizationBreakdown(0.1, 0.2, 0.3, 0.4, 0.5)
        self.assertEqual(pb.reasons, ())
        self.assertEqual(pb.explain(), "no explanation recorded")
        cb = ConfidenceBreakdown(0.1, 0.2, 0.3, 0.4, 0.0, 0.0, 0.5)
        self.assertEqual(cb.reasons, ())
        self.assertEqual(cb.explain(), "no explanation recorded")

    def test_no_hypothesis_path_reasons(self):
        params = self._fixtures()
        scores = ConfidenceScorer().score_batch(params)
        out = CandidatePrioritizer().prioritize(params, scores, hypothesis=None)
        self.assertTrue(out[0].prioritization_breakdown.reasons)


# ===========================================================================
# 26.4 — REGISTRY INVARIANTS
# ===========================================================================

class TestRegistryInvariants(unittest.TestCase):
    def test_seven_profiles_registered(self):
        ids = VulnerabilityProfileRegistry.all_profile_ids()
        self.assertGreaterEqual(len(ids), 7)
        for pid in ("xss_reflection", "sqli_error_based",
                    "ssrf_response_analysis", "path_traversal_analysis",
                    "cors_analysis", "excessive_data_exposure_analysis",
                    "jwt_session_analysis"):
            self.assertIn(pid, ids)

    def test_new_profiles_support_get_operation_only(self):
        for profile in (EXCESSIVE_DATA_EXPOSURE_PROFILE,
                        JWT_SESSION_ANALYSIS_PROFILE):
            self.assertEqual(
                profile.supported_operation_categories,
                frozenset({ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK}))


if __name__ == "__main__":
    unittest.main()
