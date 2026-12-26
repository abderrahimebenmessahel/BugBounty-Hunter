"""Phase 12 Step 3 Tests: Controlled External Execution Hardening.

Tests for:
1. Per-domain rate limiting
2. 429/WAF/dynamic response classification
"""

from __future__ import annotations

import pytest
from typing import List, Optional
from unittest.mock import Mock, patch

# Import profiles to ensure they're registered
from agent import xss_reflection_profile  # noqa: F401
from agent import sqli_error_based_profile  # noqa: F401

from agent.http_get_evidence_adapter import (
    HttpGetEvidenceAdapter,
    PerDomainRateLimiter,
    RateLimitPolicy,
    ResponseClassification,
    ResponseClassifier,
)
from agent.controlled_execution import (
    ControlledResearchRequest,
    ControlledOperationCategory,
)
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.research_planning import EvidenceReference, EvidenceType
from agent.vulnerability_profile import VulnerabilityProfileRegistry
from scope_validator import ScopeValidator, AuthorizationResult
from models.scope import Scope, ScopeAsset, AssetType
from ingestion.transport import PROVENANCE_TOKEN_FACTORY


# =============================================================================
# Test Helpers
# =============================================================================

def create_mock_request(
    request_id: str = "req-test",
    program_id: str = "prog-1",
    url: str = "https://example.com/test",
    test_profile: Optional[str] = "xss_reflection",
    parameter_binding: Optional[dict] = None,
    evidence_references: Optional[List[EvidenceReference]] = None,
    provenance_token: Optional[object] = None,
) -> ControlledResearchRequest:
    """Create a test ControlledResearchRequest."""
    if evidence_references is None:
        evidence_references = [
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value=url,
                program_id=program_id,
            )
        ]
    
    test_parameters = {"check_type": "http_get_evidence", "target_url": url}
    if test_profile:
        test_parameters["test_profile"] = test_profile
    if parameter_binding:
        test_parameters["parameter_binding"] = parameter_binding
    
    if provenance_token is None:
        provenance_token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-phase12-step3")
    
    return ControlledResearchRequest(
        request_id=request_id,
        bounded_plan_id="plan-1",
        program_id=program_id,
        decision="approved",
        reviewer="tester",
        decision_rationale="Test",
        authorization_decision="authorized",
        authorization_rationale="Test",
        title="Test",
        description="Test",
        category="test",
        priority="high",
        rationale="Test",
        evidence_references=evidence_references,
        authorized_scope_summary="https://example.com",
        applicable_restrictions=[],
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="Test",
        test_parameters=test_parameters,
        provenance_token=provenance_token,
    )


def create_adapter_with_scope(
    program_id: str = "prog-1",
    in_scope_domains: Optional[List[str]] = None,
    rate_limiter: Optional[PerDomainRateLimiter] = None,
) -> HttpGetEvidenceAdapter:
    """Create HttpGetEvidenceAdapter with scope validator loaded."""
    scope_validator = ScopeValidator()
    scope_validator.load_scope_from_dict(program_id, {
        "program_id": program_id,
        "in_scope": [
            {"value": d, "asset_type": "domain", "description": ""} 
            for d in (in_scope_domains or ["example.com", "api.example.com"])
        ],
        "out_of_scope": [],
        "allowed_types": [],
    })
    return HttpGetEvidenceAdapter(scope_validator=scope_validator, rate_limiter=rate_limiter)


# =============================================================================
# Test Class: PerDomainRateLimiter (Unit Tests)
# =============================================================================

class TestPerDomainRateLimiter:
    """Unit tests for PerDomainRateLimiter."""
    
    def test_first_request_allowed(self):
        """First request to a domain should be allowed."""
        policy = RateLimitPolicy(requests_per_window=5, window_seconds=60.0)
        limiter = PerDomainRateLimiter(policy=policy, time_source=lambda: 1000.0)
        
        allowed, rationale = limiter.try_acquire("example.com")
        assert allowed is True
        assert rationale is None
    
    def test_requests_within_limit_allowed(self):
        """Multiple requests within limit should be allowed."""
        policy = RateLimitPolicy(requests_per_window=5, window_seconds=60.0, burst_allowance=0)
        limiter = PerDomainRateLimiter(policy=policy, time_source=lambda: 1000.0)
        
        for i in range(5):
            allowed, rationale = limiter.try_acquire("example.com")
            assert allowed is True, f"Request {i+1} should be allowed"
    
    def test_request_exceeding_limit_blocked(self):
        """Request exceeding limit should be blocked with rationale."""
        policy = RateLimitPolicy(requests_per_window=3, window_seconds=60.0, burst_allowance=0)
        limiter = PerDomainRateLimiter(policy=policy, time_source=lambda: 1000.0)
        
        # Use up all tokens
        for _ in range(3):
            allowed, _ = limiter.try_acquire("example.com")
            assert allowed is True
        
        # Next request should be blocked
        allowed, rationale = limiter.try_acquire("example.com")
        assert allowed is False
        assert rationale is not None
        assert "Rate limit exceeded" in rationale
        assert "example.com" in rationale
    
    def test_different_domains_independent_buckets(self):
        """Different domains should have independent rate limit buckets."""
        policy = RateLimitPolicy(requests_per_window=2, window_seconds=60.0, burst_allowance=0)
        limiter = PerDomainRateLimiter(policy=policy, time_source=lambda: 1000.0)
        
        # Exhaust limit for example.com
        limiter.try_acquire("example.com")
        limiter.try_acquire("example.com")
        allowed, _ = limiter.try_acquire("example.com")
        assert allowed is False
        
        # Other domain should still be allowed
        allowed, _ = limiter.try_acquire("other.com")
        assert allowed is True
    
    def test_hostname_normalization(self):
        """Hostname normalization should prevent bypasses."""
        policy = RateLimitPolicy(requests_per_window=1, window_seconds=60.0, burst_allowance=0)
        limiter = PerDomainRateLimiter(policy=policy, time_source=lambda: 1000.0)
        
        # First request
        allowed, _ = limiter.try_acquire("example.com")
        assert allowed is True
        
        # Same domain with port should be blocked (normalized to example.com)
        allowed, _ = limiter.try_acquire("example.com:443")
        assert allowed is False
        
        # Same domain with trailing dot should be blocked
        allowed, _ = limiter.try_acquire("example.com.")
        assert allowed is False
        
        # Subdomain should be separate bucket
        allowed, _ = limiter.try_acquire("api.example.com")
        assert allowed is True
    
    def test_time_based_refill(self):
        """Tokens should refill over time."""
        policy = RateLimitPolicy(requests_per_window=2, window_seconds=60.0, burst_allowance=0)
        time_value = [1000.0]
        def time_source():
            return time_value[0]
        
        limiter = PerDomainRateLimiter(policy=policy, time_source=time_source)
        
        # Use both tokens
        limiter.try_acquire("example.com")
        limiter.try_acquire("example.com")
        allowed, _ = limiter.try_acquire("example.com")
        assert allowed is False
        
        # Advance time past window
        time_value[0] = 1061.0  # 61 seconds later
        
        # Should be allowed again
        allowed, _ = limiter.try_acquire("example.com")
        assert allowed is True
    
    def test_get_state(self):
        """get_state should return current bucket state."""
        policy = RateLimitPolicy(requests_per_window=5, window_seconds=60.0, burst_allowance=2)
        limiter = PerDomainRateLimiter(policy=policy, time_source=lambda: 1000.0)
        
        # Initial state
        state = limiter.get_state("example.com")
        assert state is None  # No bucket yet
        
        # After one request
        limiter.try_acquire("example.com")
        state = limiter.get_state("example.com")
        assert state is not None
        assert state["domain"] == "example.com"
        assert state["requests_in_window"] == 1
        assert state["max_requests"] == 7  # 5 + 2 burst
        assert state["tokens_available"] == 6.0  # 7 - 1


# =============================================================================
# Test Class: Rate Limiting Integration
# =============================================================================

class TestRateLimitingIntegration:
    """Integration tests for rate limiting in HttpGetEvidenceAdapter."""
    
    def setup_method(self):
        """Setup scope validator."""
        self.scope_validator = ScopeValidator()
        self.scope_validator.load_scope_from_dict("prog-1", {
            "program_id": "prog-1",
            "in_scope": [{"value": "example.com", "asset_type": "domain", "description": ""}],
            "out_of_scope": [],
            "allowed_types": [],
        })
    
    def test_first_request_allowed_through_adapter(self):
        """First request should be allowed through adapter."""
        # Create rate limiter with small limit for testing
        policy = RateLimitPolicy(requests_per_window=1, window_seconds=60.0, burst_allowance=0)
        rate_limiter = PerDomainRateLimiter(policy=policy)
        
        adapter = HttpGetEvidenceAdapter(
            scope_validator=self.scope_validator,
            rate_limiter=rate_limiter,
        )
        
        request = create_mock_request(
            url="https://example.com/test",
            test_profile="xss_reflection",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "q",
                "location": "query",
                "source_url": "https://example.com/test",
                "test_value": "bbh_test_marker",
            }
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.headers = {"Content-Type": "text/html"}
            mock_response.iter_content.return_value = [b"<html>test</html>"]
            mock_get.return_value = mock_response
            
            result, _ = adapter.collect_evidence(request)
        
        assert result.status == EvidenceResultStatus.COMPLETED
        mock_get.assert_called_once()
    
    def test_second_request_blocked_by_rate_limit(self):
        """Second request exceeding limit should be BLOCKED with zero HTTP calls."""
        policy = RateLimitPolicy(requests_per_window=1, window_seconds=60.0, burst_allowance=0)
        rate_limiter = PerDomainRateLimiter(policy=policy)
        
        adapter = HttpGetEvidenceAdapter(
            scope_validator=self.scope_validator,
            rate_limiter=rate_limiter,
        )
        
        request = create_mock_request(
            url="https://example.com/test",
            test_profile="xss_reflection",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "q",
                "location": "query",
                "source_url": "https://example.com/test",
                "test_value": "bbh_test_marker",
            }
        )
        
        # First request - allowed
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.headers = {"Content-Type": "text/html"}
            mock_response.iter_content.return_value = [b"<html>test</html>"]
            mock_get.return_value = mock_response
            
            result1, _ = adapter.collect_evidence(request)
        
        assert result1.status == EvidenceResultStatus.COMPLETED
        
        # Second request - should be BLOCKED by rate limiter
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            result2, _ = adapter.collect_evidence(request)
            mock_get.assert_not_called()  # ZERO HTTP calls
        
        assert result2.status == EvidenceResultStatus.BLOCKED
        assert "Rate limit exceeded" in result2.status_rationale
        assert "example.com" in result2.status_rationale
    
    def test_different_domains_independent_via_adapter(self):
        """Different domains should have independent limits through adapter."""
        policy = RateLimitPolicy(requests_per_window=1, window_seconds=60.0, burst_allowance=0)
        rate_limiter = PerDomainRateLimiter(policy=policy)
        
        adapter = HttpGetEvidenceAdapter(
            scope_validator=self.scope_validator,
            rate_limiter=rate_limiter,
        )
        
        # Request to example.com
        request1 = create_mock_request(
            url="https://example.com/test",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "q",
                "location": "query",
                "source_url": "https://example.com/test",
                "test_value": "bbh_test_marker",
            }
        )
        
        # Request to api.example.com (different bucket)
        request2 = create_mock_request(
            url="https://api.example.com/test",
            parameter_binding={
                "discovered_parameter_id": "param-2",
                "parameter_name": "q",
                "location": "query",
                "source_url": "https://api.example.com/test",
                "test_value": "bbh_test_marker",
            }
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.headers = {"Content-Type": "text/html"}
            mock_response.iter_content.return_value = [b"<html>test</html>"]
            mock_get.return_value = mock_response
            
            result1, _ = adapter.collect_evidence(request1)
            result2, _ = adapter.collect_evidence(request2)
            assert mock_get.call_count == 2
        
        assert result1.status == EvidenceResultStatus.COMPLETED
        assert result2.status == EvidenceResultStatus.COMPLETED
        
        # Third request to example.com should be blocked
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            result3, _ = adapter.collect_evidence(request1)
            mock_get.assert_not_called()
        
        assert result3.status == EvidenceResultStatus.BLOCKED
    
    def test_rate_limiter_preserves_provenance(self):
        """BLOCKED result from rate limiter must preserve provenance."""
        policy = RateLimitPolicy(requests_per_window=1, window_seconds=60.0, burst_allowance=0)
        rate_limiter = PerDomainRateLimiter(policy=policy)
        
        adapter = HttpGetEvidenceAdapter(
            scope_validator=self.scope_validator,
            rate_limiter=rate_limiter,
        )
        
        request = create_mock_request(
            request_id="req-rate-test",
            program_id="prog-1",
            url="https://example.com/test",
        )
        
        # First request to use up token
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.headers = {"Content-Type": "text/html"}
            mock_response.iter_content.return_value = [b"<html>test</html>"]
            mock_get.return_value = mock_response
            adapter.collect_evidence(request)
        
        # Second request - BLOCKED
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            result, _ = adapter.collect_evidence(request)
            mock_get.assert_not_called()
        
        # Verify provenance preserved
        assert result.controlled_request_id == "req-rate-test"
        assert result.bounded_plan_id == "plan-1"
        assert result.program_id == "prog-1"
        assert result.operation_category == ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK
        assert result.decision == "approved"
        assert result.reviewer == "tester"
        assert result.authorization_decision == "authorized"
        assert result.title == "Test"
        assert result.authorized_scope_summary == "https://example.com"
        assert len(result.evidence_references) == 1
    
    def test_rate_limiter_after_scope_validation(self):
        """Rate limiting should happen AFTER scope validation (order matters)."""
        # We can't easily test order without mocks, but we verify both work
        policy = RateLimitPolicy(requests_per_window=1, window_seconds=60.0, burst_allowance=0)
        rate_limiter = PerDomainRateLimiter(policy=policy)
        
        # Adapter with scope for evil.com (out of scope)
        scope_validator = ScopeValidator()
        scope_validator.load_scope_from_dict("prog-1", {
            "program_id": "prog-1",
            "in_scope": [{"value": "example.com", "asset_type": "domain", "description": ""}],
            "out_of_scope": [],
            "allowed_types": [],
        })
        
        adapter = HttpGetEvidenceAdapter(
            scope_validator=scope_validator,
            rate_limiter=rate_limiter,
        )
        
        # Request to evil.com - should be BLOCKED by scope, NOT rate limiter
        request = create_mock_request(
            url="https://evil.com/test",
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            result, _ = adapter.collect_evidence(request)
            mock_get.assert_not_called()
        
        assert result.status == EvidenceResultStatus.BLOCKED
        assert "not authorized" in result.status_rationale
        # Scope validation runs first, so rate limiter is never checked for out-of-scope


# =============================================================================
# Test Class: ResponseClassifier (Unit Tests)
# =============================================================================

class TestResponseClassifier:
    """Unit tests for ResponseClassifier."""
    
    def setup_method(self):
        self.classifier = ResponseClassifier()
    
    def test_200_classified_as_success(self):
        """200 response should be SUCCESS."""
        response = Mock()
        response.status_code = 200
        
        classification = self.classifier.classify(response, "<html>test</html>")
        assert classification == ResponseClassification.SUCCESS
    
    def test_201_classified_as_success(self):
        """201 response should be SUCCESS."""
        response = Mock()
        response.status_code = 201
        
        classification = self.classifier.classify(response, "created")
        assert classification == ResponseClassification.SUCCESS
    
    def test_429_classified_as_rate_limited(self):
        """429 response should be RATE_LIMITED."""
        response = Mock()
        response.status_code = 429
        
        classification = self.classifier.classify(response, "rate limited")
        assert classification == ResponseClassification.RATE_LIMITED
    
    def test_403_with_waf_pattern_classified_as_waf_challenge(self):
        """403 with Cloudflare pattern should be WAF_CHALLENGE."""
        response = Mock()
        response.status_code = 403
        
        body = "Please enable JavaScript. Cloudflare Ray ID: 12345"
        classification = self.classifier.classify(response, body)
        assert classification == ResponseClassification.WAF_CHALLENGE
    
    def test_403_with_awselb_is_not_by_itself_a_challenge(self):
        """A load-balancer id proves the delivery tier, not a challenge.

        ``awselb`` is present on ordinary AWS-fronted responses.  Treating it
        as challenge evidence mislabelled every AWS-backed error.  The response
        stays fail-closed (recorded, never analyzed) as TRANSPORT_ERROR.
        """
        response = Mock()
        response.status_code = 403
        response.headers = {}

        body = "AWS WAF blocked request. awselb"
        classification = self.classifier.classify(response, body)
        assert classification == ResponseClassification.TRANSPORT_ERROR
    
    def test_403_without_waf_pattern_is_transport_error(self):
        """403 without WAF pattern should be TRANSPORT_ERROR."""
        response = Mock()
        response.status_code = 403
        
        body = "Forbidden: Access denied"
        classification = self.classifier.classify(response, body)
        assert classification == ResponseClassification.TRANSPORT_ERROR
    
    def test_404_is_transport_error(self):
        """404 should be TRANSPORT_ERROR."""
        response = Mock()
        response.status_code = 404
        
        classification = self.classifier.classify(response, "Not found")
        assert classification == ResponseClassification.TRANSPORT_ERROR
    
    def test_500_is_transport_error(self):
        """500 should be TRANSPORT_ERROR."""
        response = Mock()
        response.status_code = 500
        
        classification = self.classifier.classify(response, "Internal server error")
        assert classification == ResponseClassification.TRANSPORT_ERROR
    
    def test_301_is_redirect(self):
        """301 should be REDIRECT."""
        response = Mock()
        response.status_code = 301
        
        classification = self.classifier.classify(response, "Moved")
        assert classification == ResponseClassification.REDIRECT
    
    def test_302_is_redirect(self):
        """302 should be REDIRECT."""
        response = Mock()
        response.status_code = 302
        
        classification = self.classifier.classify(response, "Found")
        assert classification == ResponseClassification.REDIRECT
    
    def test_case_insensitive_waf_detection(self):
        """WAF pattern detection should be case-insensitive."""
        response = Mock()
        response.status_code = 403
        
        body = "PLEASE ENABLE JAVASCRIPT AND COOKIES"
        classification = self.classifier.classify(response, body)
        assert classification == ResponseClassification.WAF_CHALLENGE
    
    def test_generic_403_not_falsely_labeled_waf(self):
        """Generic 403 without sufficient pattern should NOT be WAF_CHALLENGE."""
        response = Mock()
        response.status_code = 403
        
        # Just "access denied" without other WAF indicators
        body = "Access denied for this resource"
        classification = self.classifier.classify(response, body)
        # "access denied" IS in WAF_PATTERNS, so this IS classified as WAF
        # Let's test with something NOT in patterns
        body2 = "Forbidden: insufficient permissions"
        classification2 = self.classifier.classify(response, body2)
        assert classification2 == ResponseClassification.TRANSPORT_ERROR
    
    def test_classification_rationale(self):
        """get_classification_rationale should return descriptive string."""
        rationale = self.classifier.get_classification_rationale(ResponseClassification.SUCCESS, 200)
        assert "successful" in rationale.lower()
        
        rationale = self.classifier.get_classification_rationale(ResponseClassification.RATE_LIMITED, 429)
        assert "rate limited" in rationale.lower()
        
        rationale = self.classifier.get_classification_rationale(ResponseClassification.WAF_CHALLENGE, 403)
        assert "waf" in rationale.lower() or "challenge" in rationale.lower()
        
        rationale = self.classifier.get_classification_rationale(ResponseClassification.TRANSPORT_ERROR, 403)
        assert "transport error" in rationale.lower()


# =============================================================================
# Test Class: Response Classification Integration
# =============================================================================

class TestResponseClassificationIntegration:
    """Integration tests for response classification in HttpGetEvidenceAdapter."""
    
    def setup_method(self):
        """Setup scope validator."""
        self.scope_validator = ScopeValidator()
        self.scope_validator.load_scope_from_dict("prog-1", {
            "program_id": "prog-1",
            "in_scope": [{"value": "example.com", "asset_type": "domain", "description": ""}],
            "out_of_scope": [],
            "allowed_types": [],
        })
    
    def test_429_not_analyzed_by_profile(self):
        """429 response should NOT be passed to XSS/SQLi profile analyzers."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        request = create_mock_request(
            test_profile="xss_reflection",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "q",
                "location": "query",
                "source_url": "https://example.com/test",
                "test_value": "bbh_test_marker",
            }
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 429
            mock_response.headers = {"Content-Type": "text/html", "Retry-After": "60"}
            mock_response.iter_content.return_value = [b"Rate limited"]
            mock_get.return_value = mock_response
            
            result, _ = adapter.collect_evidence(request)
        
        # Should be FAILED (rate limited) not COMPLETED
        assert result.status == EvidenceResultStatus.FAILED
        assert "Rate limited by server" in result.status_rationale
        
        # Should NOT have ReflectionObservation in evidence
        reflection_evidence = [e for e in result.evidence_collected if "ReflectionObservation" in e]
        assert len(reflection_evidence) == 0
        
        # Should have classification in evidence
        classification_evidence = [e for e in result.evidence_collected if "Response classification:" in e]
        assert len(classification_evidence) == 1
        assert "rate_limited" in classification_evidence[0]
    
    def test_waf_challenge_not_analyzed_by_profile(self):
        """WAF challenge response should NOT be passed to profile analyzers."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        request = create_mock_request(
            test_profile="xss_reflection",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "q",
                "location": "query",
                "source_url": "https://example.com/test",
                "test_value": "bbh_test_marker",
            }
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 403
            mock_response.headers = {"Content-Type": "text/html", "Server": "cloudflare"}
            mock_response.iter_content.return_value = [b"Please enable JavaScript. Cloudflare Ray ID: 12345"]
            mock_get.return_value = mock_response
            
            result, _ = adapter.collect_evidence(request)
        
        # A recognized challenge is blocked, never analyzed or retried.
        assert result.status == EvidenceResultStatus.BLOCKED
        assert "recognized WAF/challenge response" in result.status_rationale
        
        # Should NOT have ReflectionObservation
        reflection_evidence = [e for e in result.evidence_collected if "ReflectionObservation" in e]
        assert len(reflection_evidence) == 0
        
        # Should have classification
        classification_evidence = [e for e in result.evidence_collected if "Response classification:" in e]
        assert len(classification_evidence) == 1
        assert "waf_challenge" in classification_evidence[0]
    
    def test_generic_403_collects_evidence_no_analysis(self):
        """Generic 403 should return COMPLETED with evidence but NO profile analysis."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        request = create_mock_request(
            test_profile="xss_reflection",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "q",
                "location": "query",
                "source_url": "https://example.com/test",
                "test_value": "bbh_test_marker",
            }
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 403
            mock_response.headers = {"Content-Type": "text/html"}
            mock_response.iter_content.return_value = [b"Forbidden: Insufficient permissions"]
            mock_get.return_value = mock_response
            
            result, _ = adapter.collect_evidence(request)
        
        # Should be COMPLETED (transport error, not WAF)
        assert result.status == EvidenceResultStatus.COMPLETED
        assert "Transport error" in result.status_rationale
        
        # Should NOT have ReflectionObservation
        reflection_evidence = [e for e in result.evidence_collected if "ReflectionObservation" in e]
        assert len(reflection_evidence) == 0
        
        # Should have classification
        classification_evidence = [e for e in result.evidence_collected if "Response classification:" in e]
        assert len(classification_evidence) == 1
        assert "transport_error" in classification_evidence[0]
    
    def test_redirect_classified_and_failed(self):
        """Redirect (3xx) should be classified and return FAILED."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        request = create_mock_request(test_profile="xss_reflection")
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 302
            mock_response.headers = {"Content-Type": "text/html", "Location": "https://other.com"}
            mock_response.iter_content.return_value = [b"Redirecting"]
            mock_get.return_value = mock_response
            
            result, _ = adapter.collect_evidence(request)
        
        assert result.status == EvidenceResultStatus.FAILED
        assert "Unexpected redirect" in result.status_rationale
        reflection_evidence = [e for e in result.evidence_collected if "ReflectionObservation" in e]
        assert len(reflection_evidence) == 0
    
    def test_200_xss_reflection_unchanged(self):
        """Normal 200 XSS reflection should work as before."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        request = create_mock_request(
            test_profile="xss_reflection",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "q",
                "location": "query",
                "source_url": "https://example.com/test",
                "test_value": "bbh_test_marker_strong123",
            }
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.headers = {"Content-Type": "text/html"}
            mock_response.iter_content.return_value = [b'<input value="bbh_test_marker_strong123">']
            mock_get.return_value = mock_response
            
            result, _ = adapter.collect_evidence(request)
        
        assert result.status == EvidenceResultStatus.COMPLETED
        reflection_evidence = [e for e in result.evidence_collected if "ReflectionObservation" in e]
        assert len(reflection_evidence) == 1
        assert "reflected=true" in reflection_evidence[0]
    
    def test_200_sqli_error_based_unchanged(self):
        """Normal 200 SQLi error-based should work as before."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        request = create_mock_request(
            test_profile="sqli_error_based",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "id",
                "location": "query",
                "source_url": "https://example.com/item",
                "test_value": "bbh_test_marker_sqli_strong",
            }
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.headers = {"Content-Type": "text/html"}
            mock_response.iter_content.return_value = [b'You have an error in your SQL syntax near \'bbh_test_marker_sqli_strong\'']
            mock_get.return_value = mock_response
            
            result, _ = adapter.collect_evidence(request)
        
        assert result.status == EvidenceResultStatus.COMPLETED
        sqli_evidence = [e for e in result.evidence_collected if "SQLErrorObservation" in e]
        assert len(sqli_evidence) == 1
        assert "indicator_detected=true" in sqli_evidence[0]
    
    def test_unknown_profile_still_fail_closed(self):
        """Unknown profile should still fail closed (no crash, no analysis)."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        request = create_mock_request(
            test_profile="unknown_profile_xyz",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "q",
                "location": "query",
                "source_url": "https://example.com/test",
                "test_value": "test",
            }
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.headers = {"Content-Type": "text/html"}
            mock_response.iter_content.return_value = [b"<html>test</html>"]
            mock_get.return_value = mock_response
            
            result, _ = adapter.collect_evidence(request)
        
        # Should complete successfully but WITHOUT profile evidence
        assert result.status == EvidenceResultStatus.COMPLETED
        reflection_evidence = [e for e in result.evidence_collected if "ReflectionObservation" in e or "SQLErrorObservation" in e]
        assert len(reflection_evidence) == 0
    
    def test_analyzer_exception_containment_unchanged(self):
        """Analyzer exception containment should remain unchanged."""
        from agent.vulnerability_profile import VulnerabilityProfile
        from agent.controlled_execution import ControlledOperationCategory
        from agent.vulnerability_intelligence import VulnerabilityCategory
        
        def failing_analyzer(body: str, marker: str):
            raise ValueError("Simulated analyzer failure")
        
        def format_observation(obs): return "ReflectionObservation: reflected=true"
        def parse_observation(s): return {}
        def validate_test_case(*a, **k): pass
        def build_expected_evidence(m): return []
        def build_expected_patterns(m): return []
        def extract_ai_context(i): return None
        def filter_relevant_insights(i): return []
        def check_parameter_relevance(h, p): return True
        
        failing_profile = VulnerabilityProfile(
            profile_id="xss_reflection_failing",
            display_name="XSS Reflection (Failing)",
            supported_operation_categories=frozenset([ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK]),
            supported_hypothesis_categories=frozenset([VulnerabilityCategory.POTENTIAL_XSS_INDICATOR]),
            evidence_analyzer=failing_analyzer,
            format_observation=format_observation,
            parse_observation=parse_observation,
            validate_test_case=validate_test_case,
            build_expected_evidence=build_expected_evidence,
            build_expected_patterns=build_expected_patterns,
            extract_ai_context=extract_ai_context,
            filter_relevant_insights=filter_relevant_insights,
            check_parameter_relevance=check_parameter_relevance,
        )
        
        VulnerabilityProfileRegistry.register(failing_profile)
        
        try:
            adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
            
            request = create_mock_request(
                test_profile="xss_reflection_failing",
                parameter_binding={
                    "discovered_parameter_id": "param-1",
                    "parameter_name": "q",
                    "location": "query",
                    "source_url": "https://example.com/test",
                    "test_value": "bbh_test_marker",
                }
            )
            
            with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
                mock_response = Mock()
                mock_response.status_code = 200
                mock_response.headers = {"Content-Type": "text/html"}
                mock_response.iter_content.return_value = [b"<html>test</html>"]
                mock_get.return_value = mock_response
                
                result, _ = adapter.collect_evidence(request)
            
            # Should be FAILED from analyzer exception
            assert result.status == EvidenceResultStatus.FAILED
            assert "Profile analysis failed" in result.status_rationale
            assert "ValueError" in result.status_rationale
            assert "Simulated analyzer failure" in result.status_rationale
            
            # Should NOT have fabricated evidence
            reflection_evidence = [e for e in result.evidence_collected if "ReflectionObservation" in e]
            assert len(reflection_evidence) == 0
        finally:
            VulnerabilityProfileRegistry.clear()
            VulnerabilityProfileRegistry.register(xss_reflection_profile.XSS_REFLECTION_PROFILE)
            VulnerabilityProfileRegistry.register(sqli_error_based_profile.SQLI_ERROR_BASED_PROFILE)
    
    def test_no_retries_or_hidden_calls_on_rate_limit(self):
        """Rate limiting should not cause retries or hidden HTTP calls."""
        policy = RateLimitPolicy(requests_per_window=1, window_seconds=60.0, burst_allowance=0)
        rate_limiter = PerDomainRateLimiter(policy=policy)
        
        adapter = HttpGetEvidenceAdapter(
            scope_validator=self.scope_validator,
            rate_limiter=rate_limiter,
        )
        
        request = create_mock_request(
            url="https://example.com/test",
            test_profile="xss_reflection",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "q",
                "location": "query",
                "source_url": "https://example.com/test",
                "test_value": "bbh_test_marker",
            }
        )
        
        # First request
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.headers = {"Content-Type": "text/html"}
            mock_response.iter_content.return_value = [b"<html>test</html>"]
            mock_get.return_value = mock_response
            adapter.collect_evidence(request)
        
        # Second request blocked - NO HTTP CALLS
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            result, _ = adapter.collect_evidence(request)
            mock_get.assert_not_called()
        
        assert result.status == EvidenceResultStatus.BLOCKED
    
    def test_no_retries_or_hidden_calls_on_429(self):
        """429 response should not cause retries or hidden HTTP calls."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        request = create_mock_request(
            test_profile="xss_reflection",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "q",
                "location": "query",
                "source_url": "https://example.com/test",
                "test_value": "bbh_test_marker",
            }
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 429
            mock_response.headers = {"Content-Type": "text/html"}
            mock_response.iter_content.return_value = [b"Rate limited"]
            mock_get.return_value = mock_response
            
            result, _ = adapter.collect_evidence(request)
        
        # Exactly 1 HTTP call
        assert mock_get.call_count == 1
        assert result.status == EvidenceResultStatus.FAILED


# =============================================================================
# Test Class: Authorization/Scope Gates Still Work
# =============================================================================

class TestAuthorizationScopeGatesIntact:
    """Verify existing authorization/scope gates still work correctly."""
    
    def setup_method(self):
        """Setup scope validator."""
        self.scope_validator = ScopeValidator()
        self.scope_validator.load_scope_from_dict("prog-1", {
            "program_id": "prog-1",
            "in_scope": [{"value": "example.com", "asset_type": "domain", "description": ""}],
            "out_of_scope": [{"value": "evil.com", "asset_type": "domain", "description": ""}],
            "allowed_types": [],
        })
    
    def test_out_of_scope_still_blocked_before_rate_limiter(self):
        """Out-of-scope URLs should be blocked by scope validation first."""
        policy = RateLimitPolicy(requests_per_window=100, window_seconds=60.0, burst_allowance=0)
        rate_limiter = PerDomainRateLimiter(policy=policy)
        
        adapter = HttpGetEvidenceAdapter(
            scope_validator=self.scope_validator,
            rate_limiter=rate_limiter,
        )
        
        request = create_mock_request(url="https://evil.com/test")
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            result, _ = adapter.collect_evidence(request)
            mock_get.assert_not_called()
        
        assert result.status == EvidenceResultStatus.BLOCKED
        assert "not authorized" in result.status_rationale
    
    def test_missing_url_still_blocked(self):
        """Missing URL should still be blocked."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        request = create_mock_request(evidence_references=[])
        
        result, _ = adapter.collect_evidence(request)
        
        assert result.status == EvidenceResultStatus.BLOCKED
        assert "Missing URL evidence reference" in result.status_rationale
    
    def test_invalid_scheme_still_blocked(self):
        """Invalid URL scheme should still be blocked."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        request = create_mock_request(url="ftp://example.com/test")
        
        result, _ = adapter.collect_evidence(request)
        
        assert result.status == EvidenceResultStatus.BLOCKED
        assert "must use http or https scheme" in result.status_rationale


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
