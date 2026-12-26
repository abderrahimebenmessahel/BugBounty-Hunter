from unittest.mock import Mock
import time
from unittest import mock

from agent.http_get_evidence_adapter import (
    HttpGetEvidenceAdapter, PerDomainRateLimiter, RateLimitPolicy,
    ResponseClassification, ResponseClassifier,
)


def test_transport_uses_transparent_standard_headers_not_browser_impersonation():
    headers = HttpGetEvidenceAdapter.DEFAULT_REQUEST_HEADERS
    assert set(("User-Agent", "Accept", "Accept-Language")) <= set(headers)
    assert "BugBounty-Hunter" in headers["User-Agent"]
    assert "Mozilla" not in headers["User-Agent"]


def test_cdn_tracing_header_alone_is_not_a_challenge():
    """A CDN tracing id proves the delivery tier, not a challenge.

    CF-Ray is emitted on ordinary Cloudflare-backed 2xx/404/5xx responses, so
    it can never be the sole basis for a waf_challenge label.  The response is
    still fail-closed with respect to analysis: TRANSPORT_ERROR evidence is
    recorded but never fed to a vulnerability profile.
    """
    response = Mock(status_code=403, headers={"CF-Ray": "fixture"})
    assert ResponseClassifier().classify(response, "access denied") is ResponseClassification.TRANSPORT_ERROR


def test_cdn_tracing_header_on_json_api_error_is_a_transport_error():
    """The Whatnot case: 404 JSON behind Cloudflare is an API error."""
    response = Mock(status_code=404, headers={
        "CF-Ray": "8f0c1e2a3b4c5d6e-HRE",
        "Content-Type": "application/json; charset=utf-8",
        "Server": "cloudflare",
    })
    assert ResponseClassifier().classify(
        response, '{"errors":{"message":"Not Found"}}') is ResponseClassification.TRANSPORT_ERROR


def test_explicit_challenge_header_is_still_a_challenge():
    response = Mock(status_code=403, headers={
        "cf-mitigated": "challenge", "CF-Ray": "8f0c1e2a3b4c5d6e-HRE"})
    assert ResponseClassifier().classify(response, "") is ResponseClassification.WAF_CHALLENGE


def test_challenge_page_prose_in_html_is_a_challenge():
    response = Mock(status_code=503, headers={"Content-Type": "text/html"})
    assert ResponseClassifier().classify(
        response, "<html>Checking your browser before accessing</html>") is ResponseClassification.WAF_CHALLENGE


def test_retry_after_creates_local_backoff_without_retrying():
    clock = [100.0]
    limiter = PerDomainRateLimiter(RateLimitPolicy(4, 60.0, 0), time_source=lambda: clock[0])
    assert limiter.try_acquire("example.test")[0]
    limiter.register_server_backoff("example.test", 30)
    allowed, reason = limiter.try_acquire("example.test")
    assert not allowed and "backoff active" in reason
    clock[0] += 31
    assert limiter.try_acquire("example.test")[0]


def test_adapter_default_rate_limiter_spaces_requests_without_a_burst():
    """The canonical adapter's default policy permits one request per 15s."""
    clock = [0.0]
    limiter = PerDomainRateLimiter(
        RateLimitPolicy(4, 60.0, 0, minimum_interval_seconds=15.0),
        time_source=lambda: clock[0],
    )
    assert limiter.try_acquire("example.test")[0]
    allowed, reason = limiter.try_acquire("example.test")
    assert not allowed
    assert "Minimum request interval active" in reason
    clock[0] = 15.0
    assert limiter.try_acquire("example.test")[0]


def test_rate_limiter_does_not_refill_the_same_elapsed_time_twice():
    clock = [0.0]
    limiter = PerDomainRateLimiter(RateLimitPolicy(2, 60.0, 0), time_source=lambda: clock[0])
    assert limiter.try_acquire("example.test")[0]
    assert limiter.try_acquire("example.test")[0]
    clock[0] = 30.0
    assert limiter.try_acquire("example.test")[0]
    assert not limiter.try_acquire("example.test")[0]


def test_adapter_rejects_unbounded_or_invalid_transport_limits():
    import pytest
    for timeout in (0, -1, float("inf"), 31):
        with pytest.raises(ValueError):
            HttpGetEvidenceAdapter(timeout=timeout)
    with pytest.raises(ValueError):
        HttpGetEvidenceAdapter(max_body_preview=0)
    with pytest.raises(ValueError):
        HttpGetEvidenceAdapter(max_response_size=0)


def test_live_discovery_requires_exact_preapproved_seed_before_transport():
    from agent.dynamic_discovery import (DynamicDiscoveryEngine, NavigationPolicy,
        SessionLifecyclePolicy, SingleActiveSessionGuard)
    from agent.live_authorization import validate_live_authorization
    from agent.live_dynamic_discovery import LiveDynamicDiscoveryError, LiveDynamicDiscoveryRunner
    from agent.mission_control import (MissionPlan, MissionProvenance,
        MissionStateEnum, create_live_mission_state, derive_mission_id,
        transition_mission_state)
    from agent.controlled_evidence import ControlledEvidenceExecutor
    from agent.mission_execution_ledger import MissionExecutionLedger
    from scope_validator import ScopeValidator
    auth = validate_live_authorization("p", "tc", "http_get_evidence_check", "example.test", "human-record",
        allowed_paths=("/",), human_approval_recorded=True, max_requests=1,
        expiration_epoch=int(time.time()) + 60)
    scope = ScopeValidator()
    policy = NavigationPolicy(frozenset({"example.test"}))
    engine = DynamicDiscoveryEngine(program_id="p", scope_validator=scope, navigation_policy=policy,
        lifecycle_policy=SessionLifecyclePolicy(1, 1, 1, 1, 1, 1, 10), session_guard=SingleActiveSessionGuard())
    plan = MissionPlan(derive_mission_id("p", "https://example.test/", MissionProvenance.LIVE_REAL), "p", "https://example.test/", "exact scope", MissionProvenance.LIVE_REAL, {"max_requests": 1}, ("stop",), "operator")
    state = create_live_mission_state(plan)
    for next_state in (MissionStateEnum.APPROVAL_REQUIRED, MissionStateEnum.APPROVED, MissionStateEnum.AUTHORIZATION_REQUIRED, MissionStateEnum.AUTHORIZED, MissionStateEnum.EXECUTABLE):
        state = transition_mission_state(state, next_state, "approved")
    with mock.patch("agent.http_get_evidence_adapter.requests.get") as get:
        with __import__("pytest").raises(LiveDynamicDiscoveryError):
            LiveDynamicDiscoveryRunner(
                auth, engine, state, ControlledEvidenceExecutor(), (),
                MissionExecutionLedger(__import__("tempfile").mkdtemp()))
    get.assert_not_called()
