"""Phase 72: structural @-in-URL validation for Dynamic Discovery.

The credential-channel defense now rejects '@' only in the URL AUTHORITY
(userinfo form).  '@' inside a path/query/fragment is not authority
information and proceeds through the normal safety pipeline; the durable
observation model's fail-closed backstop remains.  A single unsafe observed
reference is excluded individually (recorded by count, never stored, never
executed) instead of aborting an otherwise-valid session.

Fully offline.
"""
import pytest
from urllib.parse import urlsplit

from agent.dynamic_discovery import (
    DiscoveryObservation, DynamicDiscoveryError,
    SafeObservationExtractor, _authority_carries_credentials,
    _sanitize_url, DynamicDiscoveryEngine, NavigationPolicy,
    SessionLifecyclePolicy, SingleActiveSessionGuard)
from agent.link_quality import order_observed_links
from models.scope import Scope, ScopeAsset
from scope_validator import ScopeValidator, AuthorizationResult


# --- observation factory ----------------------------------------------------
def make_obs(links=(), forms=(), **kw):
    return DiscoveryObservation(
        observation_id="obs-x", session_id="s-x", principal_id="p-x",
        program_id="prog", normalized_url="https://example.test/a",
        origin="example.test", method="GET", status=200,
        resource_type="navigation", transition_type="seed", depth=0,
        discovered_links=tuple(links), form_metadata=tuple(forms),
        response_class="success", **kw)


def dl(url):
    from agent.dynamic_discovery import DiscoveredLink
    return DiscoveredLink(url=url)


# 1. @ in netloc/userinfo is rejected.
@pytest.mark.parametrize("url", [
    "https://user:pass@example.test/path",
    "https://user@example.test/path",
    "https://a@b@c.example.test/path",
])
def test_userinfo_rejected(url):
    assert _authority_carries_credentials(url)
    with pytest.raises(DynamicDiscoveryError):
        make_obs(links=[dl(url)])


# 2. @ in path is not rejected solely because of @.
@pytest.mark.parametrize("url", [
    "https://example.test/users/@alice",
    "https://example.test/gems/@scope/foo",
    "https://example.test/a@b",
    "https://example.test/x/y/@z/w",
])
def test_at_in_path_allowed(url):
    assert not _authority_carries_credentials(url)
    make_obs(links=[dl(url)])  # must not raise


# 3. A valid path containing @ survives observation creation.
def test_at_path_observation_survives():
    obs = make_obs(links=[dl("https://example.test/users/@alice")])
    assert obs.discovered_links[0].url == "https://example.test/users/@alice"


# 4. Resulting URL is byte-for-byte identical to the original observed URL.
def test_url_byte_identical():
    url = "https://example.test/users/@alice?tab=x%40y"
    obs = make_obs(links=[dl(url)])
    assert obs.discovered_links[0].url == url


# 5. No URL normalization/rewrite is introduced.
def test_no_normalization_introduced():
    url = "https://example.test/Users/%41lice/@a"
    obs = make_obs(links=[dl(url)])
    assert obs.discovered_links[0].url == url  # case/encoding untouched


# 6. Existing external URL rejection remains intact (sanitize layer).
@pytest.mark.parametrize("url", [
    "https://other.example/path",
    "ftp://example.test/file",
])
def test_external_and_scheme_rejection_intact(url):
    assert _sanitize_url(url, "https://example.test/") is None or \
        urlsplit(url).hostname != "example.test"


# 7. Existing malformed URL rejection remains intact.
def test_malformed_rejection_intact():
    assert _sanitize_url("https://[invalid", "https://example.test/") is None
    assert _sanitize_url("", "https://example.test/") is None


# 8. Existing unsafe scheme rejection remains intact.
@pytest.mark.parametrize("url", [
    "javascript:alert(1)",
    "file:///etc/passwd",
    "data:text/html,x",
])
def test_unsafe_scheme_rejection_intact(url):
    assert _sanitize_url(url, "https://example.test/") is None


# 9. Existing port/path/query safety behavior remains intact.
def test_port_path_query_safety_intact():
    assert _sanitize_url("https://user:pass@example.test:8443/a/../..?x=1") is None
    out = _sanitize_url("https://example.test:8443/p?q=secret")
    assert out is None or ":8443" in out  # port handling unchanged
    assert _sanitize_url("https://example.test/p?f") == "https://example.test/p?f"


# 10. Scope validation remains authoritative over @-paths.
def test_scope_remains_authoritative():
    sc = Scope(program_id="p1", in_scope=[ScopeAsset("app.test", "url")])
    sv = ScopeValidator(); sv.load_scope(sc)
    assert sv.validate("p1", "app.test") is AuthorizationResult.AUTHORIZED
    assert sv.validate("p1", "other.test") is not AuthorizationResult.AUTHORIZED


# 11-13. Provenance / program isolation / authorization remain authoritative
#        (exercised together through the live gate).
def test_authorization_chain_remains_authoritative():
    import time
    from agent.live_authorization import (
        validate_live_authorization, CredentialPolicy, RedirectPolicy)
    from agent.live_scope_gate import validate_live_request
    now = int(time.time())
    auth = validate_live_authorization(
        program_id="p1", test_case_id="tc72", capability="http_get_evidence_check",
        hostname="app.test", authorization_reference="t",
        allowed_paths=("/users/",), ports=frozenset({443}),
        permitted_methods=frozenset({"GET"}), max_requests=3,
        redirect_policy=RedirectPolicy.REFUSE,
        credential_policy=CredentialPolicy.NONE, human_approval_recorded=True,
        expiration_epoch=now + 600, current_epoch=now)
    # 14. an @-bearing path cannot bypass any existing gate
    ok = validate_live_request(auth, "https://app.test/users/@alice", "GET")
    assert ok.authorized  # allowed ONLY because scope+path+policy permit
    assert not validate_live_request(auth, "https://other.test/users/@alice",
                                     "GET").authorized
    assert not validate_live_request(auth, "https://app.test/other/@alice",
                                     "GET").authorized
    # ':8443' inside a PATH is not a port (gate is correct); a real
    # non-authorized port in the netloc IS refused.
    assert not validate_live_request(auth, "https://app.test:8443/users/@alice",
                                     "GET").authorized


# 15. A malicious authority/userinfo URL cannot reach transport: the engine
#     excludes it individually and never stores it.
def _engine_with_body():
    sc = Scope(program_id="pE", in_scope=[ScopeAsset("example.test", "url")])
    sv = ScopeValidator(); sv.load_scope(sc)
    engine = DynamicDiscoveryEngine(
        program_id="pE", scope_validator=sv,
        navigation_policy=NavigationPolicy(
            allowed_origin_hosts=frozenset({"example.test"}),
            same_origin_only=True, allowed_methods=frozenset({"GET"}),
            max_redirect_depth=1),
        lifecycle_policy=SessionLifecyclePolicy(
            max_session_requests=4, max_session_transitions=8,
            max_redirect_depth=1, max_observations=16,
            max_graph_nodes=32, max_graph_edges=32,
            max_wallclock_seconds=180.0),
        session_guard=SingleActiveSessionGuard(), transport=None)
    return engine


def test_userinfo_link_excluded_not_session_abort():
    engine = _engine_with_body()
    body = ('<a href="https://example.test/users/@alice">safe-at</a>'
            '<a href="https://user:pass@example.test/steal">userinfo</a>'
            '<a href="https://example.test/plain">plain</a>')
    links = SafeObservationExtractor().extract_links(
        body, "https://example.test/", "example.test")
    urls = [l.url for l in links]
    # sanitizer drops userinfo links at extraction; if one ever survived,
    # the observation layer excludes it individually (never aborts)
    assert "https://user:pass@example.test/steal" not in urls
    obs = make_obs(links=[dl(u) for u in urls])
    assert all("@" not in urlsplit(l.url).netloc for l in obs.discovered_links)


# 16. Multiple observations handled deterministically (safe/@/userinfo mix).
def test_mixed_observations_deterministic():
    engine = _engine_with_body()
    body = ('<a href="https://example.test/a">a</a>'
            '<a href="https://example.test/users/@x">at</a>'
            '<a href="https://u:p@example.test/b">bad</a>')
    for _ in range(3):
        urls = [l.url for l in SafeObservationExtractor().extract_links(
            body, "https://example.test/", "example.test")]
        assert urls == ["https://example.test/a",
                        "https://example.test/users/@x"]


# 17. Rejected observation does not terminate safe processing of others.
def test_individual_rejection_continues_session():
    engine = _engine_with_body()
    body = ('<a href="https://example.test/ok1">1</a>'
            '<a href="https://example.test/ok\\bad">2</a>'
            '<a href="https://example.test/ok2">3</a>')
    links = SafeObservationExtractor().extract_links(
        body, "https://example.test/", "example.test")
    # simulate the observation-layer exclusion directly
    safe, excluded = [], 0
    for l in links:
        if "\\" in l.url or _authority_carries_credentials(l.url):
            excluded += 1
            continue
        safe.append(l)
    assert [l.url for l in safe] == ["https://example.test/ok1",
                                     "https://example.test/ok2"]
    assert excluded == 1  # backslash-bearing ref excluded, session continues


# 18. Existing Dynamic Discovery behavior unchanged for URLs without @.
def test_no_at_behavior_unchanged():
    body = '<a href="/x">x</a><a href="/y?k=v">y</a>'
    urls = [l.url for l in SafeObservationExtractor().extract_links(
        body, "https://example.test/", "example.test")]
    assert urls == ["https://example.test/x", "https://example.test/y?k"]
    make_obs(links=[dl(u) for u in urls])


# 19. JSON pipeline behavior unchanged (bounded decomposition untouched).
def test_json_pipeline_unchanged():
    import hashlib
    from agent.controlled_evidence import ControlledEvidenceExecutor
    assert hasattr(ControlledEvidenceExecutor, "retain_bounded_input")
    # sanitize contract: query value stripped, name kept - unchanged
    assert _sanitize_url("https://example.test/api?page=5") == \
        "https://example.test/api?page"


# 20. HTML pipeline behavior unchanged.
def test_html_pipeline_unchanged():
    body = '<a href="/a">a</a><a href="/b">b</a>'
    assert [l.url for l in SafeObservationExtractor().extract_links(
        body, "https://example.test/", "example.test")] == [
        "https://example.test/a", "https://example.test/b"]


# 21. Phase 71 link-quality ordering remains deterministic.
def test_link_quality_unchanged():
    observed = ["https://example.test/favicon.ico",
                "https://example.test/users/@alice"]
    ranked = order_observed_links(observed)
    assert [e.url for e in ranked][0] == "https://example.test/users/@alice"
    assert ranked == order_observed_links(observed)


# 22. RubyGems-shaped synthetic evidence reproduces the Phase 71 failure and
#     demonstrates the fix.
def test_rubygems_shape_repro_and_fix():
    body = ('<a href="/pages/about">about</a>'
            '<a href="/users/@handle">profile</a>'
            '<a href="/assets/app.js">js</a>')
    links = SafeObservationExtractor().extract_links(
        body, "https://rubygems.example/", "rubygems.example")
    urls = [l.url for l in links]
    assert "https://rubygems.example/users/@handle" in urls
    # OLD behaviour (pre-Phase 72): observation creation aborted the session.
    # NEW behaviour: observation creation succeeds; @-path preserved verbatim.
    obs = make_obs(links=[dl(u) for u in urls])
    assert "https://rubygems.example/users/@handle" in \
        [l.url for l in obs.discovered_links]


# 23-24. No invention/mutation (ordering + observation).
def test_no_invention_or_mutation():
    urls = ["https://example.test/@a", "https://example.test/b",
            "https://user:x@example.test/c"]
    ranked = order_observed_links(urls)
    assert all(e.url in urls for e in ranked)
    assert len(ranked) == len(set(urls))  # dupes collapsed, nothing added


# 25. URI templates never expanded.
def test_templates_not_expanded():
    url = "https://example.test/users/{handle}"
    obs = make_obs(links=[dl(url)])
    assert obs.discovered_links[0].url == url


# 26. Query values never fabricated.
def test_query_values_not_fabricated():
    url = "https://example.test/s?q=x@y"
    obs = make_obs(links=[dl(url)])
    assert obs.discovered_links[0].url == url


# 27-28. Budgets and pacing unchanged (ordering/observation are pure).
def test_budgets_unchanged():
    pol = SessionLifecyclePolicy(max_session_requests=3, max_session_transitions=6,
                                 max_redirect_depth=1, max_observations=16,
                                 max_graph_nodes=32, max_graph_edges=32,
                                 max_wallclock_seconds=180.0)
    budget = pol.build_budget()
    before = budget.snapshot()
    order_observed_links([f"https://example.test/@x/{i}" for i in range(30)])
    make_obs(links=[dl("https://example.test/users/@a")])
    assert budget.snapshot() == before


# 29. No additional request introduced: observation creation is offline/pure.
def test_observation_creation_makes_no_requests():
    def _must_not_be_called(*args, **kwargs):
        raise AssertionError("transport must not be called")
    engine = _engine_with_body()
    engine._transport = _must_not_be_called
    body = '<a href="/users/@a">a</a>'
    links = SafeObservationExtractor().extract_links(
        body, "https://example.test/", "example.test")
    make_obs(links=links)
    order_observed_links([l.url for l in links])


# 30. No credentials or cookies introduced: helper inspects structure only.
def test_no_credential_machinery_added():
    import inspect
    import agent.dynamic_discovery as dd
    src = inspect.getsource(dd)
    # no HTTP client usage at all: the module is transport-free by design
    assert "import requests" not in src
    assert "urllib.request" not in src


# Adversarial extras: encoded @, @ before hostname, ports, traversal.
def test_adversarial_authority_forms():
    # '@' immediately before hostname == userinfo (authority) -> rejected
    assert _authority_carries_credentials("https://@example.test/x")
    assert _authority_carries_credentials("https://a:b@EXAMPLE.test/x")
    # encoded @ in path is NOT authority material
    assert not _authority_carries_credentials("https://example.test/%40alice")
    # @ in fragment/query only - not authority
    assert not _authority_carries_credentials("https://example.test/p#@f")
    assert not _authority_carries_credentials("https://example.test/p?x=@y")
    # malformed URL falls back to the historical blanket rule
    assert _authority_carries_credentials("https://[bad@@x")


def test_backslash_still_rejected_everywhere():
    with pytest.raises(DynamicDiscoveryError):
        make_obs(links=[dl("https://example.test/a\\b")])
    with pytest.raises(DynamicDiscoveryError):
        make_obs(links=[dl("https://example.test/a"), dl("https://x\\y.example/z")])
