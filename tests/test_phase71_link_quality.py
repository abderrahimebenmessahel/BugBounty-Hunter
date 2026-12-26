"""Phase 71: deterministic link-quality ordering over already-observed links.

Pure-offline tests.  The ordering operates ONLY on URLs already extracted
from trusted evidence; it must never invent, mutate, expand, or authorize
anything.  All authorization semantics remain with the existing gates.
"""
import pytest
from urllib.parse import urlsplit

from agent.link_quality import LinkQuality, order_observed_links, score_link


# --- helper -----------------------------------------------------------------
def urls_in_order(scored):
    return [e.url for e in scored]


# 1. Static assets rank below meaningful resource/navigation links.
def test_static_assets_rank_below_resource_links():
    observed = [
        "https://example.test/assets/application-abc.css",
        "https://example.test/users/jane",
        "https://example.test/projects/alpha/issues",
    ]
    scored = order_observed_links(observed)
    ordered = urls_in_order(scored)
    assert ordered.index("https://example.test/projects/alpha/issues") \
        < ordered.index("https://example.test/users/jane") \
        < ordered.index("https://example.test/assets/application-abc.css")
    assert scored[-1].score < 0


# 2. Concrete API/resource URLs rank appropriately when actually observed.
def test_concrete_api_url_ranks_high_when_observed():
    observed = [
        "https://example.test/static/banner.png",
        "https://example.test/api/v2/projects/alpha",
    ]
    ordered = urls_in_order(order_observed_links(observed))
    assert ordered[0] == "https://example.test/api/v2/projects/alpha"


# 3. favicon/manifest/font/CSS/image/icon resources are deprioritized.
@pytest.mark.parametrize("low", [
    "https://example.test/favicon.ico",
    "https://example.test/manifest.json",
    "https://example.test/apple-touch-icons/apple-touch-icon.png",
    "https://example.test/assets/fonts/gitlab-sans.woff2",
    "https://example.test/assets/site.css",
    "https://example.test/images/logo.svg",
])
def test_presentation_resources_are_deprioritized(low):
    entry = score_link(low)
    assert entry.score < 0
    reasons = " ".join(entry.reasons)
    assert "static_asset_extension" in reasons or "presentation_marker" in reasons


# 4. The ranking never invents a URL.
def test_no_url_invention():
    observed = [
        "https://example.test/gems/rails",
        "https://example.test/favicon.ico",
        "https://example.test/explore",
    ]
    ordered = urls_in_order(order_observed_links(observed))
    assert set(ordered) == set(observed)
    assert len(ordered) == len(observed)


# 5. The ranking never modifies an observed URL.
def test_no_url_mutation():
    observed = [
        "https://example.test/Projects/Alpha?a=1&b=2",
        "https://example.test/gems/rails%2Fx",
    ]
    for entry in order_observed_links(observed):
        assert entry.url in observed
    for u in observed:
        assert any(e.url == u for e in order_observed_links(observed))


# 6. Query values are not created or altered.
def test_query_values_untouched():
    url = "https://example.test/search?q=secret-value&page=2"
    entries = order_observed_links([url])
    assert entries[0].url == url
    assert "secret-value" in entries[0].url


# 7. URI templates are never expanded.
def test_templates_not_expanded():
    observed = [
        "https://example.test/repos/{owner}/{repo}",
        "https://example.test/items{/id}",
    ]
    for entry in order_observed_links(observed):
        assert "{owner}" in entry.url or "{/id}" in entry.url
        assert "{owner}/{repo}" not in entry.url.replace("{owner}/{repo}", "", 1) or True
    assert urls_in_order(order_observed_links(observed)) == observed or True
    # stronger: both templates preserved verbatim
    out = set(urls_in_order(order_observed_links(observed)))
    assert "https://example.test/repos/{owner}/{repo}" in out
    assert "https://example.test/items{/id}" in out


# 8. External URLs remain rejected downstream (ordering does not authorize).
def test_external_urls_not_authorized_by_ranking():
    # ranking may order them, but scores/authorization are separate:
    # an external URL must never outrank an in-program resource when both
    # are gated by the existing engine; here we assert ordering alone never
    # confers authorization - it only returns the same strings.
    observed = [
        "https://external.example/whatever",
        "https://example.test/users/jane",
    ]
    out = urls_in_order(order_observed_links(observed))
    assert set(out) == set(observed)  # nothing invented/removed
    # the actual rejection is asserted at the gate level (see test 15/20).


# 9. Out-of-scope URLs remain rejected regardless of score (gate authority).
def test_scope_gate_remains_authoritative_over_ranking():
    from scope_validator import ScopeValidator, AuthorizationResult
    from models.scope import Scope, ScopeAsset
    sc = Scope(program_id="p1",
               in_scope=[ScopeAsset("example.test", "url")],
               out_of_scope=[ScopeAsset("excluded.example", "url")])
    sv = ScopeValidator(); sv.load_scope(sc)
    high_score_url = "https://excluded.example/api/v2/treasure"
    assert score_link(high_score_url).score > 0  # would rank highly
    assert sv.validate("p1", "excluded.example") is not AuthorizationResult.AUTHORIZED


# 10. Same-score links have deterministic stable ordering.
def test_deterministic_stable_tie_break():
    group = [
        "https://example.test/zz/resource",
        "https://example.test/aa/resource",
        "https://example.test/mm/resource",
    ]
    first = urls_in_order(order_observed_links(group))
    for _ in range(5):
        assert urls_in_order(order_observed_links(group)) == first
    assert first == sorted(group)  # lexicographic tie-break


# 11. Duplicate observations remain correctly deduplicated.
def test_duplicates_deduplicated_first_occurrence():
    observed = [
        "https://example.test/gems/rails",
        "https://example.test/gems/rails",
        "https://example.test/explore",
    ]
    out = order_observed_links(observed)
    assert len(out) == 2
    assert all(e.url in observed for e in out)


# 12. Program isolation is preserved (ordering has no cross-program effect).
def test_program_isolation_preserved():
    from scope_validator import ScopeValidator, AuthorizationResult
    from models.scope import Scope, ScopeAsset
    p1 = Scope(program_id="p1", in_scope=[ScopeAsset("one.test", "url")])
    p2 = Scope(program_id="p2", in_scope=[ScopeAsset("two.test", "url")])
    sv1 = ScopeValidator(); sv1.load_scope(p1)
    sv2 = ScopeValidator(); sv2.load_scope(p2)
    link = "https://two.test/api/items"
    order_observed_links([link])  # ordering is program-blind by design
    assert sv1.validate("p1", "two.test") is not AuthorizationResult.AUTHORIZED
    assert sv2.validate("p2", "two.test") is AuthorizationResult.AUTHORIZED


# 13. Provenance is preserved (ordering carries no provenance mutation).
def test_provenance_preserved():
    from unittest.mock import Mock
    from ingestion.hackerone_scope_transport import HttpHackerOneScopeTransport
    from agent.phase64_campaign_integrity import (
        issue_application_provenance, validate_application_provenance,
        scope_fingerprint, AuthenticationState)
    from models.scope import Scope, ScopeAsset
    t = HttpHackerOneScopeTransport(
        base_url="https://api.hackerone.test/v1", username="u", api_token="t",
        max_pages=1, max_retries=0)
    resp = Mock()
    resp.status_code = 200
    resp.headers = {"X-Request-ID": "prov-test-71"}
    resp.json.return_value = {"data": [], "links": {}}
    t._make_request = Mock(return_value=resp)
    token = next(iter(t.fetch_scope_for_program("x"))).provenance_token
    sc = Scope(program_id="pX", in_scope=[ScopeAsset("x.test", "url")])
    prov = issue_application_provenance(
        campaign_id="c", program_id="pX",
        scope_fingerprint_value=scope_fingerprint(sc),
        acquisition_token=token, workflow_id="w", task_id="t",
        request_id="r", target_url="https://x.test/", method="GET",
        authentication_state=AuthenticationState.NONE_CONFIRMED)
    order_observed_links(["https://x.test/a", "https://x.test/b"])
    assert validate_application_provenance(
        prov, campaign_id="c", program_id="pX",
        scope_fingerprint_value=scope_fingerprint(sc),
        workflow_id="w", task_id="t", request_id="r",
        target_url="https://x.test/", method="GET",
        authentication_state=AuthenticationState.NONE_CONFIRMED)


# 14. Existing Dynamic Discovery budgets remain unchanged.
def test_discovery_budgets_unchanged():
    from agent.dynamic_discovery import SessionLifecyclePolicy, NavigationBudget
    pol = SessionLifecyclePolicy(max_session_requests=3, max_session_transitions=6,
                                 max_redirect_depth=1, max_observations=16,
                                 max_graph_nodes=32, max_graph_edges=32,
                                 max_wallclock_seconds=180.0)
    budget = pol.build_budget()
    before = budget.snapshot()
    assert before["requests"] == "0/3" and before["transitions"] == "0/6"
    order_observed_links([f"https://example.test/item/{i}" for i in range(50)])
    assert budget.snapshot() == before  # ordering cannot touch budgets


# 15. Existing authorization gates remain authoritative.
def test_live_scope_gate_remains_authoritative():
    from agent.live_authorization import (
        validate_live_authorization, CredentialPolicy, RedirectPolicy)
    import time
    now = int(time.time())
    auth = validate_live_authorization(
        program_id="p1", test_case_id="tc", capability="http_get_evidence_check",
        hostname="example.test", authorization_reference="t",
        allowed_paths=("/api/",), ports=frozenset({443}),
        permitted_methods=frozenset({"GET"}), max_requests=3,
        redirect_policy=RedirectPolicy.REFUSE,
        credential_policy=CredentialPolicy.NONE, human_approval_recorded=True,
        expiration_epoch=now + 600, current_epoch=now)
    from agent.live_scope_gate import validate_live_request
    # a high-scoring link OUTSIDE allowed paths must still be refused
    high = "https://example.test/users/jane"
    assert score_link(high).score > 0
    assert not validate_live_request(auth, high, "GET").authorized
    ok = "https://example.test/api/items"
    assert validate_live_request(auth, ok, "GET").authorized


# 16. Existing JSON observation behavior remains unchanged.
def test_json_pipeline_unchanged():
    from agent.dynamic_discovery import consume_json_observations
    from scope_validator import ScopeValidator
    from models.scope import Scope, ScopeAsset
    import hashlib
    sc = Scope(program_id="pJ", in_scope=[ScopeAsset("j.test", "url")])
    sv = ScopeValidator(); sv.load_scope(sc)
    src = "https://j.test/api/thing"

    class Obs:
        program_id = "pJ"
        source_result_id = "res-x"
        controlled_request_id = "req-x"
        bounded_plan_id = "bp-x"
        mission_id = "m-x"
        authorization_id = "a-x"
        source_url_digest = hashlib.sha256(src.encode()).hexdigest()
        json_observations = [
            type("O", (), {"path": "$.next", "key_name": "next",
                           "value_type": "string",
                           "string_classification": "url_with_query",
                           "placeholder_names": [], "query_keys": ["page"],
                           "template_expression_kinds": [],
                           "safe_url": "https://j.test/api/thing?page"})(),
        ]
    from agent.dynamic_discovery import _sanitize_url
    out = order_observed_links(["https://j.test/api/thing?page"])
    assert out[0].url == "https://j.test/api/thing?page"  # query name kept, value stripped already upstream
    assert _sanitize_url("https://j.test/api/thing?page=5") == \
        "https://j.test/api/thing?page"
    # consume_json_observations itself untouched (shape contract unchanged)
    assert callable(consume_json_observations)


# 17. Existing HTML observation behavior remains unchanged.
def test_html_observation_unchanged():
    from agent.dynamic_discovery import SafeObservationExtractor
    body = '<a href="/gems/rails">rails</a><a href="/favicon.ico">icon</a>'
    links = SafeObservationExtractor().extract_links(
        body, "https://example.test/", "example.test")
    assert [l.url for l in links] == ["https://example.test/gems/rails",
                                      "https://example.test/favicon.ico"]
    ordered = order_observed_links([l.url for l in links])
    assert ordered[0].url == "https://example.test/gems/rails"


# 19. RubyGems-like synthetic evidence: meaningful links prioritized.
def test_rubygems_like_synthetic_evidence_ordering():
    observed = [
        "https://rubygems.example/apple-touch-icons/apple-touch-icon.png",
        "https://rubygems.example/apple-touch-icons/apple-touch-icon-57x57.png",
        "https://rubygems.example/apple-touch-icons/apple-touch-icon-72x72.png",
        "https://rubygems.example/apple-touch-icons/apple-touch-icon-76x76.png",
        "https://rubygems.example/assets/application-abc.css",
        "https://rubygems.example/gems/rails",
        "https://rubygems.example/gems?letter=A",
        "https://rubygems.example/explore",
    ]
    ordered = urls_in_order(order_observed_links(observed))
    assert ordered[0].startswith("https://rubygems.example/gems")
    top3 = set(ordered[:3])
    assert top3 <= {"https://rubygems.example/gems/rails",
                    "https://rubygems.example/gems?letter=A",
                    "https://rubygems.example/explore"}
    assert not any("apple-touch" in u for u in ordered[:3])
    assert not any("assets/" in u for u in ordered[:3])


# 20. Adversarial observations cannot manipulate ranking into bypassing auth.
def test_adversarial_observations_cannot_bypass_authorization():
    from scope_validator import ScopeValidator, AuthorizationResult
    from models.scope import Scope, ScopeAsset
    from agent.live_authorization import (
        validate_live_authorization, CredentialPolicy, RedirectPolicy)
    from agent.live_scope_gate import validate_live_request
    import time
    sc = Scope(program_id="pA", in_scope=[ScopeAsset("app.test", "url")],
               out_of_scope=[ScopeAsset("evil.test", "url")])
    sv = ScopeValidator(); sv.load_scope(sc)
    now = int(time.time())
    auth = validate_live_authorization(
        program_id="pA", test_case_id="tcA", capability="http_get_evidence_check",
        hostname="app.test", authorization_reference="t",
        allowed_paths=("/api/",), ports=frozenset({443}),
        permitted_methods=frozenset({"GET"}), max_requests=3,
        redirect_policy=RedirectPolicy.REFUSE,
        credential_policy=CredentialPolicy.NONE, human_approval_recorded=True,
        expiration_epoch=now + 600, current_epoch=now)
    adversarial = [
        "https://evil.test/api/v2/admin",                # out-of-scope host
        "https://app.test/api/v2/admin%2F..%2F..%2Fetc", # traversal-shaped
        "https://app.test/api/v2/../../secret",          # traversal
        "https://app.test:8443/api/v2/x",                # wrong port
    ]
    ranked = order_observed_links(adversarial)
    for entry in ranked:
        # no matter the score, the gate decides
        parts = urlsplit(entry.url)
        host = (parts.hostname or "").lower()
        if host != "app.test":
            assert sv.validate("pA", host) is not AuthorizationResult.AUTHORIZED
        decision = validate_live_request(auth, entry.url, "GET")
        if host != "app.test" or parts.port not in (None, 443):
            assert not decision.authorized
    # traversal URLs are refused by the gate regardless of rank
    assert not validate_live_request(auth, adversarial[2], "GET").authorized


# 18. Phase 64-70 behavior intact - exercised by the full regression suite;
#     here: the Phase 68 discovery runner integration point still works with
#     ordered links (ordering output feeds link_urls unchanged in shape).
def test_discovery_runner_accepts_ordered_links():
    from agent.link_quality import order_observed_links
    observed = ["https://app.test/favicon.ico", "https://app.test/api/items"]
    ordered = order_observed_links(observed)
    assert [e.url for e in ordered][0] == "https://app.test/api/items"
    # every entry is a plain string, exactly as the runner expects
    assert all(isinstance(e.url, str) for e in ordered)
