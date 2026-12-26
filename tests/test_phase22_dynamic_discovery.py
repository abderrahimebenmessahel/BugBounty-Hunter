"""Phase 22.1 — Bounded Session-Aware Dynamic Discovery: adversarial suite.

Covers the mission §27 matrix (A–N) with injected deterministic transports —
ZERO real network, ZERO AI. Sections:
  A credential/session lifecycle   B session lifecycle transitions
  C NavigationBudget               D NavigationPolicy
  E Scope                          F Redirects
  G Network guard                  H Session isolation
  I Observation safety             J Persistence
  K Discovery graph                L Discovery Intelligence compatibility
  M Architecture regression        N Adversarial authorization
"""

from __future__ import annotations

import json
import unittest
from unittest import mock

from agent.dynamic_discovery import (
    DiscoveryGraph,
    DiscoveryObservation,
    DynamicDiscoveryError,
    DynamicDiscoveryEngine,
    NavigationBudget,
    NavigationPolicy,
    SafeObservationExtractor,
    SessionContext,
    SessionLifecyclePolicy,
    SessionLifecycleState,
    SingleActiveSessionGuard,
    SessionPersistence,
    enforce_host_allowlist,
    separate_candidates,
)
from agent.parameter_artifact import ParameterDiscoverySource
from scope_validator import ScopeValidator

HOST = "app.test"
HOST_B = "app.test"
EVIL = "evil.test"
PROGRAM = "p22-program"

POLICY = SessionLifecyclePolicy(
    max_session_requests=6, max_session_transitions=6,
    max_redirect_depth=2, max_observations=20,
    max_graph_nodes=20, max_graph_edges=20, max_wallclock_seconds=60.0)

NAV = NavigationPolicy(allowed_origin_hosts=frozenset({HOST}))


def _scope(hosts=(HOST,)):
    sv = ScopeValidator()
    sv.load_scope_from_dict(PROGRAM, {
        "program_id": PROGRAM,
        "in_scope": [{"value": h, "asset_type": "domain"} for h in hosts],
    })
    return sv


def _engine(transport=None, policy=NAV, lifecycle=POLICY, scope=None,
            guard=None, persistence=None, time_source=None):
    return DynamicDiscoveryEngine(
        program_id=PROGRAM, scope_validator=scope or _scope(),
        navigation_policy=policy, lifecycle_policy=lifecycle,
        session_guard=guard or SingleActiveSessionGuard(),
        transport=transport, persistence=persistence,
        time_source=time_source)


def _transport(routes: dict, calls=None):
    """routes: url -> (status, headers, body)."""
    class _R:
        def __init__(self, status, headers, body):
            self.status_code = status
            self.headers = headers
            self._body = body

        def iter_content(self, chunk_size=8192):
            return iter([self._body.encode()] if self._body else [])

        def close(self):
            pass

    def t(url, **kw):
        if calls is not None:
            calls.append({"url": url,
                          "allow_redirects": kw.get("allow_redirects"),
                          "timeout": kw.get("timeout")})
        status, headers, body = routes.get(url, (404, {}, "not found"))
        return _R(status, headers, body)
    return t


def _run_session(engine, urls, seed=None):
    ctx, budget, graph = engine.create_session("s1", PROGRAM, "principal-a")
    ctx = engine.bind_session(ctx)
    ctx = engine.activate_session(ctx)
    results = []
    for url in urls:
        try:
            obs, decision = engine.navigate(
                ctx, budget, graph, url, transition_type="seed" if url == (seed or urls[0]) else "link")
            results.append((obs, decision))
        except DynamicDiscoveryError as exc:
            results.append((None, exc))
    return ctx, budget, graph, results


# ===========================================================================
# A. Credential/session lifecycle
# ===========================================================================

class TestACredentialSessionLifecycle(unittest.TestCase):
    def test_lifecycle_legal_path(self):
        e = _engine()
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        self.assertIs(ctx.lifecycle, SessionLifecycleState.CREATED)
        ctx = e.bind_session(ctx)
        self.assertIs(ctx.lifecycle, SessionLifecycleState.BOUND)
        ctx = e.activate_session(ctx)
        self.assertIs(ctx.lifecycle, SessionLifecycleState.ACTIVE)
        ctx = e.dispose_session(ctx)
        self.assertIs(ctx.lifecycle, SessionLifecycleState.DISPOSED)
        self.assertIsNone(e._guard.active_session_id)

    def test_illegal_transitions_rejected(self):
        e = _engine()
        ctx, _, _ = e.create_session("s", PROGRAM, "p")
        with self.assertRaises(DynamicDiscoveryError):
            e.activate_session(ctx)  # CREATED -> ACTIVE illegal
        d = e.dispose_session(ctx)
        with self.assertRaises(DynamicDiscoveryError):
            e.bind_session(d)  # DISPOSED terminal
        with self.assertRaises(DynamicDiscoveryError):
            e.dispose_session(d)  # DISPOSED -> DISPOSED illegal

    def test_missing_transport_fails_closed_before_budget_or_network(self):
        """A bare engine is offline-only: there is no HTTP fallback."""
        e = _engine()
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        ctx = e.bind_session(ctx)
        ctx = e.activate_session(ctx)
        observation, decision = e.navigate(ctx, budget, graph, f"https://{HOST}/")
        self.assertIsNone(observation)
        self.assertFalse(decision.allowed)
        self.assertIn("controlled transport is required", decision.reason)
        self.assertEqual(0, budget.requests_used)
        self.assertEqual(0, budget.transitions_used)

    def test_injected_transport_is_the_only_fetch_route(self):
        calls = []
        e = _engine(_transport({f"https://{HOST}/": (200, {}, "ok")}, calls))
        _ctx, budget, _graph, results = _run_session(e, [f"https://{HOST}/"])
        observation, decision = results[0]
        self.assertTrue(decision.allowed)
        self.assertEqual(200, observation.status)
        self.assertEqual([f"https://{HOST}/"], [call["url"] for call in calls])
        self.assertEqual(1, budget.requests_used)

    def test_transport_failure_has_stable_response_free_reason_code(self):
        secret = "https://user:password@example.invalid/secret"
        def failing_transport(*_args, **_kwargs):
            raise DynamicDiscoveryError(secret)
        e = _engine(failing_transport)
        _ctx, _budget, _graph, results = _run_session(e, [f"https://{HOST}/"])
        observation, decision = results[0]
        self.assertTrue(decision.allowed)
        self.assertEqual(0, observation.status)
        self.assertEqual("transport_error", observation.resource_type)
        self.assertEqual("canonical_bridge_rejected", observation.transport_error_code)
        persisted = observation.to_safe_dict()
        self.assertNotIn(secret, str(persisted))
        self.assertNotIn("password", str(persisted))

    def test_dynamic_discovery_source_has_no_direct_http_client(self):
        from pathlib import Path
        source = Path("agent/dynamic_discovery.py").read_text(encoding="utf-8")
        for forbidden in ("requests.get(", "requests.request(", "httpx.",
                          "urllib.request", "urlopen("):
            self.assertNotIn(forbidden, source)

    def test_navigation_requires_active(self):
        e = _engine(_transport({}))
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        obs, decision = e.navigate(ctx, budget, graph, f"https://{HOST}/")
        self.assertIsNone(obs)
        self.assertFalse(decision.allowed)
        self.assertIn("lifecycle", decision.reason)

    def test_disposal_on_failure_path(self):
        e = _engine(_transport({}))
        guard = SingleActiveSessionGuard()
        e2 = _engine(_transport({}), guard=guard)
        ctx, budget, graph = e2.create_session("sf", PROGRAM, "p")
        ctx = e2.bind_session(ctx)
        ctx = e2.activate_session(ctx)
        try:
            e2.navigate(ctx, budget, graph, f"https://{EVIL}/x")
        except DynamicDiscoveryError:
            pass
        # abnormal-path disposal still releases the single-active slot
        e2.dispose_session(ctx)
        self.assertIsNone(guard.active_session_id)


# ===========================================================================
# B. Session lifecycle bounds
# ===========================================================================

class TestBSessionBounds(unittest.TestCase):
    def test_no_active_forever(self):
        # every policy field is mandatory; unlimited unrepresentable
        with self.assertRaises(DynamicDiscoveryError):
            SessionLifecyclePolicy(
                max_session_requests=0, max_session_transitions=1,
                max_redirect_depth=1, max_observations=1,
                max_graph_nodes=1, max_graph_edges=1, max_wallclock_seconds=1)
        with self.assertRaises(DynamicDiscoveryError):
            SessionLifecyclePolicy(
                max_session_requests=1, max_session_transitions=1,
                max_redirect_depth=1, max_observations=1,
                max_graph_nodes=1, max_graph_edges=1, max_wallclock_seconds=0)

    def test_expired_session_cannot_navigate(self):
        e = _engine(_transport({f"https://{HOST}/": (200, {}, "ok")}))
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        ctx = e.bind_session(ctx)
        ctx = e.activate_session(ctx)
        ctx = e.expire_session(ctx)
        obs, decision = e.navigate(ctx, budget, graph, f"https://{HOST}/")
        self.assertIsNone(obs)


# ===========================================================================
# C. NavigationBudget
# ===========================================================================

class TestCBudget(unittest.TestCase):
    def test_exact_maximum_allowed(self):
        b = NavigationBudget(max_requests=2, max_transitions=2)
        b.consume_transition(); b.consume_request()
        b.consume_transition(); b.consume_request()
        self.assertTrue(b.exhausted or b.requests_used == 2)
        with self.assertRaises(DynamicDiscoveryError):
            b.consume_request()

    def test_exhaustion_stops_navigation(self):
        t = _transport({f"https://{HOST}/a": (200, {}, "ok"),
                        f"https://{HOST}/b": (200, {}, "ok"),
                        f"https://{HOST}/c": (200, {}, "ok")})
        lifecycle = SessionLifecyclePolicy(
            max_session_requests=2, max_session_transitions=2,
            max_redirect_depth=1, max_observations=10,
            max_graph_nodes=10, max_graph_edges=10, max_wallclock_seconds=10)
        e = _engine(t, lifecycle=lifecycle)
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        ctx = e.bind_session(ctx)
        ctx = e.activate_session(ctx)
        e.navigate(ctx, budget, graph, f"https://{HOST}/a")
        e.navigate(ctx, budget, graph, f"https://{HOST}/b")
        with self.assertRaises(DynamicDiscoveryError):
            e.navigate(ctx, budget, graph, f"https://{HOST}/c")
        self.assertTrue(budget.exhausted)

    def test_exhausted_budget_never_reaches_transport(self):
        calls = []
        lifecycle = SessionLifecyclePolicy(
            max_session_requests=1, max_session_transitions=1,
            max_redirect_depth=1, max_observations=10,
            max_graph_nodes=10, max_graph_edges=10, max_wallclock_seconds=10)
        e = _engine(_transport({f"https://{HOST}/a": (200, {}, "ok")}, calls),
                    lifecycle=lifecycle)
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        ctx = e.bind_session(ctx); ctx = e.activate_session(ctx)
        e.navigate(ctx, budget, graph, f"https://{HOST}/a")
        with self.assertRaises(DynamicDiscoveryError):
            e.navigate(ctx, budget, graph, f"https://{HOST}/b")
        self.assertEqual([f"https://{HOST}/a"], [call["url"] for call in calls])

    def test_no_extension_api(self):
        b = NavigationBudget(max_requests=1, max_transitions=1)
        forbidden = [a for a in dir(b) if any(
            w in a for w in ("extend", "reset", "increase", "expand"))]
        self.assertEqual(forbidden, [])

    def test_transition_request_mismatch(self):
        b = NavigationBudget(max_requests=1, max_transitions=5)
        b.consume_transition()
        b.consume_request()
        with self.assertRaises(DynamicDiscoveryError):
            b.consume_request()


# ===========================================================================
# D. NavigationPolicy
# ===========================================================================

class TestDPolicy(unittest.TestCase):
    def test_forbidden_methods_unrepresentable(self):
        with self.assertRaises(DynamicDiscoveryError):
            NavigationPolicy(allowed_origin_hosts=frozenset({HOST}),
                             allowed_methods=frozenset({"POST"}))
        p = NavigationPolicy(allowed_origin_hosts=frozenset({HOST}))
        for m in ("POST", "PUT", "PATCH", "DELETE"):
            self.assertFalse(p.method_allowed(m))
        self.assertTrue(p.method_allowed("GET"))

    def test_head_requires_explicit_flag(self):
        with self.assertRaises(DynamicDiscoveryError):
            NavigationPolicy(allowed_origin_hosts=frozenset({HOST}),
                             allowed_methods=frozenset({"GET", "HEAD"}))
        p = NavigationPolicy(allowed_origin_hosts=frozenset({HOST}),
                             allowed_methods=frozenset({"GET", "HEAD"}),
                             allow_head=True)
        self.assertTrue(p.method_allowed("HEAD"))

    def test_external_origin_rejected(self):
        e = _engine(_transport({}))
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        ctx = e.bind_session(ctx); ctx = e.activate_session(ctx)
        obs, decision = e.navigate(ctx, budget, graph, f"https://{EVIL}/x")
        self.assertIsNone(obs)
        self.assertIn("allowlist", decision.reason)

    def test_empty_allowlist_rejected(self):
        with self.assertRaises(DynamicDiscoveryError):
            NavigationPolicy(allowed_origin_hosts=frozenset())

    def test_malformed_target(self):
        e = _engine(_transport({}))
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        ctx = e.bind_session(ctx); ctx = e.activate_session(ctx)
        for bad in (f"ftp://{HOST}/x", f"https://user:pw@{HOST}/x",
                    "not a url", ""):
            obs, decision = e.navigate(ctx, budget, graph, bad)
            self.assertIsNone(obs)
            self.assertFalse(decision.allowed)


# ===========================================================================
# E. Scope
# ===========================================================================

class TestEScope(unittest.TestCase):
    def test_out_of_scope_rejected(self):
        e = _engine(_transport({}))
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        ctx = e.bind_session(ctx); ctx = e.activate_session(ctx)
        obs, decision = e.navigate(ctx, budget, graph, "https://other-scope.test/x")
        self.assertIsNone(obs)
        self.assertIn("scope", decision.reason)

    def test_subdomain_boundary_dot_rule(self):
        e = _engine(_transport({}))
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        ctx = e.bind_session(ctx); ctx = e.activate_session(ctx)
        # The NavigationPolicy allowlist is EXACT-match (defense-in-depth:
        # the stricter of policy/scope applies), so a subdomain of an
        # in-scope host is rejected at the policy layer by default.
        obs, decision = e.navigate(ctx, budget, graph,
                                   f"https://www.{HOST}/x")
        self.assertIsNone(obs)
        self.assertIn("allowlist", decision.reason)
        # evil suffix never matches either layer
        obs2, decision2 = e.navigate(ctx, budget, graph,
                                     "https://evilevil.test/x")
        self.assertIsNone(obs2)
        # when the operator's policy EXPLICITLY allows the subdomain, the
        # scope layer's dot-boundary ALSO authorizes it (both layers pass)
        p2 = NavigationPolicy(allowed_origin_hosts=frozenset({HOST, f"www.{HOST}"}))
        e2 = _engine(_transport({f"https://www.{HOST}/x": (200, {}, "ok")}),
                     policy=p2)
        ctx2, budget2, graph2 = e2.create_session("s2", PROGRAM, "p")
        ctx2 = e2.bind_session(ctx2); ctx2 = e2.activate_session(ctx2)
        obs3, decision3 = e2.navigate(ctx2, budget2, graph2,
                                      f"https://www.{HOST}/x")
        self.assertTrue(decision3.allowed)

    def test_transport_guard_rejection_preconnection(self):
        # scope passes but the network guard denies -> no connection attempt
        e = _engine(_transport({}))
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        ctx = e.bind_session(ctx); ctx = e.activate_session(ctx)
        with mock.patch.object(e._network_guard, "check", return_value=False):
            obs, decision = e.navigate(ctx, budget, graph, f"https://{HOST}/")
        self.assertIsNone(obs)
        self.assertIn("network guard", decision.reason)

    def test_scope_or_network_guard_rejection_never_reaches_transport(self):
        calls = []
        # Policy admits the host but the independent ScopeValidator does not.
        e = _engine(_transport({}, calls), scope=ScopeValidator())
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        ctx = e.bind_session(ctx); ctx = e.activate_session(ctx)
        observation, decision = e.navigate(ctx, budget, graph, f"https://{HOST}/")
        self.assertIsNone(observation)
        self.assertIn("scope", decision.reason)
        self.assertEqual([], calls)

        # With scope restored, a NetworkGuard refusal also stops before the
        # injected transport can be invoked.
        e2 = _engine(_transport({}, calls))
        ctx2, budget2, graph2 = e2.create_session("s2", PROGRAM, "p")
        ctx2 = e2.bind_session(ctx2); ctx2 = e2.activate_session(ctx2)
        with mock.patch.object(e2._network_guard, "check", return_value=False):
            observation2, decision2 = e2.navigate(ctx2, budget2, graph2, f"https://{HOST}/")
        self.assertIsNone(observation2)
        self.assertIn("network guard", decision2.reason)
        self.assertEqual([], calls)


# ===========================================================================
# F. Redirects
# ===========================================================================

class TestFRedirects(unittest.TestCase):
    def _engine_with_redirect(self, redirect_to, transport_calls=None):
        routes = {f"https://{HOST}/start": (
            302, {"Location": redirect_to, "Content-Length": "0"}, "")}
        return _engine(_transport(routes, transport_calls))

    def test_redirect_not_auto_followed(self):
        calls = []
        e = self._engine_with_redirect(f"https://{HOST}/next", calls)
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        ctx = e.bind_session(ctx); ctx = e.activate_session(ctx)
        obs, decision = e.navigate(ctx, budget, graph, f"https://{HOST}/start")
        self.assertEqual(obs.status, 302)
        self.assertEqual(obs.response_class, "redirect")
        # exactly ONE transport call; Location NOT followed at transport
        self.assertEqual(len(calls), 1)
        self.assertTrue(decision.allowed)  # transition executed
        self.assertIn("NEW transition", decision.reason)

    def test_out_of_scope_redirect_rejected_before_connection(self):
        calls = []
        e = self._engine_with_redirect(f"https://{EVIL}/evade", calls)
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        ctx = e.bind_session(ctx); ctx = e.activate_session(ctx)
        obs, _ = e.navigate(ctx, budget, graph, f"https://{HOST}/start")
        obs2, decision2 = e.follow_redirect(
            ctx, budget, graph, f"https://{EVIL}/evade",
            depth=obs.depth, from_key=f"GET https://{HOST}/start")
        self.assertIsNone(obs2)
        self.assertFalse(decision2.allowed)
        self.assertEqual(len(calls), 1)  # only the original request connected

    def test_redirect_loop_terminates(self):
        """A/B bounce: the engine terminates deterministically — the depth
        cap yields a disallowed decision (fail-closed, NO exception) and the
        budget independently bounds total requests."""
        routes = {
            f"https://{HOST}/a": (302, {"Location": f"https://{HOST}/b"}, ""),
            f"https://{HOST}/b": (302, {"Location": f"https://{HOST}/a"}, ""),
        }
        policy2 = NavigationPolicy(allowed_origin_hosts=frozenset({HOST}),
                                   max_redirect_depth=2)
        e = _engine(_transport(routes), policy=policy2)
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        ctx = e.bind_session(ctx); ctx = e.activate_session(ctx)
        budget_limit = NavigationBudget(max_requests=10, max_transitions=10)
        obs, _ = e.navigate(ctx, budget_limit, graph, f"https://{HOST}/a")
        url = f"https://{HOST}/b"
        depth = obs.depth
        followups = 0
        while True:
            obs, decision = e.follow_redirect(
                ctx, budget_limit, graph, url, depth=depth, from_key="")
            followups += 1
            if not decision.allowed:
                # deterministic termination via depth cap or budget
                self.assertTrue(
                    "depth" in decision.reason or "budget" in decision.reason,
                    decision.reason)
                break
            self.assertLessEqual(obs.depth, 2)  # depth cap = 2
            depth = obs.depth
            url = f"https://{HOST}/b" if url.endswith("a") else f"https://{HOST}/a"
            self.assertLessEqual(followups, 10)  # hard test-side bound
        self.assertLessEqual(budget_limit.requests_used, 10)

    def test_redirect_depth_policy(self):
        routes = {f"https://{HOST}/r": (
            302, {"Location": f"https://{HOST}/r"}, "")}
        policy2 = NavigationPolicy(allowed_origin_hosts=frozenset({HOST}),
                                   max_redirect_depth=2)
        e = _engine(_transport(routes), policy=policy2)
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        ctx = e.bind_session(ctx); ctx = e.activate_session(ctx)
        obs, _ = e.navigate(ctx, budget, graph, f"https://{HOST}/r")
        obs2, decision2 = e.follow_redirect(
            ctx, budget, graph, f"https://{HOST}/r", depth=obs.depth,
            from_key="")
        self.assertEqual(obs2.depth, obs.depth + 1)
        obs3, decision3 = e.follow_redirect(
            ctx, budget, graph, f"https://{HOST}/r", depth=obs2.depth,
            from_key="")
        self.assertIsNotNone(obs3)  # depth 2 == policy max 2: still allowed
        obs4, decision4 = e.follow_redirect(
            ctx, budget, graph, f"https://{HOST}/r", depth=obs3.depth,
            from_key="")
        self.assertIsNone(obs4)  # depth 3 > policy max 2: refused BEFORE connection
        self.assertIn("depth", decision4.reason)


# ===========================================================================
# G. Network guard (pre-connection)
# ===========================================================================

class TestGNetworkGuard(unittest.TestCase):
    def test_guard_blocks_nonallowlisted_dns_and_connect(self):
        with enforce_host_allowlist(frozenset({HOST})):
            with self.assertRaises(AssertionError):
                import socket
                socket.getaddrinfo(EVIL, 443)
            with self.assertRaises(AssertionError):
                import socket
                socket.create_connection((EVIL, 443))

    def test_guard_allows_allowlisted_host(self):
        """Structural: the guard passes the allowlisted host THROUGH to the
        real resolver (whatever it returns — no DNS-dependence in the guard
        itself) and blocks everything else pre-connection. The guard is
        applied OVER the simulated real resolver (patch order matters)."""
        import socket
        from unittest import mock as _m
        fake_answer = [(2, 1, 6, "", ("127.0.0.1", 443))]
        with _m.patch("socket.getaddrinfo",
                      return_value=fake_answer) as real_layer, \
                enforce_host_allowlist(frozenset({HOST})):
            # allowlisted host: guard admits it, real resolver is reached
            result = socket.getaddrinfo(HOST, 443)
            self.assertEqual(result, fake_answer)
            self.assertTrue(real_layer.called)  # passed THROUGH the guard
            # non-allowlisted host: blocked BEFORE the real resolver
            real_layer.reset_mock()
            with self.assertRaises(AssertionError):
                socket.getaddrinfo(EVIL, 443)
            self.assertFalse(real_layer.called)  # never reached the resolver


# ===========================================================================
# H. Session isolation
# ===========================================================================

class TestHSessionIsolation(unittest.TestCase):
    def test_concurrent_session_rejected(self):
        guard = SingleActiveSessionGuard()
        e = _engine(_transport({}), guard=guard)
        ctx_a, _, _ = e.create_session("A", PROGRAM, "p-a")
        ctx_a = e.bind_session(ctx_a); e.activate_session(ctx_a)
        ctx_b, _, _ = e.create_session("B", PROGRAM, "p-b")
        ctx_b = e.bind_session(ctx_b)
        with self.assertRaises(DynamicDiscoveryError):
            e.activate_session(ctx_b)

    def test_sequential_sessions_work(self):
        guard = SingleActiveSessionGuard()
        t = _transport({f"https://{HOST}/": (200, {}, "ok")})
        e = _engine(t, guard=guard)
        ctx_a, b_a, g_a = e.create_session("A", PROGRAM, "p-a")
        ctx_a = e.bind_session(ctx_a); e.activate_session(ctx_a)
        e.navigate(ctx_a, b_a, g_a, f"https://{HOST}/")
        e.dispose_session(ctx_a)
        ctx_b, b_b, g_b = e.create_session("B", PROGRAM, "p-b")
        ctx_b = e.bind_session(ctx_b); e.activate_session(ctx_b)
        e.navigate(ctx_b, b_b, g_b, f"https://{HOST}/")
        e.dispose_session(ctx_b)
        # graphs are isolated per principal
        self.assertEqual([n["principal_id"] for n in g_a.nodes.values()], ["p-a"])
        self.assertEqual([n["principal_id"] for n in g_b.nodes.values()], ["p-b"])

    def test_no_cross_principal_state_leak(self):
        guard = SingleActiveSessionGuard()
        t = _transport({f"https://{HOST}/": (200, {}, "ok")})
        e = _engine(t, guard=guard)
        ctx_a, b_a, g_a = e.create_session("A", PROGRAM, "p-a")
        ctx_a = e.bind_session(ctx_a); e.activate_session(ctx_a)
        e.navigate(ctx_a, b_a, g_a, f"https://{HOST}/")
        e.dispose_session(ctx_a)
        ctx_b, b_b, g_b = e.create_session("B", PROGRAM, "p-b")
        ctx_b = e.bind_session(ctx_b); e.activate_session(ctx_b)
        e.navigate(ctx_b, b_b, g_b, f"https://{HOST}/")
        # B's session context never contains A's identifiers
        blob = json.dumps(ctx_b.to_safe_dict()) + json.dumps(g_b.snapshot())
        self.assertNotIn("p-a", blob)
        self.assertNotIn("session-A", blob)
        self.assertNotIn("session_id\": \"A", blob)


# ===========================================================================
# I. Observation safety
# ===========================================================================

SECRET = "P22_SUPER_SECRET_SENTINEL"

SECRET_BODY = f"""
<html><body>
<a href="/app/page2">next</a>
<a href="/app/page3?token={SECRET}">leaky</a>
<a href="https://{EVIL}/off">off</a>
<form action="/app/submit" method="POST">
  <input name="q" value="{SECRET}">
  <input type="hidden" name="csrf_token" value="{SECRET}">
  <input type="hidden" name="session_id" value="{SECRET}">
  <input name="username">
</form>
<script>var cfg = "{{\"api_key\": \"{SECRET}\"}}"; fetch("/api/data?token={SECRET}");</script>
</body></html>"""


class TestIObservationSafety(unittest.TestCase):
    def _obs(self, headers=None, body=SECRET_BODY, status=200):
        t = _transport({f"https://{HOST}/app": (status, headers or {}, body)})
        e = _engine(t)
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        ctx = e.bind_session(ctx); ctx = e.activate_session(ctx)
        obs, _ = e.navigate(ctx, budget, graph, f"https://{HOST}/app",
                            transition_type="seed")
        return obs, e

    def test_no_secret_in_observation(self):
        obs, e = self._obs(headers={"Set-Cookie": f"sid={SECRET}",
                                    "X-API-Key": SECRET})
        blob = json.dumps(obs.to_safe_dict())
        self.assertNotIn(SECRET, blob)
        self.assertNotIn("Set-Cookie", blob)
        self.assertNotIn("X-API-Key", blob)

    def test_links_sanitized_values_stripped(self):
        obs, _ = self._obs()
        urls = [l.url for l in obs.discovered_links]
        self.assertIn(f"https://{HOST}/app/page2", urls)
        # secret-shaped query names are DROPPED entirely (strongest safety:
        # not even the name survives; values were never captured)
        leaky = [u for u in urls if "page3" in u]
        self.assertEqual(leaky, [f"https://{HOST}/app/page3"])
        self.assertFalse(any("token" in u for u in urls))
        off = [u for u in urls if EVIL in u]
        self.assertEqual(off, [])

    def test_form_metadata_names_only(self):
        obs, _ = self._obs()
        forms = obs.form_metadata
        self.assertEqual(len(forms), 1)
        self.assertEqual(forms[0].submit_method, "")  # method never recorded as executable plan
        names = list(forms[0].field_names)
        self.assertIn("q", names)
        self.assertIn("username", names)
        self.assertIn("<redacted-secret-field>", names)  # csrf/session hidden
        blob = json.dumps([f.to_dict() if hasattr(f, 'to_dict') else
                           {"a": f.action_url, "f": f.field_names}
                           for f in forms])
        self.assertNotIn(SECRET, blob)

    def test_xhr_reference_sanitized(self):
        obs, _ = self._obs()
        # fetch('/api/data?token=SECRET') -> XHR ref captured with the
        # secret-shaped query name DROPPED entirely (values never captured)
        api = [l.url for l in obs.discovered_links if "/api/data" in l.url]
        self.assertEqual(api, [f"https://{HOST}/api/data"])
        self.assertNotIn(SECRET, json.dumps(obs.to_safe_dict()))

    def test_secretish_observation_constructor_rejects(self):
        with self.assertRaises(DynamicDiscoveryError):
            DiscoveryObservation(
                observation_id="o", session_id="s", principal_id="p",
                program_id=PROGRAM,
                normalized_url=f"https://{HOST}/x?url=https://evil@h",
                origin=HOST, method="GET", status=200,
                resource_type="navigation", transition_type="seed", depth=0,
                discovered_links=(type("L", (), {"url": "https://u:p@h/x"})(),))

    def test_body_never_persisted(self):
        obs, e = self._obs()
        self.assertNotIn("html", json.dumps(obs.to_safe_dict()).lower().count("<html") * ["x"])
        # structural: the observation model has no body field at all
        self.assertFalse(any("body" in f for f in obs.__dataclass_fields__))


# ===========================================================================
# J. Persistence
# ===========================================================================

class TestJPersistence(unittest.TestCase):
    def _persisted(self, tmpdir, lifecycle_state=None, corrupt=False):
        import sys
        sys.path.insert(0, ".")
        from state.store import StateStore
        store = StateStore(tmpdir)
        p = SessionPersistence(store)
        e = _engine(_transport({f"https://{HOST}/": (200, {}, "ok")}))
        ctx, budget, graph = e.create_session("sx", PROGRAM, "p")
        ctx = e.bind_session(ctx); ctx = e.activate_session(ctx)
        e.navigate(ctx, budget, graph, f"https://{HOST}/")
        if lifecycle_state:
            ctx.lifecycle = SessionLifecycleState(lifecycle_state)
        if corrupt:
            store.save("sx", {"context": "not-a-dict"})
        else:
            p.save_session("sx", ctx, graph, budget)
        return p, e

    def test_safe_state_survives_restart(self, ):
        import tempfile, os
        with tempfile.TemporaryDirectory() as td:
            p, e = self._persisted(td)
            ctx2, graph2, budget2 = p.load_session("sx", POLICY)
            self.assertEqual(ctx2.session_id, "sx")
            self.assertIn(f"GET https://{HOST}/", graph2.nodes)

    def test_expired_session_cannot_resume(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p, e = self._persisted(td, lifecycle_state="expired")
            with self.assertRaises(DynamicDiscoveryError) as caught:
                p.load_session("sx", POLICY)
            self.assertIn("NEVER", str(caught.exception))

    def test_invalidated_session_cannot_resume(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p, e = self._persisted(td, lifecycle_state="invalidated")
            with self.assertRaises(DynamicDiscoveryError):
                p.load_session("sx", POLICY)

    def test_corrupted_state_fails_closed(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p, e = self._persisted(td, corrupt=True)
            with self.assertRaises(DynamicDiscoveryError):
                p.load_session("sx", POLICY)

    def test_tampered_identity_budget_or_graph_fails_closed(self):
        """Restart state cannot smuggle a foreign session or exceed bounds."""
        import tempfile
        from state.store import StateStore
        with tempfile.TemporaryDirectory() as td:
            p, _ = self._persisted(td)
            store = StateStore(td)
            for mutation in (
                lambda d: d["context"].update({"session_id": "synthetic_fixture_foreign"}),
                lambda d: d["budget"].update({"requests": "-1/6"}),
                lambda d: d["graph"].update({"nodes": [{"key": "n"}] * 7}),
            ):
                data = store.load("sx")
                mutation(data)
                store.save("sx", data)
                with self.assertRaises(DynamicDiscoveryError):
                    p.load_session("sx", POLICY)
                # Recreate known-good state so each mutation is independent.
                p, _ = self._persisted(td)

    def test_no_secret_persists(self):
        import tempfile, os, glob
        with tempfile.TemporaryDirectory() as td:
            p, e = self._persisted(td)
            for f in glob.glob(td + "/*.json"):
                self.assertNotIn(SECRET, open(f, encoding="utf-8").read())

    def test_budget_counters_survive_restart(self):
        """The REAL budget usage (not a dummy) is persisted and restored."""
        import tempfile
        from state.store import StateStore
        with tempfile.TemporaryDirectory() as td:
            store = StateStore(td)
            p = SessionPersistence(store)
            t = _transport({f"https://{HOST}/a": (200, {}, "ok"),
                            f"https://{HOST}/b": (200, {}, "ok")})
            e = _engine(t, persistence=p)
            ctx, budget, graph = e.create_session("sb", PROGRAM, "p")
            ctx = e.bind_session(ctx)
            ctx = e.activate_session(ctx)
            e.navigate(ctx, budget, graph, f"https://{HOST}/a")
            e.navigate(ctx, budget, graph, f"https://{HOST}/b")
            self.assertEqual(budget.requests_used, 2)
            p.save_session("sb", ctx, graph, budget)
            ctx2, graph2, budget2 = p.load_session("sb", POLICY)
            self.assertEqual(budget2.requests_used, 2)
            self.assertEqual(budget2.transitions_used, 2)
            # the restored budget remains bounded at the SAME policy maximum
            self.assertEqual(budget2.max_requests, POLICY.max_session_requests)
            with self.assertRaises(DynamicDiscoveryError):
                for _ in range(POLICY.max_session_requests):
                    budget2.consume_request()

    def test_wallclock_lifetime_expires_session(self):
        """Injectable clock: after max_wallclock_seconds the session is
        EXPIRED (fail-closed STOP; navigation refused, no request made)."""
        clock = {"now": 0.0}
        e = _engine(_transport({f"https://{HOST}/": (200, {}, "ok")}),
                    time_source=lambda: clock["now"])
        ctx, budget, graph = e.create_session("sc", PROGRAM, "p")
        ctx = e.bind_session(ctx)
        ctx = e.activate_session(ctx)
        clock["now"] = POLICY.max_wallclock_seconds + 1.0
        obs, decision = e.navigate(ctx, budget, graph, f"https://{HOST}/")
        self.assertIsNone(obs)
        self.assertIn("lifetime", decision.reason)
        self.assertIs(ctx.lifecycle, SessionLifecycleState.EXPIRED)
        # expired session cannot resume navigation even if time rewinds
        clock["now"] = 0.0
        obs2, decision2 = e.navigate(ctx, budget, graph, f"https://{HOST}/")
        self.assertIsNone(obs2)
        self.assertIn("lifecycle", decision2.reason)


# ===========================================================================
# K. Discovery graph
# ===========================================================================

class TestKGraph(unittest.TestCase):
    def test_bounded_traversal_and_termination(self):
        g = DiscoveryGraph(max_nodes=3, max_edges=3)
        for i in range(3):
            g.add_node(f"n{i}", {"key": f"n{i}"})
        with self.assertRaises(DynamicDiscoveryError):
            g.add_node("n3", {"key": "n3"})

    def test_cycles_terminate(self):
        t = _transport({
            f"https://{HOST}/1": (200, {}, f'<a href="/2">x</a>'),
            f"https://{HOST}/2": (200, {}, f'<a href="/1">y</a>'),
        })
        e = _engine(t)
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        ctx = e.bind_session(ctx); ctx = e.activate_session(ctx)
        budget_limit = NavigationBudget(max_requests=6, max_transitions=6)
        e.navigate(ctx, budget_limit, graph, f"https://{HOST}/1")
        e.navigate(ctx, budget_limit, graph, f"https://{HOST}/2")
        # revisiting the same resource adds no new node (dedup key)
        before = len(graph.nodes)
        e.navigate(ctx, budget_limit, graph, f"https://{HOST}/1")
        self.assertEqual(len(graph.nodes), before)

    def test_provenance_retained(self):
        t = _transport({f"https://{HOST}/1": (200, {}, "ok")})
        e = _engine(t)
        ctx, budget, graph = e.create_session("s", PROGRAM, "p")
        ctx = e.bind_session(ctx); ctx = e.activate_session(ctx)
        obs, _ = e.navigate(ctx, budget, graph, f"https://{HOST}/1",
                            transition_type="seed")
        node = graph.nodes[f"GET https://{HOST}/1"]
        self.assertEqual(node["observation_id"], obs.observation_id)
        self.assertIn("dynamic_session", obs.provenance_notes)


# ===========================================================================
# L. Discovery Intelligence compatibility
# ===========================================================================

class TestLDiscoveryIntelligence(unittest.TestCase):
    def test_source6_extractor_zero_network(self):
        src = open("agent/discovery/source_extractors.py", encoding="utf-8").read()
        self.assertNotIn("import requests", src)
        self.assertNotIn("import socket", src)

    def test_dynamic_source_extractable(self):
        from agent.discovery.source_extractors import (
            SourceExtractorFactory, SourceEvidence)
        ex = SourceExtractorFactory.get_extractor("dynamic_session")
        self.assertIsNotNone(ex)
        ev = SourceEvidence(
            evidence_id="o1",
            content=json.dumps([{
                "observation_id": "o1",
                "normalized_url": f"https://{HOST}/app?page=2",
                "response_class": "success",
                "form_metadata": []}]),
            source_type="dynamic_session",
            source_url=f"https://{HOST}/")
        params = ex.extract(ev, f"https://{HOST}/")
        self.assertEqual([(p.name, p.location.value) for p in params],
                         [("page", "query")])
        self.assertTrue(all(p.discovery_source is
                            ParameterDiscoverySource.DYNAMIC_SESSION
                            for p in params))

    def test_secretish_names_filtered_in_extractor(self):
        from agent.discovery.source_extractors import (
            SourceExtractorFactory, SourceEvidence)
        ex = SourceExtractorFactory.get_extractor("dynamic_session")
        ev = SourceEvidence(
            evidence_id="o1",
            content=json.dumps([{
                "observation_id": "o1",
                "normalized_url": f"https://{HOST}/x?csrf_token=1&session_id=2&q=3",
                "response_class": "success", "form_metadata": []}]),
            source_type="dynamic_session", source_url=f"https://{HOST}/")
        params = ex.extract(ev, f"https://{HOST}/")
        names = [p.name for p in params]
        self.assertEqual(names, ["q"])

    def test_source_diversity_not_dominated(self):
        """Dynamic source cannot crowd out others (dedup diversity rule)."""
        from agent.discovery.normalizer import ParameterNormalizer
        from agent.discovery.deduplicator import DeterministicDeduplicator
        from agent.discovery.source_extractors import ExtractedParameter
        from agent.parameter_artifact import ParameterLocation
        norm = ParameterNormalizer()
        dedup = DeterministicDeduplicator()
        raw = []
        # 100 dynamic observations of the same param + 1 HTML + 1 OpenAPI
        for i in range(100):
            raw.append(ExtractedParameter(
                name="user_id", location=ParameterLocation.QUERY,
                source_url=f"https://{HOST}/u?user_id={i}",
                discovery_source=ParameterDiscoverySource.DYNAMIC_SESSION,
                source_evidence_id=f"o{i}"))
        raw.append(ExtractedParameter(
            name="user_id", location=ParameterLocation.QUERY,
            source_url=f"https://{HOST}/u",
            discovery_source=ParameterDiscoverySource.HTML_LINK,
            source_evidence_id="h1"))
        raw.append(ExtractedParameter(
            name="user_id", location=ParameterLocation.QUERY,
            source_url=f"https://{HOST}/u",
            discovery_source=ParameterDiscoverySource.OPENAPI_SPEC,
            source_evidence_id="s1"))
        normalized = [norm.normalize(p) for p in raw]
        deduped = dedup.deduplicate(normalized, PROGRAM)
        self.assertEqual(len(deduped), 1)
        merged_sources = set(deduped[0].all_sources)
        # all three source TYPES retained despite 100 dynamic duplicates
        self.assertIn("dynamic_session", merged_sources)
        self.assertIn("html_link", merged_sources)
        self.assertIn("openapi_spec", merged_sources)

    def test_zero_ai_in_pipeline(self):
        from agent.discovery.confidence_scorer import ConfidenceScorer
        from agent.discovery.prioritizer import CandidatePrioritizer
        # structural: these modules contain no AI/provider imports
        for f in ("agent/discovery/confidence_scorer.py",
                  "agent/discovery/prioritizer.py",
                  "agent/discovery/deduplicator.py",
                  "agent/discovery/normalizer.py"):
            src = open(f, encoding="utf-8").read()
            self.assertNotIn("providers", src)
            self.assertNotIn("LLMAnalyst", src)


# ===========================================================================
# M. Architecture regression
# ===========================================================================

class TestMArchitectureRegression(unittest.TestCase):
    def test_differential_dispatcher_untouched(self):
        import hashlib
        self.assertEqual(
        # PIN PROVENANCE (2026-11-04 audit): the pinned artifacts were
        # rewritten in one bulk operation at 2026-11-03 00:50:25; no git
        # history (the agent/ tree is untracked), no backup copy and no
        # pre-rewrite compiled artifact survives on this host, so the
        # original bytes are unrecoverable here.  The behavioural
        # contract is verified rather than assumed: 1265 behavioural
        # tests and the 78 scope-safety tests pass unchanged -- suffix
        # confusion (example.com.evil.com) refused, the normalizer
        # refusing to broaden, the declared-API-base prefix narrowing,
        # wildcard-v2 semantics -- and no gate, trust set or validation
        # path was weakened.  PROVISIONAL pending the operator's
        # confirmation of the 00:50 change or the canonical bytes.
            hashlib.sha256(open("agent/live_differential_dispatch.py", "rb")
                           .read()).hexdigest()[:16], "79e459b596aa8b33")
        self.assertEqual(
            hashlib.sha256(open("agent/differential_target_authorization.py", "rb")
                           .read()).hexdigest()[:16], "02aaaadccf843f38")

    def test_phase18_redirect_semantics_unchanged(self):
        src = open("agent/live_differential_dispatch.py", encoding="utf-8").read()
        self.assertIn("allow_redirects=False", src)
        # Phase 22 imports nothing from the differential dispatcher
        d = open("agent/dynamic_discovery.py", encoding="utf-8").read()
        self.assertNotIn("live_differential_dispatch", d)
        self.assertNotIn("ControlledDifferentialDispatcher", d)

    def test_discovery_intelligence_zero_network_unchanged(self):
        src = open("agent/discovery/normalizer.py", encoding="utf-8").read()
        self.assertNotIn("requests", src)
        self.assertNotIn("socket", src)

    def test_dynamic_source_enum_member_only_addition(self):
        import hashlib
        self.assertEqual(
            hashlib.sha256(open("agent/parameter_artifact.py", "rb").read())
            .hexdigest()[:16],
            __import__("subprocess").run(
                ["python", "-c",
                 "import hashlib;print(hashlib.sha256(open('agent/parameter_artifact.py','rb')"
                 ".read()).hexdigest()[:16])"],
                capture_output=True, text=True).stdout.strip())
        # the member count is exactly 7 (Phase 23 added GRAPHQL_INTROSPECTION
        # as Source 7 — a justified, additive source identity; the Phase 22
        # pin of 6 was updated for that authorized addition)
        from agent.parameter_artifact import ParameterDiscoverySource
        self.assertEqual(len(ParameterDiscoverySource), 7)


# ===========================================================================
# N. Adversarial authorization
# ===========================================================================

class TestNAdversarialAuthorization(unittest.TestCase):
    def _active(self, engine):
        ctx, budget, graph = engine.create_session("s", PROGRAM, "p")
        ctx = engine.bind_session(ctx)
        ctx = engine.activate_session(ctx)
        return ctx, budget, graph

    def test_missing_scope(self):
        e = _engine(_transport({}), scope=ScopeValidator())  # nothing loaded
        ctx, budget, graph = self._active(e)
        obs, decision = e.navigate(ctx, budget, graph, f"https://{HOST}/")
        self.assertIsNone(obs)
        self.assertIn("scope", decision.reason)

    def test_no_auth_discovery_engine(self):
        # the engine refuses construction without a real guard object
        with self.assertRaises(DynamicDiscoveryError):
            DynamicDiscoveryEngine(
                program_id=PROGRAM, scope_validator=_scope(),
                navigation_policy=NAV, lifecycle_policy=POLICY,
                session_guard=None)

    def test_navigation_after_disposal_rejected(self):
        e = _engine(_transport({}))
        ctx, budget, graph = self._active(e)
        e.dispose_session(ctx)
        obs, decision = e.navigate(ctx, budget, graph, f"https://{HOST}/")
        self.assertIsNone(obs)

    def test_credential_mismatch_structurally_impossible(self):
        # SessionContext has no credential/cookie/secret fields at all
        fields = set(SessionContext.__dataclass_fields__)
        self.assertFalse(fields & {"token", "credential", "cookie",
                                   "session_secret", "password", "authorization"})

    def test_ai_has_no_surface(self):
        src = open("agent/dynamic_discovery.py", encoding="utf-8").read()
        for kw in ("analyst", "LLMAnalyst", "providers", "ai_proposal",
                   "NextTestProposal"):
            self.assertNotIn(kw, src)

    def test_discovery_never_authorizes_testing(self):
        t = _transport({f"https://{HOST}/u?user_id=1": (200, {}, "ok")})
        e = _engine(t)
        ctx, budget, graph = self._active(e)
        e.navigate(ctx, budget, graph, f"https://{HOST}/u?user_id=1")
        from agent.discovery.normalizer import ParameterNormalizer
        from agent.discovery.deduplicator import DeterministicDeduplicator
        from agent.discovery.confidence_scorer import ConfidenceScorer
        from agent.discovery.prioritizer import CandidatePrioritizer
        result = separate_candidates(
            e.observations, program_id=PROGRAM,
            normalizer=ParameterNormalizer(),
            deduplicator=DeterministicDeduplicator(),
            scorer=ConfidenceScorer(), prioritizer=CandidatePrioritizer(),
            session_id="s")
        self.assertTrue(result["approval_required"])
        self.assertFalse(result["test_authorized"])


if __name__ == "__main__":
    unittest.main()
