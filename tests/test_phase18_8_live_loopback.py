"""Phase 18.8 — Controlled owned-loopback differential validation suite.

Sections:
A. Offline adversarial matrix (§23.1-47): gate ordering, credential binding,
   budget, containment — all under a hard network guard (any socket = fail).
B. Controlled OWNED-LOOPBACK live validation (§2/§21): a ThreadingHTTPServer
   on 127.0.0.1:<ephemeral-port> created and cleaned up by this suite,
   reached through the REAL ScopeValidator (loopback asset loaded as a real
   scope) with an explicit test-level network ALLOWLIST guard (loopback +
   ephemeral port only; everything else hard-fails).

The fixture maps fixed synthetic Bearer tokens to principals A/B and serves
the four-state matrix. Synthetic values exist ONLY inside this test file and
the ephemeral dispatch boundary; they are structurally excluded from
evidence, logs, provenance, fingerprints, and the witness.
"""

from __future__ import annotations

import json
import socket
import threading
import unittest
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from agent.auth_differential import (
    AuthenticationState,
    AuthorizationOutcome,
    DifferentialRole,
)
from agent.credential_boundary import (
    CredentialCapability,
    CredentialCapabilityStore,
    CredentialStatus,
    CredentialType,
)
from agent.credential_resolution import (
    CredentialResolutionError,
    CredentialResolver,
    CredentialSourceKind,
    CredentialTransportType,
    ExecutionCredentialContext,
    GateCertification,
    safe_execution_error,
)
from agent.live_differential_dispatch import (
    DispatchRefusedError,
    ControlledDifferentialDispatcher,
)
from scope_validator import ScopeValidator

SYNTHETIC_A = "SYNTH_A_ONLY_FOR_TESTING"
SYNTHETIC_B = "SYNTH_B_ONLY_FOR_TESTING"
SENTINEL = "SYNTHETIC_SECRET_ONLY_FOR_TESTING"
PROGRAM = "owned-loopback-validation"
TC = "testcase-ownloop00000000000000000001"
PRINCIPAL_A = "principal-fixture-a"
PRINCIPAL_B = "principal-fixture-b"
CRED_A = "credential-ref-fixture-a"
CRED_B = "credential-ref-fixture-b"

FULL_CERT = GateCertification(
    human_approval=True, scope_validation=True, differential_validation=True,
    authorization_expectation=True, execution_trust=True,
    pair_budget_slot=True, credential_binding=True)


# ===========================================================================
# A. Offline adversarial matrix (network hard-disabled)
# ===========================================================================

class _HardNetworkGuard:
    """Any socket attempt inside offline tests = hard failure."""

    def __enter__(self):
        boom = lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("NETWORK ATTEMPTED IN OFFLINE TEST"))
        self._patches = [
            mock.patch.object(socket, "socket", side_effect=boom),
            mock.patch.object(socket, "create_connection", side_effect=boom),
            mock.patch.object(socket, "getaddrinfo", side_effect=boom),
        ]
        for p in self._patches:
            p.start()

    def __exit__(self, *a):
        for p in reversed(self._patches):
            p.stop()


def _store_a():
    store = CredentialCapabilityStore()
    store.bind(CredentialCapability(
        credential_ref=CRED_A, program_id=PROGRAM, test_case_id=TC,
        principal_ref=PRINCIPAL_A, credential_type=CredentialType.BEARER_TOKEN))
    return store


def _context(credential_ref=CRED_A, principal=PRINCIPAL_A, role="baseline",
             program=PROGRAM, test_case=TC, pair="a" * 32, url="http://127.0.0.1/x",
             certified=False):
    ctx = ExecutionCredentialContext(
        program_id=program, test_case_id=test_case, principal_ref=principal,
        credential_ref=credential_ref,
        operation_category="http_get_evidence_check", resource_url=url,
        differential_pair_id=pair, role=role)
    if certified:
        ctx = ctx.certify_gates(FULL_CERT)
    return ctx


def _dispatcher(store=None, url="http://127.0.0.1/x"):
    d = ControlledDifferentialDispatcher(store or _store_a(),
                                         transport=None)
    d.install_source(lambda ctx: SENTINEL)
    return d


class TestGateOrderOffline(unittest.TestCase):
    """§23.1-6: resolution cannot precede any gate (dry-run dispatch proves
    the ordering structurally: incomplete certification refuses BEFORE any
    resolution, and the dry run never resolves)."""

    def _run_partial(self, **overrides):
        cert = GateCertification(
            human_approval=overrides.get("human_approval", True),
            scope_validation=overrides.get("scope_validation", True),
            differential_validation=overrides.get("differential_validation", True),
            authorization_expectation=overrides.get("authorization_expectation", True),
            execution_trust=overrides.get("execution_trust", True),
            pair_budget_slot=overrides.get("pair_budget_slot", True),
            credential_binding=overrides.get("credential_binding", True))
        d = _dispatcher()
        with _HardNetworkGuard():
            with self.assertRaises(DispatchRefusedError):
                d.execute_pair(
                    _context(certified=False).certify_gates(cert),
                    _context(credential_ref=None, principal="principal-var",
                             role="variant", certified=False).certify_gates(cert),
                    cert, execute=False)

    def test_01_resolve_before_approval_blocked(self):
        self._run_partial(human_approval=False)

    def test_02_resolve_before_scope_blocked(self):
        self._run_partial(scope_validation=False)

    def test_03_resolve_before_differential_blocked(self):
        self._run_partial(differential_validation=False)

    def test_04_resolve_before_expectation_blocked(self):
        self._run_partial(authorization_expectation=False)

    def test_05_resolve_before_trust_blocked(self):
        self._run_partial(execution_trust=False)

    def test_06_resolve_before_budget_blocked(self):
        self._run_partial(pair_budget_slot=False)


class TestCredentialBindingOffline(unittest.TestCase):
    """§23.7-14 + §12 matrix, offline via resolution-level checks."""

    def _resolve(self, **kw):
        store = _store_a()
        d = ControlledDifferentialDispatcher(store)
        d.install_source(lambda ctx: SENTINEL)
        ctx = _context(**kw)
        return store, d, ctx

    def _assert_refused(self, **kw):
        store, d, ctx = self._resolve(**kw)
        from agent.credential_resolution import CredentialResolver
        with _HardNetworkGuard():
            with self.assertRaises(Exception):
                resolver = CredentialResolver(store)
                resolver.resolve(
                    ctx.certify_gates(FULL_CERT), lambda c: SENTINEL)

    def test_07_wrong_program_rejected(self):
        self._assert_refused(program="program-other")

    def test_08_wrong_test_case_rejected(self):
        self._assert_refused(test_case="tc-other")

    def test_09_wrong_principal_rejected(self):
        self._assert_refused(principal=PRINCIPAL_B)

    def test_10_wrong_credential_ref_rejected(self):
        self._assert_refused(credential_ref="credential-ref-none")

    def _lifecycle_refused(self, mutate):
        store = _store_a()
        mutate(store)
        with _HardNetworkGuard():
            with self.assertRaises(Exception):
                from agent.credential_resolution import CredentialResolver
                CredentialResolver(store).resolve(
                    _context().certify_gates(FULL_CERT), lambda c: SENTINEL)

    def test_11_revoked_rejected(self):
        self._lifecycle_refused(lambda s: s.revoke(CRED_A))

    def test_12_expired_rejected(self):
        self._lifecycle_refused(lambda s: s.expire(CRED_A))

    def test_13_consumed_rejected(self):
        self._lifecycle_refused(
            lambda s: s.resolve_for_execution(CRED_A, PROGRAM, TC, PRINCIPAL_A))

    def test_14_unauthenticated_side_never_resolves(self):
        from agent.credential_resolution import CredentialResolver
        with _HardNetworkGuard():
            with self.assertRaises(Exception):
                CredentialResolver(_store_a()).resolve(
                    _context(credential_ref=None).certify_gates(FULL_CERT),
                    lambda c: SENTINEL)

    def test_15_16_cross_principal_credential_rejected(self):
        store_b = CredentialCapabilityStore()
        store_b.bind(CredentialCapability(
            credential_ref=CRED_B, program_id=PROGRAM, test_case_id=TC,
            principal_ref=PRINCIPAL_B, credential_type=CredentialType.BEARER_TOKEN))
        from agent.credential_resolution import CredentialResolver
        with _HardNetworkGuard():
            # credential A claimed by principal B
            with self.assertRaises(Exception):
                CredentialResolver(store_b).resolve(
                    _context(credential_ref=CRED_A,
                             principal=PRINCIPAL_B).certify_gates(FULL_CERT),
                    lambda c: SENTINEL)
            # credential B claimed by principal A (unbound in store_b)
            with self.assertRaises(Exception):
                CredentialResolver(store_b).resolve(
                    _context(credential_ref=CRED_B,
                             principal=PRINCIPAL_A).certify_gates(FULL_CERT),
                    lambda c: SENTINEL)


class TestContainmentOffline(unittest.TestCase):
    """§23.28-47: value containment under hard network guard."""

    def test_sentinel_absent_from_witness_and_logs(self):
        scope = ScopeValidator()
        scope.load_scope_from_dict(PROGRAM, {
            "program_id": PROGRAM,
            "in_scope": [{"value": "127.0.0.1", "asset_type": "ip"}],
        })
        d = _dispatcher()
        d._scope = scope
        with _HardNetworkGuard():
            witness = d.execute_pair(
                _context(certified=False).certify_gates(FULL_CERT),
                _context(credential_ref=None, principal="principal-var",
                         role="variant",
                         certified=False).certify_gates(FULL_CERT),
                FULL_CERT, execute=False)
        blob = json.dumps(witness.to_safe_dict())
        self.assertNotIn(SENTINEL, blob)
        record = __import__("agent.credential_resolution", fromlist=["safe_log_record"]) \
            .safe_log_record(program_id=PROGRAM, test_case_id=TC,
                             principal_ref=PRINCIPAL_A, credential_ref=CRED_A,
                             differential_pair_id="a" * 32, role="baseline",
                             outcome="completed")
        self.assertNotIn(SENTINEL, json.dumps(record))

    def test_exception_safety_fixed_format(self):
        class Boom(RuntimeError):
            pass
        text = safe_execution_error("transport", Boom(f"url?token={SENTINEL}"))
        self.assertNotIn(SENTINEL, text)
        self.assertNotIn("url", text)
        self.assertIn("Boom", text)

    def test_ai_calls_counter_zero(self):
        d = _dispatcher()
        self.assertEqual(d._ai_calls, 0)


# ===========================================================================
# B. Controlled OWNED-LOOPBACK live validation (allowlist-guarded)
# ===========================================================================

class _AllowlistGuard:
    """Test-level network allowlist (§21): ONLY 127.0.0.1:<fixture port>.
    Everything else (public IP, DNS, other ports) hard-fails."""

    def __init__(self, allowed_port: int):
        self._port = allowed_port

    def __enter__(self):
        port = self._port
        real_create = socket.create_connection
        real_getaddrinfo = socket.getaddrinfo
        real_socket = socket.socket

        def guarded_create(address, *a, **kw):
            host, p = address[0], address[1]
            if host not in ("127.0.0.1", "localhost") or p != port:
                raise AssertionError(
                    f"NETWORK OUTSIDE ALLOWLIST: {host}:{p}")
            return real_create(address, *a, **kw)

        def guarded_getaddrinfo(host, *a, **kw):
            if host not in ("127.0.0.1", "localhost"):
                raise AssertionError(f"DNS OUTSIDE ALLOWLIST: {host}")
            return real_getaddrinfo(host, *a, **kw)

        def guarded_socket(family=socket.AF_INET, *a, **kw):
            # server + client sockets both route through here; connection
            # targets are checked at create/connect time instead
            return real_socket(family, *a, **kw)

        self._patches = [
            mock.patch.object(socket, "create_connection", side_effect=guarded_create),
            mock.patch.object(socket, "getaddrinfo", side_effect=guarded_getaddrinfo),
        ]
        for p in self._patches:
            p.start()

    def __exit__(self, *a):
        for p in reversed(self._patches):
            p.stop()


@dataclass
class FixtureState:
    received: list = field(default_factory=list)   # (path, auth-header-value)


def _make_fixture_server():
    """Deterministic owned fixture: four-state matrix + deliberate echo
    channels (suppression proof). Synthetic bearer values live ONLY here."""

    state = FixtureState()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # silence default stderr logging
            pass

        def do_GET(self):
            auth = self.headers.get("Authorization", "")
            state.received.append((self.path, auth))
            principal = None
            if auth == "Bearer " + SYNTHETIC_A:
                principal = "A"
            elif auth == "Bearer " + SYNTHETIC_B:
                principal = "B"
            resource = "A" if self.path.startswith("/resource-a") else \
                "B" if self.path.startswith("/resource-b") else None
            if principal is None or resource is None or principal != resource:
                self.send_response(403)
                self.send_header("Content-Length", "6")
                self.send_header("Set-Cookie",
                                 "session=echo-of-credential; HttpOnly")
                self.send_header("X-Auth-echo", auth or "none")
                self.end_headers()
                self.wfile.write(b"DENIED")
            else:
                body = json.dumps({
                    "resource": resource, "principal": principal,
                    "echo_url": self.path + "?token=" + (auth.split(" ", 1)[-1]),
                    "echo_json": {"token": auth.split(" ", 1)[-1]},
                    "echo_encoded": auth.split(" ", 1)[-1].replace("S", "%53"),
                }).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Content-Type", "application/json")
                self.send_header("X-Auth-echo", auth)
                self.end_headers()
                self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    return server, state


class TestOwnedLoopbackLiveValidation(unittest.TestCase):
    """The controlled live witness (§28): exactly two GETs, four-state
    matrix via two cross-principal pairs, suppression, cleanup."""

    def _contexts(self, url_base, pair_id):
        base = _context(
            credential_ref=CRED_A, principal=PRINCIPAL_A, role="baseline",
            pair=pair_id, url=f"{url_base}/resource-a",
            certified=False).certify_gates(FULL_CERT)
        variant = _context(
            credential_ref=CRED_B, principal=PRINCIPAL_B, role="variant",
            pair=pair_id, url=f"{url_base}/resource-a",
            certified=False).certify_gates(FULL_CERT)
        return base, variant

    def _store_pair(self):
        store = CredentialCapabilityStore()
        for ref, principal in ((CRED_A, PRINCIPAL_A), (CRED_B, PRINCIPAL_B)):
            store.bind(CredentialCapability(
                credential_ref=ref, program_id=PROGRAM, test_case_id=TC,
                principal_ref=principal, credential_type=CredentialType.BEARER_TOKEN))
        return store

    def test_four_state_matrix_two_pairs_exactly_four_requests(self):
        server, state = _make_fixture_server()
        port = server.server_address[1]
        host = "127.0.0.1"
        base_url = f"http://{host}:{port}"
        store = self._store_pair()
        scope = ScopeValidator()
        scope.load_scope_from_dict(PROGRAM, {
            "program_id": PROGRAM,
            "in_scope": [{"value": host, "asset_type": "ip",
                          "description": "owned loopback fixture"}],
        })

        witness_requests = []
        lifecycles = []
        try:
            server_thread = threading.Thread(target=server.serve_forever,
                                             kwargs={"poll_interval": 0.05})
            server_thread.daemon = True
            server_thread.start()

            # pair 1: A vs B on resource A (A allowed, B denied)
            d1 = ControlledDifferentialDispatcher(store, scope_validator=scope)
            d1.install_source(lambda ctx: SYNTHETIC_A
                              if ctx.principal_ref == PRINCIPAL_A else SYNTHETIC_B)
            with _AllowlistGuard(port):
                w1 = d1.execute_pair(
                    *self._contexts(base_url, "a" * 32),
                    certification=FULL_CERT,
                    expected_outcomes={"baseline": AuthorizationOutcome.ALLOW,
                                       "variant": AuthorizationOutcome.DENY})
                # pair 2: B vs A on resource B (B allowed, A denied)
                b2 = _context(credential_ref=CRED_B, principal=PRINCIPAL_B,
                              role="baseline", pair="b" * 32,
                              url=f"{base_url}/resource-b",
                              certified=False).certify_gates(FULL_CERT)
                v2 = _context(credential_ref=CRED_A, principal=PRINCIPAL_A,
                              role="variant", pair="b" * 32,
                              url=f"{base_url}/resource-b",
                              certified=False).certify_gates(FULL_CERT)
                d2 = ControlledDifferentialDispatcher(store, scope_validator=scope)
                d2.install_source(lambda ctx: SYNTHETIC_B
                                  if ctx.principal_ref == PRINCIPAL_B else SYNTHETIC_A)
                w2 = d2.execute_pair(b2, v2, certification=FULL_CERT,
                                     expected_outcomes={
                                         "baseline": AuthorizationOutcome.ALLOW,
                                         "variant": AuthorizationOutcome.DENY})
            witness_requests = list(w1.requests) + list(w2.requests)
            lifecycles = list(w1.credential_lifecycle) + list(w2.credential_lifecycle)
        finally:
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=2.0)

        # exactly one request per side, two per pair, four total
        self.assertEqual(len(witness_requests), 4)
        self.assertTrue(all(r.method == "GET" for r in witness_requests))
        # four-state matrix outcomes
        outcomes = {(r.principal_ref, r.path): r.outcome for r in witness_requests}
        self.assertEqual(
            outcomes[(PRINCIPAL_A, "/resource-a")], AuthorizationOutcome.ALLOW)
        self.assertEqual(
            outcomes[(PRINCIPAL_B, "/resource-a")], AuthorizationOutcome.DENY)
        self.assertEqual(
            outcomes[(PRINCIPAL_B, "/resource-b")], AuthorizationOutcome.ALLOW)
        self.assertEqual(
            outcomes[(PRINCIPAL_A, "/resource-b")], AuthorizationOutcome.DENY)
        # suppression: credential-bearing evidence has NO echo channels
        for r in witness_requests:
            blob = " | ".join(r.evidence_lines)
            self.assertNotIn("Bearer", blob)
            self.assertNotIn("X-Auth-echo", blob)
            self.assertNotIn("token=", blob)
            self.assertNotIn("%53", blob)
            self.assertNotIn(SYNTHETIC_A, blob)
            self.assertNotIn(SYNTHETIC_B, blob)
        # statuses match the matrix
        statuses = {(r.principal_ref, r.path): r.status for r in witness_requests}
        self.assertEqual(statuses[(PRINCIPAL_A, "/resource-a")], 200)
        self.assertEqual(statuses[(PRINCIPAL_B, "/resource-a")], 403)
        self.assertEqual(statuses[(PRINCIPAL_B, "/resource-b")], 200)
        self.assertEqual(statuses[(PRINCIPAL_A, "/resource-b")], 403)
        # witness containment
        for w in (w1, w2):
            blob = json.dumps(w.to_safe_dict())
            self.assertNotIn(SYNTHETIC_A, blob)
            self.assertNotIn(SYNTHETIC_B, blob)
            self.assertEqual(w.ai_calls, 0)
            self.assertFalse(w.external_network_contacted)
            self.assertFalse(w.credential_values_persisted)
        # no listener remains
        probe = socket.socket()
        self.assertRaises(ConnectionRefusedError,
                          probe.connect, ("127.0.0.1", port))
        probe.close()

    def test_scope_mismatch_blocks_before_resolution(self):
        server, state = _make_fixture_server()
        port = server.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        store = self._store_pair()
        scope = ScopeValidator()
        scope.load_scope_from_dict(PROGRAM, {
            "program_id": PROGRAM,
            "in_scope": [],   # NOTHING in scope for this program
        })
        # the credential is bound to PROGRAM but PROGRAM has an empty scope:
        # scope validation must fail closed BEFORE credential resolution
        d = ControlledDifferentialDispatcher(store, scope_validator=scope)
        d.install_source(lambda ctx: SENTINEL)
        try:
            threading.Thread(target=server.serve_forever,
                             kwargs={"poll_interval": 0.05}, daemon=True).start()
            with _AllowlistGuard(port):
                with self.assertRaises(DispatchRefusedError) as caught:
                    d.execute_pair(
                        _context(url=f"{base_url}/resource-a"),
                        _context(credential_ref=None, principal="pv",
                                 role="variant",
                                 url=f"{base_url}/resource-a"),
                        FULL_CERT)
            self.assertIn("scope validation failed", str(caught.exception))
            # no request was made and the credential was not consumed
            self.assertEqual(len(state.received), 0)
            self.assertEqual(store.status_of(CRED_A), CredentialStatus.ACTIVE)
        finally:
            server.shutdown()
            server.server_close()

    def test_dispatch_exception_fixed_format_no_retry(self):
        """A transport failure surfaces as a fixed-format UNKNOWN outcome;
        no second request is attempted."""
        store = self._store_pair()
        scope = ScopeValidator()
        scope.load_scope_from_dict(PROGRAM, {
            "program_id": PROGRAM,
            "in_scope": [{"value": "127.0.0.1", "asset_type": "ip"}],
        })
        d = ControlledDifferentialDispatcher(store, scope_validator=scope)
        d.install_source(lambda ctx: SENTINEL)

        calls = {"n": 0}

        def failing_get(*a, **kw):
            calls["n"] += 1
            raise RuntimeError(f"connection exploded token={SENTINEL}")

        # inject failing transport at the exact dispatch point
        import requests as requests_module
        with mock.patch.object(requests_module, "get", side_effect=failing_get):
            with _HardNetworkGuard():
                witness = d.execute_pair(
                    _context(certified=False).certify_gates(FULL_CERT),
                    _context(credential_ref=None, principal="pv", role="variant",
                             certified=False).certify_gates(FULL_CERT),
                    FULL_CERT)
        # exactly one request per side (2 total): transport failure finalizes
        # that side as UNKNOWN — no retry, no replacement, no third request
        self.assertEqual(calls["n"], 2)
        baseline_req = [r for r in witness.requests if r.role == "baseline"][0]
        self.assertIsNone(baseline_req.status)
        self.assertIn("EXECUTION_ERROR[", baseline_req.error_category)
        self.assertNotIn(SENTINEL, baseline_req.error_category)
        self.assertNotIn("exploded", baseline_req.error_category)

    def test_transport_material_single_use(self):
        from agent.credential_resolution import build_transport_material, CredentialMaterialHandle
        handle = CredentialMaterialHandle(
            value=SENTINEL, source_kind=CredentialSourceKind.SYNTHETIC_TEST,
            transport_type=CredentialTransportType.BEARER_TOKEN)
        material = build_transport_material(handle)
        name, value = material.take()
        self.assertEqual((name, value), ("Authorization", "Bearer " + SENTINEL))
        with self.assertRaises(Exception):
            material.take()  # replay rejected
        with self.assertRaises(Exception):
            build_transport_material(handle)  # handle burned

    def test_scope_possession_does_not_expand_scope(self):
        """A credential for an in-scope program grants nothing on an
        out-of-scope hostname (blocked BEFORE resolution)."""
        store = self._store_pair()
        scope = ScopeValidator()
        scope.load_scope_from_dict(PROGRAM, {
            "program_id": PROGRAM,
            "in_scope": [{"value": "127.0.0.1", "asset_type": "ip"}],
        })
        d = ControlledDifferentialDispatcher(store, scope_validator=scope)
        d.install_source(lambda ctx: SENTINEL)
        with _HardNetworkGuard():
            with self.assertRaises(DispatchRefusedError) as caught:
                d.execute_pair(
                    _context(url="http://203.0.113.5/resource-a"),  # TEST-NET-3
                    _context(credential_ref=None, principal="pv", role="variant",
                             url="http://203.0.113.5/resource-a"),
                    FULL_CERT)
        self.assertIn("outside the sanctioned", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
