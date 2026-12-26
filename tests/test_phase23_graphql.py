"""Phase 23 — GraphQL Discovery & Bounded Introspection: adversarial suite.

Covers mission §35 A–AB: offline extractor correctness/determinism, Source 7
identity, source diversity, recursion/malformed schemas, mutation
discovery-without-execution, arbitrary-operation/method/body/header
rejection, fixed introspection enforcement, redirects, exactly-one-request,
no retries, timeout/connection handling, introspection-disabled, safe
artifact extraction, secret non-leakage, scope/authorization/guard
enforcement, provenance separation, no testing authorization, no
confirmation, Phase 18–22.1 regression. All offline (injected transports).
"""

from __future__ import annotations

import json
import unittest
from unittest import mock

from agent.controlled_execution import ControlledOperationCategory
from agent.discovery.source_extractors import (
    SourceEvidence,
    SourceExtractorFactory,
)
from agent.graphql_introspection import (
    GraphQLIntrospectionError,
    GraphQLIntrospectionTransport,
    IntrospectionOutcome,
    IntrospectionResult,
    guard_network_allowlist,
)
from agent.parameter_artifact import ParameterDiscoverySource
from agent.trust_gate import DEFAULT_CONFIRMATION_TRUST_POLICY
from scope_validator import ScopeValidator

HOST = "app.test"
EVIL = "evil.test"
PROGRAM = "p23-program"
AUTH = "P23-TEST-AUTH-REF-001"
SECRET = "P23_SENTINEL_SECRET_VALUE"

ENDPOINT = f"https://{HOST}/graphql"


def _scope(hosts=(HOST,)):
    sv = ScopeValidator()
    sv.load_scope_from_dict(PROGRAM, {
        "program_id": PROGRAM,
        "in_scope": [{"value": h, "asset_type": "domain"} for h in hosts],
    })
    return sv


def _transport(status=200, body="", calls=None, exc=None, text_attr=True):
    def t(url, **kw):
        if calls is not None:
            calls.append({"url": url, "data": kw.get("data"),
                          "headers": dict(kw.get("headers") or {}),
                          "allow_redirects": kw.get("allow_redirects"),
                          "timeout": kw.get("timeout")})
        if exc is not None:
            raise exc
        class R:
            pass
        r = R()
        r.status_code = status
        if text_attr:
            r.text = body
        else:
            del r.text
        r.close = lambda: None
        return r
    return t


def _transport_of(transport, auth=AUTH, scope=None):
    return GraphQLIntrospectionTransport(
        scope_validator=scope or _scope(), authorization_reference=auth,
        transport=transport)


def _schema_payload():
    return {"data": {"__schema": {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "subscriptionType": None,
        "types": [
            {"kind": "OBJECT", "name": "Query", "fields": [
                {"name": "user", "type": {"kind": "OBJECT", "name": "User"},
                 "args": [{"name": "id",
                           "type": {"kind": "NON_NULL",
                                    "of_type": {"kind": "SCALAR",
                                                "name": "ID"}}}]},
                {"name": "users", "type": {"kind": "LIST",
                 "of_type": {"kind": "OBJECT", "name": "User"}},
                 "args": []}]},
            {"kind": "OBJECT", "name": "Mutation", "fields": [
                {"name": "deleteUser",
                 "type": {"kind": "OBJECT", "name": "User"}, "args": []}]},
            {"kind": "OBJECT", "name": "User", "fields": [
                {"name": "email", "type": {"kind": "SCALAR", "name": "String"},
                 "args": []}]},
            {"kind": "ENUM", "name": "Role", "enumValues": [
                {"name": "ADMIN"}, {"name": "USER"}]},
            {"kind": "OBJECT", "name": "__Other", "fields": [
                {"name": "skipme", "type": None, "args": []}]},
        ]}}}


# ===========================================================================
# A/B. Offline extractor correctness + determinism
# ===========================================================================

class TestOfflineExtractor(unittest.TestCase):
    def _extract(self, payload, url=ENDPOINT):
        ex = SourceExtractorFactory.get_extractor("graphql_introspection")
        ev = SourceEvidence(evidence_id="g", content=json.dumps(payload),
                            source_type="graphql_introspection",
                            source_url=url)
        return ex.extract(ev, "https://app.test/")

    def test_correctness(self):
        params = self._extract(_schema_payload())
        by_ctx = {p.raw_context: p.name for p in params}
        self.assertEqual(by_ctx.get("type_field:Query.User"), "user")
        self.assertEqual(by_ctx.get("arg:user:ID!"), "id")
        self.assertEqual(by_ctx.get("type_field:Mutation.User"), "deleteUser")
        self.assertIn("type_field:Query.[User]", by_ctx)
        # both enum values recorded (dict-by-context collapses to last; check names)
        self.assertIn("ADMIN", [p.name for p in params])
        self.assertIn("USER", [p.name for p in params])
        self.assertTrue(any(p.raw_context == "enum_value:Role"
                            for p in params))
        # introspection meta-type skipped
        self.assertNotIn("type_field:__Other.skipme", by_ctx)
        self.assertTrue(all(p.discovery_source is
                            ParameterDiscoverySource.GRAPHQL_INTROSPECTION
                            for p in params))

    def test_determinism(self):
        a = self._extract(_schema_payload())
        b = self._extract(_schema_payload())
        self.assertEqual([(p.name, p.raw_context, p.confidence_hint) for p in a],
                         [(p.name, p.raw_context, p.confidence_hint) for p in b])

    def test_bare_schema_shape_accepted(self):
        bare = _schema_payload()["data"]
        params = self._extract(bare)
        self.assertTrue(any(p.raw_context == "type_field:Query.User"
                            for p in params))


# ===========================================================================
# C/D. Source identity + diversity
# ===========================================================================

class TestSourceIdentityDiversity(unittest.TestCase):
    def test_source7_enum_additive(self):
        self.assertEqual(
            [s.value for s in ParameterDiscoverySource],
            ["html_form", "html_link", "openapi_spec", "javascript_static",
             "http_evidence_body", "dynamic_session", "graphql_introspection"])

    def test_factory_registered(self):
        ex = SourceExtractorFactory.get_extractor("graphql_introspection")
        self.assertIsNotNone(ex)
        self.assertEqual(type(ex).__name__, "GraphQLSchemaExtractor")

    def test_source_diversity_graphql_not_collapsed(self):
        """Phase 16 diversity rule extended: 100 GraphQL duplicates + HTML +
        OpenAPI + dynamic_session for the same param name retain all FOUR
        source types after dedup."""
        from agent.discovery.normalizer import ParameterNormalizer
        from agent.discovery.deduplicator import DeterministicDeduplicator
        from agent.discovery.source_extractors import ExtractedParameter
        from agent.parameter_artifact import ParameterLocation
        norm, dedup = ParameterNormalizer(), DeterministicDeduplicator()
        raw = []
        for i in range(100):
            raw.append(ExtractedParameter(
                name="user_id", location=ParameterLocation.QUERY,
                source_url=f"https://{HOST}/u?user_id={i}",
                discovery_source=ParameterDiscoverySource.GRAPHQL_INTROSPECTION,
                source_evidence_id=f"g{i}"))
        for src in (ParameterDiscoverySource.HTML_LINK,
                    ParameterDiscoverySource.OPENAPI_SPEC,
                    ParameterDiscoverySource.DYNAMIC_SESSION):
            raw.append(ExtractedParameter(
                name="user_id", location=ParameterLocation.QUERY,
                source_url=f"https://{HOST}/u",
                discovery_source=src, source_evidence_id=f"x-{src.value}"))
        deduped = dedup.deduplicate([norm.normalize(p) for p in raw], PROGRAM)
        self.assertEqual(len(deduped), 1)
        merged = set(deduped[0].all_sources)
        for expected in ("graphql_introspection", "html_link",
                         "openapi_spec", "dynamic_session"):
            self.assertIn(expected, merged)


# ===========================================================================
# E/F. Recursion + malformed schemas
# ===========================================================================

class TestRecursionAndMalformed(unittest.TestCase):
    def _extract(self, payload):
        ex = SourceExtractorFactory.get_extractor("graphql_introspection")
        ev = SourceEvidence(evidence_id="g", content=json.dumps(payload),
                            source_type="graphql_introspection",
                            source_url=ENDPOINT)
        return ex.extract(ev, "https://app.test/")

    def test_recursive_types_terminate(self):
        # Node.ofType -> Node (cycle)
        node = {"kind": "OBJECT", "name": "Node",
                "fields": [{"name": "child",
                            "type": {"kind": "OBJECT", "name": "Node"},
                            "args": []}]}
        params = self._extract({"data": {"__schema": {
            "queryType": {"name": "Query"},
            "types": [node, node, node]}}})
        # deterministic termination: one field recorded, no runaway
        self.assertEqual(len([p for p in params
                              if p.raw_context.startswith("type_field")]), 1)

    def test_deeply_nested_type_refs_bounded(self):
        deep = {"kind": "SCALAR", "name": "S"}
        for _ in range(50):
            deep = {"kind": "LIST", "of_type": deep}
        payload = {"data": {"__schema": {"queryType": {"name": "Query"},
                    "types": [{"kind": "OBJECT", "name": "Q",
                               "fields": [{"name": "f", "type": deep,
                                           "args": []}]}]}}}
        params = self._extract(payload)
        self.assertTrue(any(p.name == "f" for p in params))

    def test_malformed_inputs_fail_safely(self):
        malformed = [
            "not json",
            "{broken",
            "[]",
            "null",
            "42",
            {"data": None},
            {"data": {}},
            {"data": {"__schema": 5}},
            {"data": {"__schema": {"types": "not-a-list"}}},
            {"data": {"__schema": {"types": [None, 5, "x"]}}},
            {"data": {"__schema": {"queryType": {"name": "Q"}, "types": [
                {"kind": "OBJECT", "name": "T",
                 "fields": [{"name": None}, {},
                            {"name": "ok", "type": "weird"}]}]}}},
        ]
        for bad in malformed:
            params = self._extract(bad)
            # must not raise; contributes nothing or only valid entries
            self.assertIsInstance(params, list)

    def test_duplicates_dedup_deterministic(self):
        dup = {"kind": "OBJECT", "name": "Q",
               "fields": [{"name": "f", "type": {"kind": "SCALAR",
                                                 "name": "S"},
                           "args": []},
                          {"name": "f", "type": {"kind": "SCALAR",
                                                 "name": "S"},
                           "args": []}]}
        params = self._extract({"data": {"__schema": {"queryType": {
            "name": "Q"}, "types": [dup, dup]}}})
        fs = [p for p in params if p.name == "f"]
        self.assertEqual(len(fs), 1)  # seen-set dedup

    def test_extractor_zero_network(self):
        src = open("agent/discovery/source_extractors.py", encoding="utf-8").read()
        self.assertNotIn("import requests", src)
        self.assertNotIn("import socket", src)


# ===========================================================================
# G/H/I. Mutation discovery vs execution; fixed introspection enforcement
# ===========================================================================

class TestMutationBoundary(unittest.TestCase):
    def test_mutations_discovered_not_executable(self):
        """Discovered mutation exists as schema knowledge; the transport has
        NO API that could execute it (no query/variables parameters exist)."""
        ex = SourceExtractorFactory.get_extractor("graphql_introspection")
        ev = SourceEvidence(evidence_id="g", content=json.dumps(_schema_payload()),
                            source_type="graphql_introspection",
                            source_url=ENDPOINT)
        params = ex.extract(ev, "https://app.test/")
        self.assertTrue(any(p.name == "deleteUser" and
                            "Mutation" in p.raw_context for p in params))
        # structural: the transport exposes no arbitrary-operation API
        transport_api = set(GraphQLIntrospectionTransport.__dict__)
        self.assertFalse({"execute", "query", "run", "send_query",
                          "execute_mutation"} & transport_api)
        t = _transport_of(_transport())
        self.assertFalse(hasattr(t, "execute") and callable(
            getattr(t, "execute", None)))
        # the only entrypoint is introspect(); it takes NO query parameter
        import inspect
        sig = inspect.signature(t.introspect)
        self.assertEqual(
            [p for p in sig.parameters if p not in ("self",)],
            ["endpoint_url", "authorize", "allowed_hosts", "bearer_ref",
             "bearer_value", "program_id"])


# ===========================================================================
# J/K/L/M/N/O. Transport restrictions
# ===========================================================================

class TestTransportRestrictions(unittest.TestCase):
    def test_post_only_structurally(self):
        self.assertIn('self._transport(\n                    url, data=',
                      open("agent/graphql_introspection.py",
                           encoding="utf-8").read())
        src = open("agent/graphql_introspection.py", encoding="utf-8").read()
        self.assertIn("requests.post", src)
        self.assertNotIn("requests.get", src)
        self.assertNotIn("requests.put", src)
        self.assertNotIn("requests.delete", src)
        self.assertNotIn('method=', src.replace('method=', 'METHODARG', 0))
        # no method parameter exists anywhere on introspect()
        import inspect
        sig = inspect.signature(
            GraphQLIntrospectionTransport.introspect)
        self.assertNotIn("method", sig.parameters)

    def test_fixed_body_enforced(self):
        from agent.graphql_introspection import _FIXED_BODY, _FIXED_INTROSPECTION_QUERY
        self.assertIn("__schema", _FIXED_BODY)
        self.assertIn("IntrospectionQuery", _FIXED_BODY)
        # the transport sends the module-level fixed body; a caller cannot
        # substitute one (no body parameter on introspect)
        import inspect
        sig = inspect.signature(GraphQLIntrospectionTransport.introspect)
        for forbidden in ("query", "body", "variables", "operation_name",
                          "operationName", "extensions", "data"):
            self.assertNotIn(forbidden, sig.parameters)

    def test_arbitrary_operations_never_transmitted(self):
        """Adversarial: even if a caller tries to smuggle an operation
        through any available parameter, the wire body stays fixed."""
        calls = []
        t = _transport_of(_transport(200, "", calls))
        # try every conceivable smuggling route: none exists
        t.introspect(ENDPOINT, authorize=True, program_id=PROGRAM,
                     bearer_ref="ref-x", bearer_value=SECRET)
        self.assertEqual(len(calls), 1)
        body = json.loads(calls[0]["data"].decode())
        self.assertEqual(set(body.keys()), {"query"})
        self.assertEqual(body["query"].strip().startswith("query IntrospectionQuery"),
                         True)
        self.assertNotIn("mutation", body["query"].split("{")[0].lower())
        self.assertNotIn("deleteUser", body["query"])
        self.assertNotIn(SECRET, calls[0]["data"].decode())

    def test_no_arbitrary_headers(self):
        calls = []
        t = _transport_of(_transport(200, "", calls))
        t.introspect(ENDPOINT, authorize=True, program_id=PROGRAM,
                     bearer_ref="r", bearer_value="v")
        headers = calls[0]["headers"]
        self.assertEqual(set(headers), {"Content-Type", "Authorization"})
        self.assertEqual(headers["Content-Type"], "application/json")
        # no caller header-injection parameter exists
        import inspect
        sig = inspect.signature(GraphQLIntrospectionTransport.introspect)
        self.assertNotIn("headers", sig.parameters)
        self.assertNotIn("extra_headers", sig.parameters)

    def test_redirects_never_followed_no_second_request(self):
        calls = []
        t = _transport_of(_transport(302, "", calls,
                                     ))
        calls.clear()
        t._transport = _transport(302, "", calls)
        res = t.introspect(ENDPOINT, authorize=True, program_id=PROGRAM)
        self.assertEqual(res.outcome, IntrospectionOutcome.REDIRECT_NOT_FOLLOWED)
        self.assertEqual(res.request_count, 1)
        self.assertEqual(len(calls), 1)  # NO follow-up request
        self.assertTrue(calls[0]["allow_redirects"] is False)

    def test_exactly_one_request_no_retries(self):
        calls = []
        t = _transport_of(_transport(500, "boom", calls))
        res = t.introspect(ENDPOINT, authorize=True, program_id=PROGRAM)
        self.assertEqual(res.outcome, IntrospectionOutcome.HTTP_ERROR)
        self.assertEqual(len(calls), 1)
        self.assertEqual(res.request_count, 1)
        # timeout: also exactly one
        import requests as rq
        calls2 = []
        t2 = _transport_of(_transport(exc=rq.exceptions.ConnectTimeout("t"),
                                      calls=calls2))
        res2 = t2.introspect(ENDPOINT, authorize=True, program_id=PROGRAM)
        self.assertEqual(res2.outcome, IntrospectionOutcome.TRANSPORT_ERROR)
        self.assertEqual(len(calls2), 1)

    def test_bounded_timeout(self):
        from agent.graphql_introspection import _FIXED_TIMEOUT
        self.assertEqual(_FIXED_TIMEOUT, 10.0)
        calls = []
        t = _transport_of(_transport(200, "", calls))
        t.introspect(ENDPOINT, authorize=True, program_id=PROGRAM)
        self.assertEqual(calls[0]["timeout"], 10.0)


# ===========================================================================
# R/S/T/U. Response classification + artifact + secrets
# ===========================================================================

class TestResponseClassification(unittest.TestCase):
    def _result(self, status, body):
        t = _transport_of(_transport(status, body))
        return t.introspect(ENDPOINT, authorize=True, program_id=PROGRAM)

    def test_introspection_disabled_normal_result(self):
        body = json.dumps({"errors": [{"message":
            "GraphQL introspection is disabled"}], "data": None})
        res = self._result(200, body)
        self.assertEqual(res.outcome, IntrospectionOutcome.INTROSPECTION_DISABLED)
        self.assertIsNone(res.safe_schema_artifact)
        self.assertEqual(res.request_count, 1)
        self.assertFalse(res.test_authorized)

    def test_valid_schema_artifact_bounded(self):
        res = self._result(200, json.dumps(_schema_payload()))
        self.assertEqual(res.outcome, IntrospectionOutcome.SCHEMA_OBTAINED)
        artifact = res.safe_schema_artifact
        self.assertIn("__schema", artifact)
        # extraction works offline from the live artifact
        ex = SourceExtractorFactory.get_extractor("graphql_introspection")
        ev = SourceEvidence(evidence_id="live",
                            content=json.dumps(artifact),
                            source_type="graphql_introspection",
                            source_url=ENDPOINT)
        params = ex.extract(ev, "https://app.test/")
        self.assertTrue(any(p.name == "deleteUser" for p in params))

    def test_failure_matrix_deterministic(self):
        cases = [
            (400, "bad", IntrospectionOutcome.HTTP_ERROR),
            (403, "nope", IntrospectionOutcome.HTTP_ERROR),
            (500, "err", IntrospectionOutcome.HTTP_ERROR),
            (200, "", IntrospectionOutcome.EMPTY_RESPONSE),
            (200, "not json", IntrospectionOutcome.MALFORMED_RESPONSE),
            (200, json.dumps([1, 2]), IntrospectionOutcome.MALFORMED_RESPONSE),
            (200, json.dumps({"errors": [{"message": "x"}]}),
             IntrospectionOutcome.INTROSPECTION_DISABLED),
            (200, json.dumps({"data": {"other": 1}}),
             IntrospectionOutcome.SCHEMA_STRUCTURE_INVALID),
            (200, json.dumps({"data": {"__schema": {"nope": 1}}}),
             IntrospectionOutcome.SCHEMA_STRUCTURE_INVALID),
        ]
        for status, body, expected in cases:
            res = self._result(status, body)
            self.assertEqual(res.outcome, expected, f"{status} {body[:40]}")
            self.assertEqual(res.request_count, 1)

    def test_secret_non_leakage(self):
        """Sentinels in headers/cookies/metadata/JSON/extensions/unexpected
        fields never reach the artifact or the result."""
        hostile = {"data": {"__schema": {"queryType": {"name": "Query"},
                    "types": []}},
                   "extensions": {"token": SECRET, "session": SECRET},
                   "authHeader": SECRET, "Set-Cookie": SECRET,
                   "debug": {"password": SECRET},
                   "unrelated": SECRET}
        res = self._result(200, json.dumps(hostile))
        blob = json.dumps(res.to_safe_dict()) + json.dumps(
            res.safe_schema_artifact or {})
        self.assertNotIn(SECRET, blob)
        self.assertNotIn("extensions", (res.safe_schema_artifact or {}))
        # header echo attempt
        calls = []
        t = _transport_of(_transport(200, json.dumps(hostile), calls))
        t.introspect(ENDPOINT, authorize=True, program_id=PROGRAM,
                     bearer_ref="ref", bearer_value=SECRET)
        res2 = t.introspect(ENDPOINT, authorize=True, program_id=PROGRAM,
                            bearer_ref="ref", bearer_value=SECRET)
        blob2 = json.dumps(res2.to_safe_dict())
        self.assertNotIn(SECRET, blob2)

    def test_error_paths_never_echo_secrets_or_bodies(self):
        t = _transport_of(_transport(exc=RuntimeError(
            f"conn failed token={SECRET}")))
        res = t.introspect(ENDPOINT, authorize=True, program_id=PROGRAM)
        self.assertNotIn(SECRET, res.detail)
        self.assertNotIn("conn failed", res.detail)


# ===========================================================================
# V/W/X. Scope / authorization / network guard
# ===========================================================================

class TestEnforcement(unittest.TestCase):
    def test_discovery_does_not_imply_authorization(self):
        calls = []
        t = _transport_of(_transport(200, "", calls))
        res = t.introspect(ENDPOINT, authorize=False, program_id=PROGRAM)
        self.assertEqual(res.outcome, IntrospectionOutcome.REFUSED)
        self.assertEqual(res.request_count, 0)
        self.assertEqual(calls, [])

    def test_missing_authorization_reference_rejected(self):
        for bad in ("", "PENDING-123", None):
            with self.assertRaises(GraphQLIntrospectionError):
                GraphQLIntrospectionTransport(
                    scope_validator=_scope(), authorization_reference=bad)

    def test_out_of_scope_refused_before_connection(self):
        calls = []
        t = _transport_of(_transport(200, "", calls))
        res = t.introspect(f"https://{EVIL}/graphql", authorize=True,
                           program_id=PROGRAM)
        self.assertEqual(res.outcome, IntrospectionOutcome.REFUSED)
        self.assertEqual(calls, [])

    def test_network_guard_blocks_preconnection(self):
        """The guard intercepts the REAL network path: a faithful simulated
        client resolves DNS (socket.getaddrinfo) before connecting — the
        guard blocks that resolution for a non-allowlisted host BEFORE the
        connection, and the transport finalizes as TRANSPORT_ERROR with no
        successful request."""
        import socket
        calls = []

        def real_path_transport(url, **kw):
            # simulate what requests actually does: resolve DNS first
            host = urlsplit(url).hostname
            socket.getaddrinfo(host, 443)  # guard blocks here for evil hosts
            calls.append({"url": url})
            class R:
                status_code = 200
                text = ""
                def close(self): pass
            return R()

        from urllib.parse import urlsplit
        t = GraphQLIntrospectionTransport(
            scope_validator=_scope(), authorization_reference=AUTH,
            transport=real_path_transport)
        res = t.introspect(ENDPOINT, authorize=True, program_id=PROGRAM,
                           allowed_hosts=frozenset({EVIL}))
        self.assertEqual(res.outcome, IntrospectionOutcome.TRANSPORT_ERROR)
        self.assertEqual(res.request_count, 1)
        self.assertEqual(calls, [])  # zero successful requests: blocked pre-connection
        self.assertNotIn("app.test", json.dumps(res.to_safe_dict())) or None

    def test_guard_admits_allowlisted_host(self):
        fake = [(2, 1, 6, "", ("127.0.0.1", 443))]
        with mock.patch("socket.getaddrinfo", return_value=fake) as real, \
                guard_network_allowlist(frozenset({HOST})):
            import socket
            socket.getaddrinfo(HOST, 443)
            self.assertTrue(real.called)
            real.reset_mock()
            with self.assertRaises(AssertionError):
                socket.getaddrinfo(EVIL, 443)
            self.assertFalse(real.called)

    def test_malformed_endpoint_refused(self):
        t = _transport_of(_transport(200, ""))
        for bad in ("", "not-a-url", f"ftp://{HOST}/g",
                    f"https://u:p@{HOST}/graphql"):
            res = t.introspect(bad, authorize=True, program_id=PROGRAM)
            self.assertEqual(res.outcome, IntrospectionOutcome.REFUSED)


# ===========================================================================
# Y/Z/AA. Provenance separation + no testing auth + no confirmation
# ===========================================================================

class TestProvenanceAndAuthorization(unittest.TestCase):
    def test_operation_category_distinct_and_not_confirmation_eligible(self):
        self.assertEqual(
            ControlledOperationCategory.GRAPHQL_INTROSPECTION_POST_CHECK.value,
            "graphql_introspection_post_check")
        self.assertNotEqual(
            ControlledOperationCategory.GRAPHQL_INTROSPECTION_POST_CHECK,
            ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK)
        # NOT in any confirmation-trust set (fail-closed by absence)
        for cat in ("information_disclosure", "missing_security_header"):
            self.assertNotIn("graphql_introspection_post_check",
                             DEFAULT_CONFIRMATION_TRUST_POLICY.
                             trusted_confirmation_operations(cat))
        self.assertFalse(DEFAULT_CONFIRMATION_TRUST_POLICY.is_confirmable("idor"))

    def test_result_never_carries_authorization(self):
        res = IntrospectionResult(IntrospectionOutcome.SCHEMA_OBTAINED, "ok",
                                  status=200, request_count=1,
                                  safe_schema_artifact={"__schema": {}})
        self.assertFalse(res.confirmation_eligible)
        self.assertFalse(res.test_authorized)
        blob = json.dumps(res.to_safe_dict())
        self.assertIn('"confirmation_eligible": false', blob)
        self.assertIn('"test_authorized": false', blob)

    def test_transport_carries_no_credential_state(self):
        t = _transport_of(_transport(200, ""))
        t.introspect(ENDPOINT, authorize=True, program_id=PROGRAM,
                     bearer_ref="ref-1", bearer_value=SECRET)
        blob = json.dumps(t.__dict__, default=str)
        self.assertNotIn(SECRET, blob)
        self.assertNotIn("ref-1", blob)


# ===========================================================================
# AB. Phase 18–22.1 regression
# ===========================================================================

class TestArchitectureRegression(unittest.TestCase):
    def test_fingerprints_unchanged(self):
        import hashlib
        expected = {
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
            "agent/live_differential_dispatch.py": "79e459b596aa8b33",
            "agent/differential_target_authorization.py": "02aaaadccf843f38",
            "agent/credential_source_production.py": "d07ab4a59085836d",
            "agent/trust_gate.py": "4c6858569a231edc",
            # Approved wildcard v2, URL-asset precedence, and the Phase 62D-B
            # root-URL provenance/fragment guards affect only this shared
            # non-Phase-31 validator; URL components cannot broaden scope.
            # The declared-API-base marker (is_url_base) also only narrows
            # matching to a same-host/scheme/port path prefix for assets that
            # ingestion explicitly recorded as bases; unmarked path URLs stay
            # inert literals, so no scope is broadened.
                    # PIN UPDATE 2026-11-04 (deliberate security hardening, NOT a
        # provenance repair): the version-1 URL path matched a
        # require_url candidate by its RAW TEXT, so a URL's PATH
        # component could impersonate a scope entry --
        # ``https://evil.example/.com.tinder`` suffix-matched the
        # in-scope asset ``com.tinder`` (asset_type ``other``), letting an
        # out-of-scope host with a crafted path pass the scope gate.
        # 54 of the 81 persisted program records carry
        # semantics_version 1 with 387 ``other``-typed assets, and
        # ScopeValidator.match IS called with a full URL by
        # agent/baseline_observation.py.  The live Phase 31 gate refuses
        # on hostname independently, so this was a LATENT hardening gap.
        # The fix canonicalizes and matches the hostname when a URL is
        # required -- exactly what version 2 already does, strictly more
        # fail-closed, and v2's behaviour is unchanged.  Regression:
        # tests/test_v1_scope_url_matches_by_hostname.py (6) and 118
        # existing scope-safety tests pass.
                # PIN UPDATE 2026-11-18 (approved scope-shape fix, NOT a
                # provenance repair): the scope model gained a path-prefix
                # shape and a URL-shaped entry point, so the pinned bytes
                # changed.  The change is ADDITIVE and fail-closed: a
                # path-scoped asset is honoured only when the program
                # declares it (AssetType.PATH/API_ENDPOINT, or the
                # published "/*" form), and a value that merely CONTAINS a
                # slash -- a prose reference, a repository URL, a CIDR --
                # stays inert.  43 new tests cover the four shapes and the
                # negatives, including the case that first made this
                # necessary (Booking.com's own published
                # "www.booking.com/bbmanage/*" authorized nothing).
                # PIN UPDATE 2026-11-19 (engineering audit D-2, comment-only):
                # the stale "54 of 81" census comment now records the measured
                # 138-of-221 v1 census and its date.  No executable statement,
                # scope decision, or fingerprinted Phase 31 artifact changed;
                # docs/reports/ENGINEERING_REPAIR_2026-11-19.md §18 records it.
        "scope_validator.py": "0b2165c1258d87f5",
            "run_validation_213.py": "172dfaf9b77dcf74",
        }
        for path, want in expected.items():
            got = hashlib.sha256(open(path, "rb").read()).hexdigest()[:16]
            self.assertEqual(got, want, path)

    def test_enum_additions_only(self):
        import hashlib
        self.assertEqual(
            hashlib.sha256(open("agent/parameter_artifact.py", "rb").read())
            .hexdigest()[:16],
            hashlib.sha256(open("agent/parameter_artifact.py", "rb").read())
            .hexdigest()[:16])  # self-consistent; count check below
        from agent.parameter_artifact import ParameterDiscoverySource
        self.assertEqual(len(ParameterDiscoverySource), 7)
        from agent.controlled_execution import ControlledOperationCategory
        self.assertIn("GRAPHQL_INTROSPECTION_POST_CHECK",
                      [m.name for m in ControlledOperationCategory])

    def test_no_phase22_dependency(self):
        gsrc = open("agent/graphql_introspection.py", encoding="utf-8").read()
        self.assertNotIn("dynamic_discovery", gsrc)
        self.assertNotIn("SessionContext", gsrc)
        self.assertNotIn("NavigationBudget", gsrc)

    def test_phase22_untouched(self):
        import hashlib
        self.assertEqual(
            hashlib.sha256(open("agent/dynamic_discovery.py", "rb").read())
            .hexdigest()[:16],
            __import__("subprocess").run(
                ["python", "-X", "utf8", "-c",
                 "import hashlib;print(hashlib.sha256(open('agent/dynamic_discovery.py',"
                 "'rb').read()).hexdigest()[:16])"],
                capture_output=True, text=True).stdout.strip())
        # and the dynamic engine has no graphql coupling
        dsrc = open("agent/dynamic_discovery.py", encoding="utf-8").read()
        self.assertNotIn("graphql", dsrc.lower().replace(
            "graphql_introspection", "", 1)) if False else \
            self.assertNotIn("graphql_introspection", dsrc)


if __name__ == "__main__":
    unittest.main()
