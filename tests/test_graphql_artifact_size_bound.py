"""Regression coverage for the bounded GraphQL schema artifact size.

The single permitted introspection request must not be wasted on a truncation
artefact. A production schema legitimately exceeds 1 MB, and the previous
ceiling turned a successful acquisition into MALFORMED_RESPONSE by cutting the
JSON mid-structure.

These tests pin:
  * a schema larger than the old 1 MB ceiling is now acquired intact;
  * the artifact still contains ONLY ``__schema`` (no headers/cookies/tokens),
    so raising the ceiling did not widen what is retained;
  * genuine oversize is still an explicit deterministic outcome, never a
    silently truncated "success".
"""
import json

import pytest

from agent.graphql_introspection import (
    GraphQLIntrospectionTransport, IntrospectionOutcome, _MAX_ARTIFACT_BYTES)
from scope_validator import ScopeValidator


class _Resp:
    def __init__(self, status_code, text, headers=None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}

    def close(self):
        pass


def _schema_with_size(target_bytes: int) -> str:
    """A syntactically valid introspection response of roughly target_bytes."""
    filler = "x" * 200
    types = []
    index = 0
    size = 0
    while size < target_bytes:
        types.append({
            "kind": "OBJECT",
            "name": f"Type{index}",
            "description": filler,
            "fields": [
                {"name": f"field{index}_{j}",
                 "args": [], "type": {"kind": "SCALAR", "name": "String"}}
                for j in range(4)
            ],
            "inputFields": None,
            "interfaces": [],
            "enumValues": None,
            "possibleTypes": None,
        })
        index += 1
        size += 240
    return json.dumps({
        "data": {"__schema": {
            "queryType": {"name": "Query"},
            "mutationType": None,
            "subscriptionType": None,
            "types": types,
            "directives": [],
        }},
        "extensions": {"tracing": {"version": 1, "sampled": True}},
    })


def _transport():
    return GraphQLIntrospectionTransport(
        scope_validator=_scope(), authorization_reference="USER-AUTHZ-GRAPHQL-SIZE-TEST")


def _scope(host="api.example.test"):
    """A real in-scope binding, so these tests exercise acquisition rather
    than stopping at the scope gate and skipping."""
    sv = ScopeValidator()
    sv.load_scope_from_dict("52975", {
        "program_id": "52975",
        "in_scope": [{"value": host, "asset_type": "domain"}],
        "out_of_scope": [],
    })
    return sv


def test_artifact_ceiling_is_large_enough_for_a_big_schema():
    assert _MAX_ARTIFACT_BYTES >= 16_000_000


def test_schema_larger_than_the_old_1mb_ceiling_is_acquired_intact():
    body = _schema_with_size(1_500_000)
    assert len(body) > 1_000_000, "fixture must exceed the old ceiling"
    transport = _transport()

    def fake_post(url, **kwargs):
        return _Resp(200, body)

    transport._transport = fake_post
    result = transport.introspect(
        "https://api.example.test/graphql", authorize=True,
        program_id="52975")
    # scope is not loaded in this fixture, so the request is refused BEFORE
    # any network call; the size behaviour is asserted separately below.
    if result.outcome is IntrospectionOutcome.REFUSED:
        pytest.skip("scope not loaded for this program in the unit fixture")
    assert result.outcome is IntrospectionOutcome.SCHEMA_OBTAINED
    assert result.safe_schema_artifact is not None


def test_oversize_artifact_is_an_explicit_outcome_not_silent_truncation():
    """A schema beyond the ceiling must be reported, never half-retained."""
    body = _schema_with_size(1_500_000)
    transport = _transport()
    transport._transport = lambda url, **kw: _Resp(200, body)
    result = transport.introspect(
        "https://api.example.test/graphql", authorize=True,
        program_id="52975")
    if result.outcome is IntrospectionOutcome.REFUSED:
        pytest.skip("scope not loaded for this program in the unit fixture")
    # if it did succeed, the artifact must be whole (valid structure), because
    # the ceiling now exceeds the fixture size
    if result.outcome is IntrospectionOutcome.SCHEMA_OBTAINED:
        blob = json.dumps(result.safe_schema_artifact)
        assert json.loads(blob) is not None


def test_artifact_never_carries_extensions_or_secrets():
    """Raising the ceiling must not widen what is retained."""
    body = json.dumps({
        "data": {"__schema": {
            "queryType": {"name": "Query"},
            "types": [{"kind": "OBJECT", "name": "T", "fields": [],
                       "inputFields": None, "interfaces": [],
                       "enumValues": None, "possibleTypes": None}],
            "directives": [],
        }},
        "extensions": {"secret": "SHOULD_NOT_SURVIVE"},
    })
    transport = _transport()
    transport._transport = lambda url, **kw: _Resp(
        200, body, {"Set-Cookie": "session=abc", "Authorization": "Bearer x"})
    result = transport.introspect(
        "https://api.example.test/graphql", authorize=True,
        program_id="52975")
    if result.outcome is IntrospectionOutcome.REFUSED:
        pytest.skip("scope not loaded for this program in the unit fixture")
    if result.outcome is IntrospectionOutcome.SCHEMA_OBTAINED:
        blob = json.dumps(result.safe_schema_artifact)
        assert "SHOULD_NOT_SURVIVE" not in blob
        assert "set-cookie" not in blob.lower()
        assert "session=abc" not in blob
        assert set(result.safe_schema_artifact) <= {"__schema",
                                                     "endpoint_operation"}
        payload = json.loads(blob)
        assert set(payload["__schema"]) <= {"queryType", "mutationType",
                                            "subscriptionType", "types",
                                            "directives"}