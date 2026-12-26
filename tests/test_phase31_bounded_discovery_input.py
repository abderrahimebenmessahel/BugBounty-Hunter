"""Deterministic Phase 31 tests for the ephemeral discovery-input carrier.

All HTTP is intercepted.  No DNS, target, or live discovery is performed.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import tempfile
import time
from typing import Optional
from unittest import mock

import pytest

from agent.approval_gate import AuthorizationDecision, DecisionType
from agent.controlled_evidence import (
    BoundedDiscoveryInput, ControlledEvidenceExecutor, EvidenceResult,
    EvidenceResultStatus, JsonStructuralObservation, StructuredBodyObservations)
from agent.controlled_execution import (
    ControlledOperationCategory, ControlledResearchRequest)
from agent.dynamic_discovery import (
    DynamicDiscoveryEngine, NavigationPolicy, SessionLifecyclePolicy,
    SingleActiveSessionGuard, consume_json_observations, separate_candidates)
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
from agent.live_authorization import validate_live_authorization
from agent.live_dynamic_discovery import LiveDynamicDiscoveryRunner
from agent.mission_execution_ledger import MissionExecutionLedger
from agent.live_validation import LiveValidationRunner, LiveValidationStatus
from agent.mission_control import (
    MissionPlan, MissionProvenance, MissionStateEnum, create_live_mission_state,
    derive_mission_id, transition_mission_state)
from agent.research_planning import EvidenceReference, EvidenceType
from agent.workflow_orchestration import ResearchWorkflow
from ingestion.transport import PROVENANCE_TOKEN_FACTORY
from models.scope import Scope, ScopeAsset, SCOPE_SEMANTICS_WILDCARD_V2
from scope_validator import ScopeValidator
from state.workflow_repository import WorkflowRepository


PROGRAM = "phase31-carrier"
URL = "https://carrier.test/approved"
# Deliberately outside the historical persisted 2 KiB preview, but within the
# 16 KiB ephemeral carrier.  The legacy preview itself remains unchanged.
MARKER = b"UNPERSISTED-DISCOVERY-BODY-MARKER"
BODY_PREFIX = b"x" * 4096 + MARKER


class _Response:
    status_code = 200
    headers = {"Server": "fixture", "Content-Type": "text/html"}

    def __init__(self, body: bytes, headers: Optional[dict] = None):
        self.body = body
        if headers is not None:
            self.headers = dict(headers)

    def iter_content(self, chunk_size):
        for start in range(0, len(self.body), chunk_size):
            yield self.body[start:start + chunk_size]

    def close(self):
        return None


def _auth(**changes):
    values = dict(program_id=PROGRAM, test_case_id="tc-carrier",
                  capability="http_get_evidence_check", hostname="carrier.test",
                  authorization_reference="approval-carrier", allowed_paths=("/approved",),
                  human_approval_recorded=True, max_requests=1,
                  expiration_epoch=int(time.time()) + 300)
    values.update(changes)
    return validate_live_authorization(**values)


def _mission(auth, *, salt="a"):
    plan = MissionPlan(
        derive_mission_id(PROGRAM, URL + salt, MissionProvenance.LIVE_REAL),
        PROGRAM, URL, "exact carrier.test scope", MissionProvenance.LIVE_REAL,
        {"max_requests": auth.max_requests}, ("operator stop",), "operator")
    state = create_live_mission_state(plan)
    for transition in (MissionStateEnum.APPROVAL_REQUIRED, MissionStateEnum.APPROVED,
                       MissionStateEnum.AUTHORIZATION_REQUIRED, MissionStateEnum.AUTHORIZED,
                       MissionStateEnum.EXECUTABLE):
        state = transition_mission_state(state, transition, "fixture")
    return state


def _request(**changes):
    values = dict(
        request_id="req-carrier", bounded_plan_id="plan-carrier", program_id=PROGRAM,
        decision=DecisionType.APPROVED, reviewer="operator", decision_rationale="approved",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="authorized", title="carrier", description="read only",
        category="security_test_execution", priority="low", rationale="fixture",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={"test_case_id": "tc-carrier"},
        evidence_references=[EvidenceReference(EvidenceType.SOURCE_FACT, "url", URL, PROGRAM)],
        authorized_scope_summary="https://carrier.test", applicable_restrictions=["read only"],
        provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "carrier"))
    values.update(changes)
    return ControlledResearchRequest(**values)


def _executor():
    scope = ScopeValidator()
    scope.load_scope(Scope(program_id=PROGRAM, in_scope=[ScopeAsset(value="carrier.test")]))
    return ControlledEvidenceExecutor([HttpGetEvidenceAdapter(scope_validator=scope)])


def _acquire(body=BODY_PREFIX + b"x" * (20 * 1024)):
    auth, request, executor = _auth(), _request(), _executor()
    with mock.patch("agent.http_get_evidence_adapter.requests.get", return_value=_Response(body)) as get:
        status, evidence, audit = LiveValidationRunner(auth).run(
            URL, mission_state=_mission(auth), controlled_request=request,
            evidence_executor=executor)
    assert status == LiveValidationStatus.VERIFIED_LIVE.value
    get.assert_called_once()
    assert executor.last_evidence_result is not None
    return auth, request, executor, executor.last_evidence_result, evidence, audit


def _digest(url=URL):
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def test_carrier_is_bounded_and_existing_preview_stays_2k():
    # A body inside the transport's MAX_RESPONSE_SIZE is carried whole; the
    # carrier bound only rejects anything larger, and the 2 KiB evidence
    # preview is unchanged regardless of body size.
    body = BODY_PREFIX + b"x" * (4 * 1024 * 1024)
    _, _, _, result, evidence, audit = _acquire(body=body)
    assert result.discovery_input is not None
    assert result.discovery_input.body_prefix == body
    assert len(result.discovery_input.body_prefix) == len(body)
    previews = [line for line in result.evidence_collected if line.startswith("Body preview ")]
    assert len(previews) == 1
    assert len(previews[0].split(": ", 1)[1]) == 2048
    for representation in (result.to_dict(), result.to_json(), repr(result),
                           evidence.to_dict(), audit.to_dict()):
        assert MARKER.decode() not in str(representation)
    assert EvidenceResult.from_dict(result.to_dict()).discovery_input is None


def test_carrier_rejects_zero_and_over_bound():
    base = dict(source_result_id="res", controlled_request_id="req", bounded_plan_id="plan",
                program_id=PROGRAM, operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
                source_url_digest="digest", body_prefix_digest="digest")
    with pytest.raises(ValueError):
        BoundedDiscoveryInput(**base, body_prefix=b"")
    exact = BoundedDiscoveryInput(**base, body_prefix=b"x" * (BoundedDiscoveryInput.MAX_BYTES))
    assert len(exact.body_prefix) == BoundedDiscoveryInput.MAX_BYTES
    with pytest.raises(ValueError):
        BoundedDiscoveryInput(**base, body_prefix=b"x" * (BoundedDiscoveryInput.MAX_BYTES + 1))


def test_carrier_parses_a_schema_sized_json_document():
    """A program-documented schema document must parse, not truncate to zero.

    Regression for the Privy openapi.json acquisition: the document is larger
    than the former 16 KiB window, so json.loads failed on truncation and the
    JSON observation path produced zero structural facts -- the
    openapi_schema_document semantic type recorded nothing.  The padding keeps
    the body over 1 MiB while the path count stays inside _JSON_MAX_NODES.
    """
    paths = {f"/api/v1/resource_{i}/{{id}}": {"get": {"responses": {"200": {}}}}
             for i in range(40)}
    doc = json.dumps({"openapi": "3.0.0", "info": {"title": "schema-sized"},
                      "paths": paths,
                      "padding": "x" * (1024 * 1024)}).encode()
    assert len(doc) > 1024 * 1024
    with mock.patch("agent.http_get_evidence_adapter.requests.get",
                    return_value=_Response(doc, headers={"Content-Type": "application/json"})):
        auth, request, executor = _auth(), _request(), _executor()
        LiveValidationRunner(auth).run(
            URL, mission_state=_mission(auth), controlled_request=request,
            evidence_executor=executor)
    result = executor.last_evidence_result
    assert result is not None and result.discovery_input is not None
    structured = executor.retain_bounded_input(
        result, request, mission_id=_mission(auth).plan.mission_id,
        authorization_id=auth.auth_id)
    assert structured.json_classification == "JSON_OK"
    assert len(structured.json_observations) > 0
    keys = {obs.key_name for obs in structured.json_observations}
    assert "/api/v1/resource_0/{id}" in keys


def test_carrier_records_endpoints_despite_a_large_components_section():
    """The documented endpoint surface must survive a big 'components' block.

    Regression for the second Privy openapi.json failure: the depth-first walk
    visits top-level keys alphabetically, so a real document's 'components'
    section (one shape per schema property, nested through allOf) sorts BEFORE
    'paths' and consumed the whole node budget before a single endpoint was
    recorded.  The acquisition returned 200 with 256 shapes and zero endpoint
    templates -- the capability established nothing it exists to establish.
    """
    # A component section large enough to exhaust the former 256-node budget on
    # its own, with endpoint-bearing paths defined AFTER it in key order.
    components = {
        f"Schema_{i}": {
            "type": "object",
            "properties": {
                f"field_{j}": {"type": "string", "description": "d"}
                for j in range(12)},
            "allOf": [{"$ref": "#/components/schemas/Base"}],
        } for i in range(40)}
    endpoints = {
        f"/api/v1/app_{{app_id}}/resource_{i}/{{id}}": {
            "get": {"responses": {"200": {"content": {"application/json": {}}}}},
            "post": {"responses": {"200": {}}},
        } for i in range(60)}
    doc = json.dumps({
        "openapi": "3.0.0", "info": {"title": "component-heavy"},
        "components": {"schemas": components},
        "paths": endpoints,
    }).encode()

    with mock.patch("agent.http_get_evidence_adapter.requests.get",
                    return_value=_Response(
                        doc, headers={"Content-Type": "application/json"})):
        auth, request, executor = _auth(), _request(), _executor()
        LiveValidationRunner(auth).run(
            URL, mission_state=_mission(auth), controlled_request=request,
            evidence_executor=executor)
    result = executor.last_evidence_result
    assert result is not None and result.discovery_input is not None
    structured = executor.retain_bounded_input(
        result, request, mission_id=_mission(auth).plan.mission_id,
        authorization_id=auth.auth_id)

    # The documented endpoint surface was reached and recorded.
    endpoint_shapes = sorted({
        obs.path[len("$.paths."):].split(".", 1)[0]
        for obs in structured.json_observations
        if obs.path.startswith("$.paths.")})
    assert endpoint_shapes == sorted(endpoints)
    assert len(endpoint_shapes) == 60
    # The component shapes are still recorded too; nothing was dropped, only
    # ordered so the contract's subject comes first.
    assert any(obs.path.startswith("$.components.schemas.Schema_0.")
               for obs in structured.json_observations)
    # Shapes only: no JSON value from the document survives.
    blob = json.dumps(structured.to_dict())
    assert "component-heavy" not in blob


def _paths_section_larger_than_the_node_budget():
    """Endpoint definitions heavy enough that walking 'paths' alone exhausts
    _JSON_MAX_NODES, as the program's own OpenAPI document does."""
    return {
        f"/api/v1/resource_{i}/{{id}}": {
            "get": {
                "parameters": [
                    {"name": f"param_{j}", "in": "query",
                     "schema": {"type": "string"}}
                    for j in range(6)],
                "responses": {"200": {"content": {"application/json": {}}}}},
            "post": {"responses": {"200": {}}},
        } for i in range(300)}


def test_carrier_records_servers_and_security_schemes_despite_a_large_paths_section():
    """The credential-representation facts must survive a big 'paths' block.

    Regression for the third Privy openapi.json failure: 'paths' was walked
    first and alone exhausted the whole node budget, so the acquisition
    recorded 32 endpoint templates but zero servers and zero security schemes
    -- the two facts that tell the operator which base URL a template is
    relative to and which credential a 401 is missing.  The scheme names are
    recorded in both OpenAPI layouts: 3.1 at the document root and 3.0 under
    'components'.
    """
    schemes = {"appSecretAuth": {"type": "http", "scheme": "basic"},
               "bearerAuth": {"type": "http", "scheme": "bearer"}}
    executor = ControlledEvidenceExecutor()

    # OpenAPI 3.1: securitySchemes at the document root.
    status_31, obs_31 = executor._json_observations(
        json.dumps({"openapi": "3.1.0", "servers": [{"url": "https://api.privy.test"}],
                    "securitySchemes": schemes,
                    "paths": _paths_section_larger_than_the_node_budget()}),
        "application/json", body_is_maxed=False)
    paths_31 = {obs.path for obs in obs_31}
    assert status_31 == "JSON_TRUNCATED"  # the budget is genuinely exhausted
    assert "$.servers[0].url" in paths_31
    assert "$.securitySchemes.appSecretAuth" in paths_31
    assert "$.securitySchemes.bearerAuth" in paths_31
    # The endpoint surface is still recorded up to the budget.
    assert any(p.startswith("$.paths.") for p in paths_31)

    # OpenAPI 3.0: securitySchemes under 'components', which sorts and walks
    # after 'paths'.
    status_30, obs_30 = executor._json_observations(
        json.dumps({"openapi": "3.0.0", "servers": [{"url": "https://api.privy.test"}],
                    "paths": _paths_section_larger_than_the_node_budget(),
                    "components": {"securitySchemes": schemes}}),
        "application/json", body_is_maxed=False)
    paths_30 = {obs.path for obs in obs_30}
    assert status_30 == "JSON_TRUNCATED"
    assert "$.servers[0].url" in paths_30
    assert "$.components.securitySchemes.appSecretAuth" in paths_30
    assert "$.components.securitySchemes.bearerAuth" in paths_30
    assert any(p.startswith("$.paths.") for p in paths_30)


def test_carrier_records_the_documented_servers_too():
    """The documented server base URLs must survive a big 'components' block.

    A path template is relative to the servers entries, and 'servers' sorts
    after 'components' alphabetically, so without the root priority ordering it
    was never reached before the node budget ran out -- the inventory then
    carried endpoint templates with no base to resolve them against, and a
    template requested against the wrong host returned a client error that
    looked like an authorization signal.
    """
    components = {
        f"Schema_{i}": {
            "type": "object",
            "properties": {
                f"field_{j}": {"type": "string", "description": "d"}
                for j in range(12)},
            "allOf": [{"$ref": "#/components/schemas/Base"}],
        } for i in range(40)}
    doc = json.dumps({
        "openapi": "3.0.0", "info": {"title": "component-heavy"},
        "servers": [{"url": "https://api.example.test",
                     "description": "production"}],
        "components": {"schemas": components},
        "paths": {f"/api/v1/resource_{i}/{{id}}": {
            "get": {"responses": {"200": {"content": {"application/json": {}}}}}}
            for i in range(60)},
    }).encode()

    with mock.patch("agent.http_get_evidence_adapter.requests.get",
                    return_value=_Response(
                        doc, headers={"Content-Type": "application/json"})):
        auth, request, executor = _auth(), _request(), _executor()
        LiveValidationRunner(auth).run(
            URL, mission_state=_mission(auth), controlled_request=request,
            evidence_executor=executor)
    result = executor.last_evidence_result
    assert result is not None and result.discovery_input is not None
    structured = executor.retain_bounded_input(
        result, request, mission_id=_mission(auth).plan.mission_id,
        authorization_id=auth.auth_id)

    servers = sorted({obs.safe_url for obs in structured.json_observations
                      if obs.path.startswith("$.servers[")
                      and obs.path.endswith(".url") and obs.safe_url})
    assert servers == ["https://api.example.test/"]
    # The endpoint surface still comes first when both are present.
    endpoint_shapes = sorted({
        obs.path[len("$.paths."):].split(".", 1)[0]
        for obs in structured.json_observations
        if obs.path.startswith("$.paths.")})
    assert len(endpoint_shapes) == 60
    # Shapes only: the server description is a JSON value and must not survive.
    blob = json.dumps(structured.to_dict())
    assert "production" not in blob


def test_carrier_records_the_security_schemes_before_the_schemas():
    """The documented security schemes must survive a big 'schemas' block.

    'components.schemas' sorts before 'components.securitySchemes', so without
    the ordering the scheme names -- which tell the operator which credential
    representations the program documents -- were never reached before the node
    budget ran out, and a 401 on a documented endpoint could not be attributed
    to a missing declared scheme.
    """
    components = {
        f"Schema_{i}": {
            "type": "object",
            "properties": {
                f"field_{j}": {"type": "string", "description": "d"}
                for j in range(12)},
            "allOf": [{"$ref": "#/components/schemas/Base"}],
        } for i in range(40)}
    doc = json.dumps({
        "openapi": "3.0.0", "info": {"title": "scheme-heavy"},
        "components": {
            "schemas": components,
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer"},
                "apiKeyAuth": {"type": "apiKey", "in": "header"},
            }},
        "paths": {"/api/v1/resource": {
            "get": {"responses": {"200": {"content": {"application/json": {}}}}}}},
    }).encode()

    with mock.patch("agent.http_get_evidence_adapter.requests.get",
                    return_value=_Response(
                        doc, headers={"Content-Type": "application/json"})):
        auth, request, executor = _auth(), _request(), _executor()
        LiveValidationRunner(auth).run(
            URL, mission_state=_mission(auth), controlled_request=request,
            evidence_executor=executor)
    result = executor.last_evidence_result
    assert result is not None and result.discovery_input is not None
    structured = executor.retain_bounded_input(
        result, request, mission_id=_mission(auth).plan.mission_id,
        authorization_id=auth.auth_id)

    schemes = sorted({
        obs.path[len("$.components.securitySchemes."):].split(".", 1)[0]
        for obs in structured.json_observations
        if obs.path.startswith("$.components.securitySchemes.")})
    assert schemes == ["apiKeyAuth", "bearerAuth"]
    # The endpoint surface is still recorded alongside the schemes.
    assert any(obs.path.startswith("$.paths.") for obs in
               structured.json_observations)
    # Shapes only: the scheme's declared type/in are JSON values and must not
    # survive.  The check is for the quoted VALUE form, matching how a leaked
    # value would appear in the serialized blob; the unquoted bare substring
    # would also match the scheme's own NAME ("apiKeyAuth"), which is a JSON
    # key the contract deliberately records as a shape.
    blob = json.dumps(structured.to_dict())
    assert '"bearer"' not in blob and '"apiKey"' not in blob
    assert "apiKeyAuth" in blob  # the NAME is a shape, not a value


def test_workflow_and_json_persistence_cannot_leak_carrier_bytes():
    _, _, _, result, _, _ = _acquire()
    with tempfile.TemporaryDirectory() as directory:
        repo = WorkflowRepository(directory)
        repo.create(ResearchWorkflow(workflow_id="carrier-workflow", program_id=PROGRAM,
                                     evidence_result=result))
        raw = Path(directory, "carrier-workflow.json").read_text(encoding="utf-8")
        assert MARKER.decode() not in raw
        restored = repo.get("carrier-workflow")
        assert restored.evidence_result.discovery_input is None
        assert MARKER.decode() not in json.dumps(restored.to_dict())


@pytest.mark.parametrize("change", [
    lambda request, result: (replace(request, request_id="wrong"), result),
    lambda request, result: (request, replace(result, result_id="wrong")),
    lambda request, result: (replace(request, bounded_plan_id="wrong"), result),
    lambda request, result: (replace(request, program_id="wrong"), result),
    lambda request, result: (replace(request, operation_category=ControlledOperationCategory.LOCAL_VALIDATION), result),
])
def test_exact_request_binding_rejects_mutations(change):
    auth, request, executor, result, _, _ = _acquire()
    changed_request, changed_result = change(request, result)
    with pytest.raises(ValueError):
        executor.bind_discovery_input(changed_result, changed_request,
                                      mission_id=_mission(auth).plan.mission_id,
                                      authorization_id=auth.auth_id, source_url_digest=_digest())


def test_url_digest_and_cross_mission_isolation_reject():
    auth, request, executor, result, _, _ = _acquire()
    mission_a, mission_b = _mission(auth, salt="a"), _mission(auth, salt="b")
    with pytest.raises(ValueError):
        executor.bind_discovery_input(result, request, mission_id=mission_a.plan.mission_id,
                                      authorization_id=auth.auth_id, source_url_digest="wrong")
    bound = executor.bind_discovery_input(result, request, mission_id=mission_a.plan.mission_id,
                                          authorization_id=auth.auth_id, source_url_digest=_digest())
    with pytest.raises(ValueError):
        executor.consume_discovery_input(bound, request, mission_id=mission_b.plan.mission_id,
                                         authorization_id=auth.auth_id, source_url_digest=_digest())


def test_carrier_consumes_once_and_executor_releases_success_and_error_paths():
    auth, request, executor, result, _, _ = _acquire()
    mission = _mission(auth)
    bound = executor.bind_discovery_input(result, request, mission_id=mission.plan.mission_id,
                                          authorization_id=auth.auth_id, source_url_digest=_digest())
    carrier = executor.consume_discovery_input(bound, request, mission_id=mission.plan.mission_id,
                                               authorization_id=auth.auth_id, source_url_digest=_digest())
    assert MARKER in carrier.body_prefix
    assert executor.last_evidence_result.discovery_input is None
    with pytest.raises(ValueError):
        executor.consume_discovery_input(bound, request, mission_id=mission.plan.mission_id,
                                         authorization_id=auth.auth_id, source_url_digest=_digest())
    _, request2, executor2, result2, _, _ = _acquire()
    with pytest.raises(ValueError):
        executor2.bind_discovery_input(result2, request2, mission_id="", authorization_id="", source_url_digest=_digest())
    executor2.discard_discovery_input(result2)
    assert executor2.last_evidence_result.discovery_input is None


def test_retain_bounded_input_returns_only_safe_structured_observations():
    auth, request, executor, result, _, _ = _acquire(
        b'<a href="/safe?token=secret">x</a><form action="/submit"><input name="q"></form>' + BODY_PREFIX)
    mission = _mission(auth)
    observations = executor.retain_bounded_input(
        result, request, mission_id=mission.plan.mission_id, authorization_id=auth.auth_id)
    assert isinstance(observations, StructuredBodyObservations)
    assert observations.program_id == PROGRAM
    assert observations.mission_id == mission.plan.mission_id
    assert observations.authorization_id == auth.auth_id
    assert observations.links and observations.links[0].url == "https://carrier.test/safe"
    assert observations.forms and observations.forms[0].field_names == ("q",)
    # Neither the carrier marker nor body-shaped fields can leave the helper.
    safe = json.dumps(observations.to_dict())
    assert MARKER.decode() not in safe
    assert "body_prefix" not in safe and "html" not in safe.lower()
    assert executor.last_evidence_result.discovery_input is None


def test_json_decomposition_is_bounded_structural_and_secret_free():
    secret = "SYNTHETIC_SECRET"
    body = json.dumps({
        "token": secret,
        "repository_url": "https://api.example.com/repos/{owner}/{repo}",
        "next": "https://api.example.com/items?page=2",
        "items": [{"id": 1}, None, True],
    }).encode()
    auth, request, executor, result, _, _ = _acquire(body)
    result = replace(result, evidence_collected=["Content-Type: application/json"])
    observations = executor.retain_bounded_input(
        result, request, mission_id=_mission(auth).plan.mission_id, authorization_id=auth.auth_id)
    assert observations.json_classification == "JSON_OK"
    shapes = {item.path: item for item in observations.json_observations}
    assert shapes["$.repository_url"].string_classification == "uri_template"
    assert shapes["$.repository_url"].placeholder_names == ("owner", "repo")
    assert shapes["$.next"].query_keys == ("page",)
    assert shapes["$.next"].safe_url == "https://api.example.com/items?page"
    safe = json.dumps(observations.to_dict())
    assert secret not in safe and secret not in repr(observations) and "body_prefix" not in safe
    assert executor.last_evidence_result.discovery_input is None


@pytest.mark.parametrize("body,expected", [
    (b'{"nested":{"array":[1,"x",null]}}', "JSON_OK"),
    (b'[1,true,"x"]', "JSON_OK"),
    (b'"scalar"', "JSON_OK"),
    (b'{"broken":', "JSON_PARSE_ERROR"),
])
def test_json_shapes_scalars_and_malformed_are_deterministic(body, expected):
    auth, request, executor, result, _, _ = _acquire(body)
    result = replace(result, evidence_collected=["Content-Type: application/json"])
    observations = executor.retain_bounded_input(
        result, request, mission_id=_mission(auth).plan.mission_id, authorization_id=auth.auth_id)
    assert observations.json_classification == expected
    assert all(not hasattr(item, "value") for item in observations.json_observations)


def test_json_limits_content_type_gate_and_ordering():
    deep = value = {}
    for _ in range(20):
        child = {}; value["child"] = child; value = child
    body = json.dumps({"z": list(range(300)), "a": deep}).encode()
    auth, request, executor, result, _, _ = _acquire(body)
    json_result = replace(result, evidence_collected=["Content-Type: application/json"])
    first = executor.retain_bounded_input(json_result, request,
        mission_id=_mission(auth).plan.mission_id, authorization_id=auth.auth_id)
    assert first.json_classification == "JSON_TRUNCATED"
    assert len(first.json_observations) <= executor._JSON_MAX_NODES
    # A non-JSON content type never activates JSON parsing even for JSON text.
    auth2, request2, executor2, result2, _, _ = _acquire(b'{"token":"SYNTHETIC_SECRET"}')
    html_result = replace(result2, evidence_collected=["Content-Type: text/html"])
    gated = executor2.retain_bounded_input(html_result, request2,
        mission_id=_mission(auth2).plan.mission_id, authorization_id=auth2.auth_id)
    assert gated.json_classification == "NOT_JSON" and not gated.json_observations


def test_json_duplicate_keys_and_rfc_templates_are_explicit_and_value_free():
    executor = ControlledEvidenceExecutor()
    duplicate, observations = executor._json_observations(
        '{"a":1,"a":2}', "application/json", body_is_maxed=False)
    nested, nested_observations = executor._json_observations(
        '{"outer":{"a":1,"a":2}}', "application/json", body_is_maxed=False)
    assert duplicate == nested == "JSON_DUPLICATE_KEY"
    assert not observations and not nested_observations
    status, templates = executor._json_observations(
        json.dumps({"path": "https://api.example.test/repos/{owner}/{repo}",
                    "optional": "https://api.example.test/applications{/client_id}"}),
        "application/json", body_is_maxed=False)
    shapes = {item.path: item for item in templates}
    assert status == "JSON_OK"
    assert shapes["$.path"].string_classification == "uri_template"
    assert shapes["$.path"].template_expression_kinds == ("path",)
    assert shapes["$.optional"].string_classification == "uri_template_optional_path"
    assert shapes["$.optional"].placeholder_names == ("client_id",)
    assert shapes["$.optional"].template_expression_kinds == ("optional_path",)


def test_json_observations_persist_reload_and_use_existing_candidate_pipeline():
    program = "phase61b-synthetic"
    source_url = "https://api.example.test/"
    secret = "PHASE61B_SYNTHETIC_SECRET"
    structured = StructuredBodyObservations(
        source_result_id="res-phase61b", controlled_request_id="req-phase61b",
        bounded_plan_id="plan-phase61b", program_id=program,
        mission_id="msn-phase61b", authorization_id="lauth-phase61b",
        source_url_digest=hashlib.sha256(source_url.encode()).hexdigest(),
        json_classification="JSON_OK", json_observations=(
            JsonStructuralObservation("$.same", "same", "string", "url",
                                      safe_url="https://api.example.test/items"),
            JsonStructuralObservation("$.query", "query", "string", "url_with_query",
                                      query_keys=("page",),
                                      safe_url="https://api.example.test/items?page"),
            JsonStructuralObservation("$.template", "template", "string", "uri_template",
                                      placeholder_names=("owner",), template_expression_kinds=("path",),
                                      safe_url="https://api.example.test/repos/{owner}"),
            JsonStructuralObservation("$.external", "external", "string", "url_with_query",
                                      query_keys=("q",), safe_url="https://external.example/items?q"),
            JsonStructuralObservation("$.secret", "secret", "string", "url_with_query",
                                      query_keys=("token",), safe_url="https://api.example.test/items"),
        ))
    with tempfile.TemporaryDirectory() as directory:
        repo = WorkflowRepository(directory)
        repo.create(ResearchWorkflow(workflow_id="phase61b-workflow", program_id=program,
                                     structured_body_observations=[structured]))
        raw = Path(directory, "phase61b-workflow.json").read_text(encoding="utf-8")
        assert secret not in raw and "body_prefix" not in raw
        restored = repo.get("phase61b-workflow").structured_body_observations[0]
    assert restored.to_dict() == structured.to_dict()
    scope = ScopeValidator()
    scope.load_scope(Scope(program_id=program, in_scope=[ScopeAsset(value="api.example.test")],
                           semantics_version=SCOPE_SEMANTICS_WILDCARD_V2))
    consumed = consume_json_observations(restored, source_url=source_url,
        scope_validator=scope, session_id="session-phase61b", principal_id="offline")
    assert len(consumed.accepted) == 1
    assert consumed.accepted[0].normalized_url == "https://api.example.test/items?page"
    assert consumed.accepted[0].parameter_names == ("page",)
    assert consumed.ignored == (("$.same", "url_without_representable_parameters"),
                                ("$.template", "template_non_concrete"),
                                ("$.external", "external_url"),
                                ("$.secret", "secret_or_invalid_query_parameters"))
    from agent.discovery.normalizer import ParameterNormalizer
    from agent.discovery.deduplicator import DeterministicDeduplicator
    from agent.discovery.confidence_scorer import ConfidenceScorer
    from agent.discovery.prioritizer import CandidatePrioritizer
    candidates = separate_candidates(consumed.accepted, program_id=program,
        normalizer=ParameterNormalizer(), deduplicator=DeterministicDeduplicator(),
        scorer=ConfidenceScorer(), prioritizer=CandidatePrioritizer(), session_id="session-phase61b")
    assert candidates["extracted"] == 1
    assert candidates["approval_required"] and not candidates["test_authorized"]
    assert not ResearchWorkflow(workflow_id="no-tests", program_id=program).security_test_cases
    malformed = restored.to_dict()
    malformed["body_prefix"] = secret
    with pytest.raises(ValueError, match="raw body"):
        StructuredBodyObservations.from_dict(malformed)


@pytest.mark.parametrize("change", [
    lambda auth, request, result: (auth, replace(request, request_id="wrong"), result),
    lambda auth, request, result: (auth, replace(request, bounded_plan_id="wrong"), result),
    lambda auth, request, result: (auth, replace(request, program_id="wrong"), result),
    lambda auth, request, result: (auth, replace(request, evidence_references=[
        EvidenceReference(EvidenceType.SOURCE_FACT, "url", "https://carrier.test/other", PROGRAM)]), result),
    lambda auth, request, result: (auth, request, replace(result, discovery_input=None)),
    lambda auth, request, result: (auth, request, replace(result, discovery_input=replace(
        result.discovery_input, body_prefix_digest="wrong"))),
])
def test_retain_bounded_input_rejects_mismatch_absence_and_malformed(change):
    auth, request, executor, result, _, _ = _acquire()
    auth, request, result = change(auth, request, result)
    with pytest.raises(ValueError):
        executor.retain_bounded_input(
            result, request, mission_id=_mission(auth).plan.mission_id,
            authorization_id=auth.auth_id)


def test_retain_bounded_input_rejects_mission_authorization_and_replay():
    auth, request, executor, result, _, _ = _acquire()
    mission_a, mission_b = _mission(auth, salt="a"), _mission(auth, salt="b")
    bound = executor.bind_discovery_input(result, request,
        mission_id=mission_a.plan.mission_id, authorization_id=auth.auth_id,
        source_url_digest=_digest())
    with pytest.raises(ValueError):
        executor.retain_bounded_input(bound, request, mission_id=mission_a.plan.mission_id,
                                      authorization_id="wrong")
    observations = executor.retain_bounded_input(bound, request,
        mission_id=mission_a.plan.mission_id, authorization_id=auth.auth_id)
    assert observations.source_url_digest == _digest()
    with pytest.raises(ValueError):
        executor.retain_bounded_input(bound, request,
            mission_id=mission_b.plan.mission_id, authorization_id=auth.auth_id)
    with pytest.raises(ValueError):
        executor.retain_bounded_input(bound, request,
            mission_id=mission_a.plan.mission_id, authorization_id=auth.auth_id)


def test_missing_carrier_fails_closed_without_preview_fallback(tmp_path):
    auth, request, executor, result, _, _ = _acquire()
    mission = _mission(auth)
    scope = ScopeValidator()
    scope.load_scope(Scope(program_id=PROGRAM, in_scope=[ScopeAsset(value="carrier.test")]))
    engine = DynamicDiscoveryEngine(
        program_id=PROGRAM, scope_validator=scope,
        navigation_policy=NavigationPolicy(frozenset({"carrier.test"})),
        lifecycle_policy=SessionLifecyclePolicy(1, 1, 1, 3, 3, 3, 10),
        session_guard=SingleActiveSessionGuard())
    runner = LiveDynamicDiscoveryRunner(
        auth, engine, mission, executor, (request,), MissionExecutionLedger(tmp_path))
    executor.last_evidence_result = replace(result, discovery_input=None)
    with mock.patch.object(runner._live, "run", return_value=(
            LiveValidationStatus.VERIFIED_LIVE.value, None, None)):
        with pytest.raises(Exception, match="provenance mismatch"):
            runner._canonical_transport(URL)
    # The legacy Body preview remains unavailable as a transport fallback.
    assert executor.last_evidence_result.discovery_input is None


def test_live_discovery_uses_one_canonical_response_and_no_preview_fallback(tmp_path):
    auth, request, executor = _auth(), _request(), _executor()
    scope = ScopeValidator()
    scope.load_scope(Scope(program_id=PROGRAM, in_scope=[ScopeAsset(value="carrier.test")]))
    engine = DynamicDiscoveryEngine(
        program_id=PROGRAM, scope_validator=scope,
        navigation_policy=NavigationPolicy(frozenset({"carrier.test"})),
        lifecycle_policy=SessionLifecyclePolicy(1, 1, 1, 3, 3, 3, 10),
        session_guard=SingleActiveSessionGuard())
    runner = LiveDynamicDiscoveryRunner(
        auth, engine, _mission(auth), executor, (request,), MissionExecutionLedger(tmp_path))
    body = BODY_PREFIX + b'<a href="https://outside.test/nope">no</a>' + b"x" * (20 * 1024)
    with mock.patch("agent.http_get_evidence_adapter.requests.get", return_value=_Response(body)) as get:
        run = runner.run(session_id="carrier-session", principal_id="operator", seed_url=URL)
    get.assert_called_once()
    assert executor.last_evidence_result.discovery_input is None
