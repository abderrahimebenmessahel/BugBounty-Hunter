"""OpenAPI acquisition tests.

An already-acquired document is parsed offline: read operations become typed,
provenance-bearing planner candidates; documented writes are refused with a
precise contract; external references are never fetched; documented links
become sequences (never crawls); locale and path variants collapse to one
operation.  No socket is opened.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.acquisition_contracts import (  # noqa: E402
    BlockerCode, ExecutionClass, read_only_approval)
from agent.openapi_acquisition import (  # noqa: E402
    OpenAPIDocumentError, document_publication, load_openapi_document,
    openapi_to_bundle)
from tests.conftest import NETWORK_ATTEMPTS  # noqa: E402


def _v3_document() -> dict:
    return {
        "openapi": "3.0.3",
        "info": {"title": "Fixture API", "version": "1.4.2"},
        "servers": [{"url": "https://app.test/api"}],
        "security": [{"bearerAuth": []}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer"},
            },
            "schemas": {
                "Item": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "name": {"type": "string"},
                    },
                },
            },
        },
        "paths": {
            "/items/{itemId}": {
                "get": {
                    "operationId": "getItem",
                    "summary": "Read one item",
                    "tags": ["items"],
                    "parameters": [
                        {"name": "itemId", "in": "path", "required": True,
                         "schema": {"type": "string"}},
                        {"name": "expand", "in": "query",
                         "schema": {"type": "string"}},
                    ],
                    "responses": {
                        "200": {
                            "description": "ok",
                            "links": {"next": {"operationId": "updateItem"}},
                        },
                    },
                },
                "post": {
                    "operationId": "updateItem",
                    "summary": "Update one item",
                    "parameters": [
                        {"name": "itemId", "in": "path", "required": True,
                         "schema": {"type": "string"}},
                    ],
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "$ref": "#/components/schemas/Item",
                                },
                            },
                        },
                    },
                    "responses": {"200": {"description": "ok"}},
                },
            },
            "/items": {
                "get": {
                    "operationId": "listItems",
                    "parameters": [
                        {"name": "page", "in": "query",
                         "schema": {"type": "integer"}},
                    ],
                    "responses": {"200": {"description": "ok"}},
                },
            },
        },
    }


def _bundle(document: dict | None = None, **overrides):
    parsed = load_openapi_document(document or _v3_document())
    values = dict(
        program_id="prog", asset="app.test", asset_hosts=("app.test",),
        request_id="req-openapi", authorization_id="lauth-1",
        capability_id="controlled_openapi_schema_observation",
        approval=read_only_approval("lauth-1"))
    values.update(overrides)
    return parsed, openapi_to_bundle(parsed, **values)


# -- typed read candidates --------------------------------------------------


def test_a_get_operation_becomes_a_typed_planner_candidate_with_provenance(
) -> None:
    _parsed, bundle = _bundle()
    endpoints = [c for c in bundle.planner_candidates()
                 if c.kind == "endpoint"]
    by_name = {c.name: c for c in endpoints}
    assert set(by_name) == {"getItem", "listItems"}, by_name
    get_item = by_name["getItem"]
    assert get_item.method == "GET"
    assert get_item.route_template == "/api/items/{id}"
    assert get_item.execution.execution_class is ExecutionClass.READ_ONLY_QUERY
    assert get_item.execution.permitted is True
    provenance = get_item.provenance
    assert provenance["source_kind"] == "documented_source"
    assert provenance["extraction_method"] == "openapi_operation"
    assert provenance["source_evidence"].startswith("openapi:")
    assert provenance["eligibility_reason"]
    assert provenance["authorization_id"] == "lauth-1"
    assert 0.0 < provenance["confidence"] <= 1.0
    parameters = {(c.name, c.location) for c in bundle.candidates
                  if c.kind == "parameter"}
    assert ("itemId", "path") in parameters
    assert ("expand", "query") in parameters
    assert ("page", "query") in parameters
    # The document's security declarations are parsed, never resolved to
    # material: a scheme is a declaration, not a credential.
    assert _parsed.security_schemes["bearerAuth"] == {
        "type": "http", "scheme": "bearer", "in": "", "name": "", "flow": ""}
    assert all("bearerAuth" in op.security for op in _parsed.operations)
    assert bundle.requests_made == 0


def test_a_documented_write_is_refused_with_a_precise_contract() -> None:
    _parsed, bundle = _bundle()
    write = next(c for c in bundle.candidates
                 if c.kind == "endpoint" and c.name == "updateItem")
    assert write.method == "POST"
    assert write.execution.execution_class is ExecutionClass.WRITE_OPERATION
    assert write.execution.permitted is False
    contract = write.execution.to_dict()
    assert contract["write_class"] is True
    assert contract["blocker"]["code"] == \
        "schema_advertises_write_operation"
    assert write not in bundle.planner_candidates()
    codes = {(b.get("code"), b.get("operation_id")) for b in bundle.blocked}
    assert (BlockerCode.WRITE_METHOD_BLOCKED, "updateItem") in codes
    # Its body fields inherit the refusal: a body field of a write is not a
    # read candidate.
    body_fields = [c for c in bundle.candidates
                   if c.kind == "parameter" and c.location == "body"]
    assert body_fields
    assert all(c.execution.permitted is False for c in body_fields)


def test_a_documented_link_becomes_a_sequence_not_a_crawl() -> None:
    parsed, bundle = _bundle()
    links = [c for c in bundle.candidates if c.kind == "workflow"]
    assert len(links) == 1, links
    link = links[0]
    assert link.name == "next"
    assert link.method == "POST"
    assert link.execution.execution_class is ExecutionClass.WRITE_OPERATION
    assert link.execution.permitted is False
    assert link not in bundle.planner_candidates()
    assert parsed.operations[0].links[0]["operation_id"] == "updateItem"


def test_a_documented_link_is_a_sequence_not_a_parameter() -> None:
    _parsed, bundle = _bundle()
    record = bundle.to_surface_record()
    sequences = record["operation_sequences"]
    assert len(sequences) == 1, sequences
    assert sequences[0]["name"] == "next"
    assert sequences[0]["method"] == "POST"
    # A link label never becomes a workflow field name or a query parameter.
    assert all("next" not in (w.get("field_names") or [])
               for w in record["workflows"])
    assert all(p["name"] != "next" for p in record["parameters"])


def test_an_inadmissible_operation_is_not_published_to_the_planner() -> None:
    document = _v3_document()
    document["servers"] = [{"url": "https://api.other.test/v2"}]
    _parsed, bundle = _bundle(document, asset_hosts=("app.test",))
    record = bundle.to_surface_record()
    assert record["endpoints"] == [], record["endpoints"]
    assert record["parameters"] == []
    assert any(code == BlockerCode.OUT_OF_SCOPE_ASSET
               for code in record["blocked_reasons"])


def test_a_resource_reference_is_published_but_never_a_request() -> None:
    _parsed, bundle = _bundle()
    resources = [c for c in bundle.candidates if c.kind == "resource"]
    assert resources
    assert all(c.resource_reference.startswith("#/components/")
               for c in resources)
    assert all(c not in bundle.planner_candidates() for c in resources)


# -- refusals ---------------------------------------------------------------


def test_an_external_reference_is_not_fetched() -> None:
    document = _v3_document()
    document["paths"]["/external"] = {
        "post": {
            "operationId": "postExternal",
            "requestBody": {
                "content": {
                    "application/json": {
                        "schema": {
                            "$ref": "https://other.test/schema.json#/Item"},
                    },
                },
            },
            "responses": {"200": {"description": "ok"}},
        },
    }
    before = len(NETWORK_ATTEMPTS)
    parsed, bundle = _bundle(document)
    assert len(NETWORK_ATTEMPTS) == before, NETWORK_ATTEMPTS[before:]
    assert "https://other.test/schema.json#/Item" in \
        parsed.external_references
    assert any(b.get("code") == BlockerCode.EXTERNAL_REFERENCE
               for b in bundle.blocked)
    assert any("external $ref" in line for line in parsed.limitations)
    assert bundle.requests_made == 0


def test_a_document_outside_the_declared_assets_is_not_admissible() -> None:
    document = _v3_document()
    document["servers"] = [{"url": "https://api.other.test/v2"}]
    _parsed, bundle = _bundle(document, asset_hosts=("app.test",))
    assert any(b.get("code") == BlockerCode.OUT_OF_SCOPE_ASSET
               for b in bundle.blocked)
    assert all(c.validated is False for c in bundle.candidates)
    assert bundle.planner_candidates() == ()


def test_an_unsupported_or_invalid_document_is_refused() -> None:
    with pytest.raises(OpenAPIDocumentError):
        load_openapi_document({"openapi": "4.0.0", "paths": {}})
    with pytest.raises(OpenAPIDocumentError):
        load_openapi_document({"paths": {}})
    with pytest.raises(OpenAPIDocumentError):
        load_openapi_document({"openapi": "3.0.0"})
    with pytest.raises(OpenAPIDocumentError):
        load_openapi_document({"openapi": "3.0.0", "paths": []})


# -- other document dialects -------------------------------------------------


def test_a_yaml_document_loads_from_disk(tmp_path: Path) -> None:
    yaml = pytest.importorskip("yaml")
    document = _v3_document()
    path = tmp_path / "openapi.yaml"
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    parsed = load_openapi_document(path)
    assert parsed.document_version == "3.0.3"
    assert len(parsed.operations) == 3
    assert parsed.source_reference.startswith("file:///")
    assert "fixture" in parsed.source_reference.lower() or \
        parsed.source_reference.endswith("openapi.yaml")


def test_a_swagger_2_document_is_supported() -> None:
    document = {
        "swagger": "2.0",
        "info": {"title": "Legacy", "version": "1.0"},
        "host": "app.test",
        "basePath": "/v1",
        "schemes": ["https"],
        "securityDefinitions": {"basicAuth": {"type": "basic"}},
        "paths": {
            "/pets": {
                "get": {
                    "operationId": "listPets",
                    "parameters": [{"name": "limit", "in": "query",
                                    "type": "integer"}],
                    "responses": {"200": {"description": "ok"}},
                },
                "post": {
                    "operationId": "createPet",
                    "parameters": [{"name": "pet", "in": "body",
                                    "schema": {"$ref": "#/definitions/Pet"}}],
                    "responses": {"200": {"description": "ok"}},
                },
            },
        },
        "definitions": {
            "Pet": {"type": "object",
                    "properties": {"name": {"type": "string"}}},
        },
    }
    parsed, bundle = _bundle(document)
    assert parsed.document_version == "2.0"
    assert parsed.security_schemes["basicAuth"]["type"] == "basic"
    assert any("Swagger 2.0 documents declare no response links" in line
               for line in parsed.limitations)
    create = next(c for c in bundle.candidates
                  if c.kind == "endpoint" and c.name == "createPet")
    assert create.execution.target.startswith("https://app.test/v1")
    body = [c for c in bundle.candidates
            if c.kind == "parameter" and c.name == "name"]
    assert body and body[0].location == "body"


def test_duplicate_paths_and_locale_variants_collapse_to_one_operation() -> None:
    document = _v3_document()
    document["paths"]["/en/items/"] = dict(document["paths"]["/items"])
    document["paths"]["/items/"] = dict(document["paths"]["/items"])
    _parsed, bundle = _bundle(document)
    list_items = [c for c in bundle.candidates
                  if c.kind == "endpoint" and c.name == "listItems"]
    assert len(list_items) == 1, list_items
    assert list_items[0].also_observed == 3
    assert list_items[0].route_template == "/api/items"


def test_a_read_operation_is_not_planner_ready_without_an_approval() -> None:
    parsed = load_openapi_document(_v3_document())
    bundle = openapi_to_bundle(
        parsed, program_id="prog", asset="app.test",
        asset_hosts=("app.test",), approval=None)
    assert bundle.planner_candidates() == ()
    read = next(c for c in bundle.candidates
                if c.kind == "endpoint" and c.name == "getItem")
    assert read.execution.to_dict()["blocker"]["code"] == \
        BlockerCode.READ_ONLY_APPROVAL_MISSING
