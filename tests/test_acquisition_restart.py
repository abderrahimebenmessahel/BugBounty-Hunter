"""Restart safety for acquisition.

A completed discovery writes a durable checkpoint *before* the next pass could
start a browser or re-read a document.  These tests model the production
sequence — check, discover, publish, mark — and prove that a resumed pass does
none of the work again, produces no duplicate operation, and reports zero
requests.  The browser half of the same property is proven in
``test_browser_workflow.py::test_an_approved_workflow_persists_and_does_not_repeat``.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import agent.openapi_acquisition as openapi_acquisition  # noqa: E402
from agent.acquisition_contracts import (  # noqa: E402
    DiscoveryCheckpoint, completion_key, read_only_approval)
from agent.openapi_acquisition import openapi_to_bundle  # noqa: E402


def _document() -> dict:
    return {
        "openapi": "3.0.3",
        "info": {"title": "Restart Fixture", "version": "1.0.0"},
        "servers": [{"url": "https://app.test"}],
        "paths": {
            "/items": {
                "get": {
                    "operationId": "listItems",
                    "parameters": [{"name": "page", "in": "query",
                                    "schema": {"type": "integer"}}],
                    "responses": {"200": {"description": "ok"}},
                },
                "post": {
                    "operationId": "createItem",
                    "responses": {"200": {"description": "ok"}},
                },
            },
            # The same read route under a locale prefix and a trailing slash:
            # three declarations, one operation.
            "/en/items/": {
                "get": {
                    "operationId": "listItemsLocalised",
                    "parameters": [{"name": "page", "in": "query",
                                    "schema": {"type": "integer"}}],
                    "responses": {"200": {"description": "ok"}},
                },
            },
            "/items/": {
                "get": {
                    "operationId": "listItemsSlash",
                    "parameters": [{"name": "page", "in": "query",
                                    "schema": {"type": "integer"}}],
                    "responses": {"200": {"description": "ok"}},
                },
            },
        },
    }


def _discover_once(root: Path, *, program_id: str = "prog",
                   asset: str = "app.test", scope: str = "openapi-document-1"
                   ) -> dict:
    """The production sequence, with the checkpoint before any work."""
    checkpoint = DiscoveryCheckpoint(root, program_id=program_id, asset=asset)
    key = completion_key("openapi_document", program_id=program_id,
                         asset=asset, scope=scope)
    completed = checkpoint.completed(key)
    if completed is not None:
        return checkpoint.already_completed_result(completed)
    document = openapi_acquisition.load_openapi_document(_document())
    bundle = openapi_to_bundle(
        document, program_id=program_id, asset=asset,
        asset_hosts=(asset,), authorization_id="lauth-1",
        approval=read_only_approval("lauth-1"))
    published = root / "application_surfaces" / ("%s.json" % bundle.digest[:32])
    published.parent.mkdir(parents=True, exist_ok=True)
    published.write_text(json.dumps(bundle.to_surface_record(), sort_keys=True),
                         encoding="utf-8")
    checkpoint.mark(key, result_digest=bundle.digest,
                    requests_made=bundle.requests_made,
                    detail="openapi discovery completed")
    return {"executed": True, "requests_made": bundle.requests_made,
            "bundle": bundle, "published": published,
            "planner": len(bundle.planner_candidates())}


def test_a_restart_does_not_repeat_completed_discovery(
        tmp_path: Path, monkeypatch) -> None:
    calls = {"count": 0}
    real_loader = openapi_acquisition.load_openapi_document

    def counted(source):
        calls["count"] += 1
        return real_loader(source)

    monkeypatch.setattr(openapi_acquisition, "load_openapi_document", counted)
    first = _discover_once(tmp_path)
    assert first["executed"] is True
    assert calls["count"] == 1
    assert first["requests_made"] == 0
    digest_first = first["bundle"].digest
    planner_first = first["planner"]

    second = _discover_once(tmp_path)
    assert second["executed"] is False, second
    assert second["stop_reason"] == "already_completed"
    assert second["requests_made"] == 0
    assert calls["count"] == 1, "a restart re-read the document"
    assert second["checkpoint"]["result_digest"] == digest_first

    third = _discover_once(tmp_path)
    assert third["executed"] is False
    assert calls["count"] == 1
    assert third["requests_made"] == 0
    # The published record is unchanged and the planner view is identical.
    assert first["published"].is_file()
    published = json.loads(first["published"].read_text(encoding="utf-8"))
    assert len(published["endpoints"]) >= 2
    assert planner_first == first["planner"]


def test_route_normalisation_produces_no_duplicate_operation(
        tmp_path: Path) -> None:
    result = _discover_once(tmp_path)
    bundle = result["bundle"]
    reads = [c for c in bundle.candidates
             if c.kind == "endpoint" and c.method == "GET"]
    # /items, /en/items/ and /items/ collapse to one operation.
    assert len(reads) == 1, [c.to_dict() for c in reads]
    assert reads[0].route_template == "/items"
    assert reads[0].also_observed == 3
    # One parameter, not three.
    parameters = [c for c in bundle.candidates
                  if c.kind == "parameter" and c.name == "page"]
    assert len(parameters) == 1, parameters
    assert len({c.dedupe_key for c in bundle.candidates}) == \
        len(bundle.candidates)


def test_a_changed_scope_is_a_new_discovery_not_a_skipped_one(
        tmp_path: Path) -> None:
    first = _discover_once(tmp_path, scope="seed-a")
    assert first["executed"] is True
    second = _discover_once(tmp_path, scope="seed-b")
    assert second["executed"] is True, second
    assert second["requests_made"] == 0


def test_a_foreign_checkpoint_does_not_skip_this_program(
        tmp_path: Path) -> None:
    _discover_once(tmp_path, program_id="other-program")
    mine = _discover_once(tmp_path, program_id="prog")
    assert mine["executed"] is True, mine
