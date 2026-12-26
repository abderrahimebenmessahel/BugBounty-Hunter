"""Offline dress rehearsal of the Privy schema-observation live runner.

The runner is the live execution vehicle for the hunt.  Before any real
request is spent, this proves end-to-end -- with ONLY requests.get mocked --
that the sanctioned chain produces and persists the two durable, value-free
artifacts the hunt planning stage needs:

    live_observation_summary.json           derived facts, no credential
    documented_endpoint_inventory.json      program-documented endpoint shapes

and that the operator Bearer never reaches either artifact (or any other file
under the campaign root).

Zero network, zero credential material: the Bearer is a synthetic value that
shares only the shape of a real one.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

RUNNER_PATH = ROOT / "tools" / "privy_schema_observation_live_run.py"


def _load_runner():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "privy_schema_observation_live_run", RUNNER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _fake_openapi(body_bytes: bytes):
    class _Response:
        status_code = 200
        headers = {
            "Server": "cloudflare",
            "Content-Type": "application/json; charset=utf-8",
            "Content-Length": str(len(body_bytes)),
        }

        def iter_content(self, chunk_size):
            for start in range(0, len(body_bytes), chunk_size):
                yield body_bytes[start:start + chunk_size]

        def close(self):
            return None

    return _Response()


@pytest.fixture
def runner(tmp_path, monkeypatch):
    module = _load_runner()
    # Redirect the campaign workspace to a temp root so the rehearsal never
    # touches the real campaign directory.
    monkeypatch.setattr(module, "CAMPAIGN_ROOT", tmp_path / "campaign_privy")
    module.CAMPAIGN_ROOT.mkdir(parents=True, exist_ok=True)
    # CampaignManager writes its own registries under the campaign root.
    # The runner derives these from time.time() at import; mirror that here so
    # the lease and authorization read as live rather than long expired.
    import time
    issued = int(time.time())
    monkeypatch.setattr(module, "ISSUED_EPOCH", issued)
    monkeypatch.setattr(module, "EXPIRATION_EPOCH", issued + 3600)
    monkeypatch.setattr(module, "LEASE_EXPIRATION_EPOCH", issued + 600)
    return module


def _patch_transport(module, monkeypatch, body_bytes):
    import agent.http_get_evidence_adapter as adapter
    monkeypatch.setattr(
        adapter.requests, "get",
        lambda *a, **k: _fake_openapi(body_bytes))


def _documented_schema() -> bytes:
    """A schema-sized document: enough paths to exceed the old 16 KiB window."""
    paths = {f"/api/v1/apps/{{app_id}}/users/{{user_id}}": {
        "get": {"responses": {"200": {"content": {"application/json": {}}}}},
        "post": {"responses": {"200": {}}},
    } for _ in range(0)}
    paths.update({f"/api/v1/resource_{i}/{{id}}": {
        "get": {"responses": {"200": {"content": {"application/json": {}}}}},
        "delete": {"responses": {"204": {}}},
    } for i in range(40)})
    doc = {"openapi": "3.0.0", "info": {"title": "documented"},
           "paths": paths, "padding": "x" * (1024 * 1024)}
    encoded = json.dumps(doc).encode("utf-8")
    assert len(encoded) > 1024 * 1024
    return encoded


def test_runner_produces_both_artifacts_without_leaking_the_bearer(
        runner, monkeypatch):
    body = _documented_schema()
    _patch_transport(runner, monkeypatch, body)
    fake_bearer = "eyJhbGciOiJFUzI1NiJ9.SYNTHETIC-DRESS-REHEARSAL-TOKEN"
    monkeypatch.setenv("PRIVY_BEARER_TOKEN", fake_bearer)

    code = runner.main()

    assert code == 0
    summary_path = runner.CAMPAIGN_ROOT / "live_observation_summary.json"
    inventory_path = runner.CAMPAIGN_ROOT / "documented_endpoint_inventory.json"
    assert summary_path.is_file()
    assert inventory_path.is_file()

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["status"] == "verified_live"
    assert summary["evidence_status"] == "completed"
    assert summary["json_classification"] == "JSON_OK"
    assert summary["json_observation_count"] > 0
    assert summary["documented_path_shape_count"] > 0

    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    assert inventory["program_id"] == runner.PROGRAM_ID
    assert inventory["source_url"] == runner.TARGET
    assert inventory["json_classification"] == "JSON_OK"
    # A documented endpoint shape survived into the durable inventory.
    assert any("resource_0" in shape for shape in
               inventory["documented_path_shapes"])
    # The methods each template documents are recorded, shapes only.
    ops = inventory["documented_operations"]
    assert ops["/api/v1/resource_0/{id}"] == ["delete", "get"]
    assert "padding" not in json.dumps(ops)
    # The inventory carries shapes only, never a JSON value from the document.
    assert "padding" not in json.dumps(inventory)

    # The credential appears in NO file under the campaign root.
    for path in runner.CAMPAIGN_ROOT.rglob("*"):
        if path.is_file():
            assert fake_bearer not in path.read_text(
                encoding="utf-8", errors="replace")


def test_runner_refuses_to_run_without_a_bearer(runner, monkeypatch):
    monkeypatch.delenv("PRIVY_BEARER_TOKEN", raising=False)
    with pytest.raises(SystemExit, match="PRIVY_BEARER_TOKEN is not set"):
        runner.main()
    # Nothing was written and no transport was touched.
    assert list(runner.CAMPAIGN_ROOT.glob("*.json")) == []


def test_the_default_campaign_root_preserves_prior_evidence(monkeypatch):
    """Re-running must not clobber an earlier campaign's evidence.

    The campaign id is deterministic, so a repeat run goes to a separate root
    (PRIVY_CAMPAIGN_RUN_ID) rather than wiping the directory that holds the
    record of the acquisitions already executed.
    """
    module = _load_runner()
    assert module.CAMPAIGN_ROOT.name == "v1_schema_observation"
    monkeypatch.setenv("PRIVY_CAMPAIGN_RUN_ID", "v2_schema_observation")
    reloaded = _load_runner()
    assert reloaded.CAMPAIGN_ROOT.name == "v2_schema_observation"
    assert reloaded.CAMPAIGN_ROOT != module.CAMPAIGN_ROOT
    assert reloaded.CAMPAIGN_ROOT.parent == module.CAMPAIGN_ROOT.parent


def test_runner_records_the_server_verdict_without_retrying(
        runner, monkeypatch):
    """A rejected session must not be reported as a successful observation.

    The frozen runner's ``verified_live`` only means the authenticated
    transport reached the target; a 401 (rejected or expired session) still
    verifies live because the server answered.  The runner must therefore
    distinguish "transport live" from "schema observed", retry nothing, and
    write no inventory.
    """
    calls = {"n": 0}

    class _Unauthorized:
        status_code = 401
        headers = {"Server": "cloudflare", "Content-Type": "application/json"}

        def iter_content(self, chunk_size):
            yield b'{"error":"unauthorized"}'

        def close(self):
            return None

    import agent.http_get_evidence_adapter as adapter

    def _get(*a, **k):
        calls["n"] += 1
        return _Unauthorized()

    monkeypatch.setattr(adapter.requests, "get", _get)
    monkeypatch.setenv("PRIVY_BEARER_TOKEN", "SYNTHETIC-DRESS-REHEARSAL-TOKEN")

    code = runner.main()

    assert code == 1
    # Exactly one request: the rejection is the observation, never retried.
    assert calls["n"] == 1
    summary_path = runner.CAMPAIGN_ROOT / "live_observation_summary.json"
    assert summary_path.is_file()
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    # The transport reached the target, but no schema shape was established.
    assert summary["status"] == "verified_live"
    assert summary["json_observation_count"] == 0
    assert summary["documented_path_shape_count"] == 0
    # No inventory is written for a rejected acquisition.
    assert not (runner.CAMPAIGN_ROOT
                / "documented_endpoint_inventory.json").is_file()
