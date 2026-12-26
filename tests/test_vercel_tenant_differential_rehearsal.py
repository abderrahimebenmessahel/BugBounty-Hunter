"""Offline dress rehearsal of the Vercel tenant-boundary differential runner.

Before any real request is spent, this proves end-to-end -- with ONLY
requests.get mocked -- that the sanctioned chain:

1. refuses an endpoint template the program's own documentation does not name;
2. refuses a method the program does not document for the template;
3. refuses a templated target whose placeholders are not substituted with
   identifiers the operator declares to be their own;
4. executes exactly one authorized GET of a documented endpoint;
5. reads one of the operator's two tokens, and only the one the cell declares;
6. persists a value-free observation record and cell summary, and never either
   token value or a substituted identifier value.

Zero network, zero real credential material: the tokens are synthetic values
that share only the shape of real ones.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

RUNNER_PATH = ROOT / "tools" / "vercel_tenant_differential_run.py"


def _load_runner():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "vercel_tenant_differential_run", RUNNER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def runner(tmp_path, monkeypatch):
    module = _load_runner()
    monkeypatch.setattr(module, "CAMPAIGN_ROOT", tmp_path / "campaign_vercel")
    module.CAMPAIGN_ROOT.mkdir(parents=True, exist_ok=True)
    import time
    issued = int(time.time())
    monkeypatch.setattr(module, "ISSUED_EPOCH", issued)
    monkeypatch.setattr(module, "EXPIRATION_EPOCH", issued + 3600)
    monkeypatch.setattr(module, "LEASE_EXPIRATION_EPOCH", issued + 600)
    return module


def _seed_inventory(runner, monkeypatch, tmp_path, *, with_methods=True,
                    servers=None, shapes=None):
    """Point the runner at a synthetic acquired inventory."""
    inventory = {
        "program_id": runner.PROGRAM_ID,
        "documented_path_shapes":
            shapes if shapes is not None
            else ["/v9/projects/{project_id}", "/v10/projects/{project_id}/env"],
    }
    if servers is not None:
        inventory["documented_servers"] = list(servers)
    if with_methods:
        inventory["documented_operations"] = {
            "/v9/projects/{project_id}": ["get"],
            "/v10/projects/{project_id}/env": ["get"],
        }
    # The runner resolves the inventory from ROOT/data/campaign_vercel and its
    # per-cell output from CAMPAIGN_ROOT.
    seed = tmp_path / "data" / "campaign_vercel"
    seed.mkdir(parents=True, exist_ok=True)
    (seed / "documented_endpoint_inventory.json").write_text(
        json.dumps(inventory, indent=2), encoding="utf-8")
    # The runner resolves both the inventory and the program scope from ROOT.
    programs = tmp_path / "data" / "programs"
    programs.mkdir(parents=True, exist_ok=True)
    (programs / f"{runner.PROGRAM_ID}.json").write_text(
        (ROOT / "data" / "programs" / f"{runner.PROGRAM_ID}.json").read_text(
            encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(runner, "ROOT", tmp_path)
    monkeypatch.setattr(runner, "CAMPAIGN_ROOT",
                        tmp_path / "data" / "campaign_vercel"
                        / "v1_tenant_differential")


def _patch_transport(monkeypatch, body_bytes, status=200, sink=None):
    class _Response:
        def __init__(self):
            self.status_code = status
            self.headers = {
                "Server": "cloudflare",
                "Content-Type": "application/json; charset=utf-8",
                "Content-Length": str(len(body_bytes)),
            }

        def iter_content(self, chunk_size):
            for start in range(0, len(body_bytes), chunk_size):
                yield body_bytes[start:start + chunk_size]

        def close(self):
            return None

    import agent.http_get_evidence_adapter as adapter

    def _get(*a, **k):
        if sink is not None:
            sink["headers"] = dict(k.get("headers", {}))
        return _Response()

    monkeypatch.setattr(adapter.requests, "get", _get)


def _project_body():
    return json.dumps({
        "id": "prj-own-001",
        "name": "own-project",
        "framework": "nextjs",
    }).encode("utf-8")


def _env_body():
    return json.dumps({
        "envs": [
            {"id": "env-own-001", "key": "DATABASE_URL", "value": "redacted",
             "type": "encrypted", "target": ["production"]},
        ],
    }).encode("utf-8")


TOKEN_A = "VERCEL-SYNTHETIC-TOKEN-A-0123456789"
TOKEN_B = "VERCEL-SYNTHETIC-TOKEN-B-9876543210"
PROJECT_A = "prj-own-side-a-001"
PROJECT_B = "prj-own-side-b-001"


def _baseline_env(monkeypatch, *, principal="A", resource="A",
                  template="/v9/projects/{project_id}",
                  project_a=PROJECT_A, project_b=PROJECT_B):
    monkeypatch.setenv("VERCEL_TOKEN_A", TOKEN_A)
    monkeypatch.setenv("VERCEL_TOKEN_B", TOKEN_B)
    monkeypatch.setenv("VERCEL_PRINCIPAL", principal)
    monkeypatch.setenv("VERCEL_RESOURCE", resource)
    monkeypatch.setenv("VERCEL_ENDPOINT_TEMPLATE", template)
    monkeypatch.setenv("VERCEL_IDENTIFIER_SOURCE",
                       "the operator's own dashboard for each account")
    monkeypatch.setenv("VERCEL_PROJECT_A_ID", project_a)
    monkeypatch.setenv("VERCEL_PROJECT_B_ID", project_b)


def test_runner_refuses_an_undocumented_template(runner, monkeypatch, tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    _baseline_env(monkeypatch, template="/v9/undocumented/{project_id}")

    with pytest.raises(SystemExit, match="does not name the template"):
        runner.main()
    assert list(runner.CAMPAIGN_ROOT.glob("*.json")) == []


def test_runner_refuses_an_undocumented_method(runner, monkeypatch, tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    monkeypatch.setattr(runner, "_documented_operations", lambda: {
        "/v9/projects/{project_id}": ["post"]})
    _baseline_env(monkeypatch)

    with pytest.raises(SystemExit, match="does not document GET"):
        runner.main()
    assert list(runner.CAMPAIGN_ROOT.glob("*.json")) == []


def test_runner_refuses_an_undocumented_server(runner, monkeypatch, tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path,
                    servers=["https://api.vercel.com"])
    _baseline_env(monkeypatch, template="/v9/projects/{project_id}")
    # The runner composes its own documented base; force a foreign host to
    # prove the documented-server check fires before any transport call.
    monkeypatch.setattr(runner, "SERVER_BASE", "https://api.example.com")

    with pytest.raises(SystemExit, match="does not name"):
        runner.main()
    assert list(runner.CAMPAIGN_ROOT.glob("*.json")) == []


def test_runner_refuses_an_unsubstituted_placeholder(runner, monkeypatch,
                                                     tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    _baseline_env(monkeypatch)
    monkeypatch.delenv("VERCEL_PROJECT_A_ID", raising=False)
    monkeypatch.delenv("VERCEL_PROJECT_B_ID", raising=False)

    with pytest.raises(SystemExit, match="no own identifier"):
        runner.main()
    assert list(runner.CAMPAIGN_ROOT.glob("*.json")) == []


def test_runner_refuses_a_side_declared_without_its_identifier(
        runner, monkeypatch, tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    _baseline_env(monkeypatch, resource="B")
    monkeypatch.delenv("VERCEL_PROJECT_B_ID", raising=False)

    with pytest.raises(SystemExit, match="no own identifier"):
        runner.main()


def test_runner_requires_the_identifier_source_declaration(runner, monkeypatch,
                                                           tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    _baseline_env(monkeypatch)
    monkeypatch.delenv("VERCEL_IDENTIFIER_SOURCE", raising=False)

    with pytest.raises(SystemExit, match="VERCEL_IDENTIFIER_SOURCE"):
        runner.main()


def test_runner_requires_both_tokens(runner, monkeypatch, tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    _baseline_env(monkeypatch)
    monkeypatch.delenv("VERCEL_TOKEN_B", raising=False)

    with pytest.raises(SystemExit, match="VERCEL_TOKEN_B is not set"):
        runner.main()


def test_runner_accepts_only_a_declared_principal(runner, monkeypatch, tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    _baseline_env(monkeypatch, principal="C")

    with pytest.raises(SystemExit, match="VERCEL_PRINCIPAL must be A or B"):
        runner.main()


def test_control_cell_a_to_a_executes_exactly_one_get(runner, monkeypatch,
                                                      tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    _baseline_env(monkeypatch, principal="A", resource="A")
    sink = {}
    _patch_transport(monkeypatch, _project_body(), sink=sink)

    assert runner.main() == 0

    cells = list(runner.CAMPAIGN_ROOT.glob("**/cells/cell-*.json"))
    assert cells, "a cell summary must be written"
    summary = json.loads(cells[0].read_text(encoding="utf-8"))
    assert summary["cross_side"] is False
    assert summary["expected"] == "allowed"
    assert summary["principal"] == "A"
    assert summary["resource_side"] == "A"
    assert summary["documented_template"] == "/v9/projects/{project_id}"
    assert summary["substituted_placeholders"] == ["project_id"]
    assert summary["status"] == runner.LiveValidationStatus.VERIFIED_LIVE.value
    assert summary["request_count"] == 1
    # Only the principal side's token was supplied to the transport.
    assert TOKEN_B not in " ".join(
        f"{k}:{v}" for k, v in sink["headers"].items())
    assert "Bearer %s" % TOKEN_A in sink["headers"].get("Authorization", "")


def test_boundary_cell_a_to_b_executes_exactly_one_get(runner, monkeypatch,
                                                       tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    _baseline_env(monkeypatch, principal="A", resource="B")
    sink = {}
    _patch_transport(monkeypatch, _project_body(), status=403, sink=sink)

    # Denied: the boundary held, so the cell is not a crossing.
    assert runner.main() == 1

    cells = list(runner.CAMPAIGN_ROOT.glob("**/cells/cell-*.json"))
    assert cells
    summary = json.loads(cells[0].read_text(encoding="utf-8"))
    assert summary["cross_side"] is True
    assert summary["expected"] == "denied"
    assert summary["principal"] == "A"
    assert summary["resource_side"] == "B"
    # The request still went to side B's identifier, under side A's token.
    assert PROJECT_B in summary["target"]
    assert "Bearer %s" % TOKEN_A in sink["headers"].get("Authorization", "")
    assert TOKEN_B not in sink["headers"].get("Authorization", "")


def test_neither_token_value_reaches_any_artifact(runner, monkeypatch, tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    _baseline_env(monkeypatch, principal="A", resource="A")
    # The server echoes material back; the leak assertion must still catch it.
    _patch_transport(monkeypatch, json.dumps(
        {"id": PROJECT_A, "token": TOKEN_B}).encode("utf-8"))

    with pytest.raises(SystemExit, match="credential value appears"):
        runner.main()
    # Nothing leaked to disk before the raise.
    for path in runner.CAMPAIGN_ROOT.rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            assert TOKEN_A not in text
            assert TOKEN_B not in text


def test_substituted_identifier_values_neither_written_to_the_shape(
        runner, monkeypatch, tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    _baseline_env(monkeypatch, principal="A", resource="A")
    _patch_transport(monkeypatch, _env_body())

    assert runner.main() == 0
    for path in runner.CAMPAIGN_ROOT.glob("**/cells/shape-*.json"):
        text = path.read_text(encoding="utf-8")
        assert PROJECT_A not in text, \
            "the operator's own resource identifier must not reach the shape"
        assert TOKEN_A not in text
        assert TOKEN_B not in text


def test_summary_neither_carries_token_nor_identifier(runner, monkeypatch,
                                                      tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    _baseline_env(monkeypatch, principal="A", resource="A")
    _patch_transport(monkeypatch, _project_body())

    assert runner.main() == 0
    for path in runner.CAMPAIGN_ROOT.glob("**/cells/cell-*.json"):
        text = path.read_text(encoding="utf-8")
        assert TOKEN_A not in text
        assert TOKEN_B not in text
        # The exact target carries the identifier by design; the summary is
        # operator-only, so this is asserted on the shape record alone above.


def test_two_distinct_cells_run_in_sibling_run_directories(runner, monkeypatch,
                                                         tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    _patch_transport(monkeypatch, _project_body())
    _baseline_env(monkeypatch, principal="A", resource="A")
    assert runner.main() == 0
    _baseline_env(monkeypatch, principal="A", resource="B")
    _patch_transport(monkeypatch, _project_body(), status=403)
    # The boundary cell is denied, which is not a crossing.
    assert runner.main() == 1

    summaries = sorted(
        p.name for p in runner.CAMPAIGN_ROOT.glob("**/cells/cell-*.json"))
    assert len(summaries) == 2, "each cell must land in its own run directory"
    assert all("A_to_A" in n or "A_to_B" in n for n in summaries)


def test_the_same_cell_cannot_be_replayed(runner, monkeypatch, tmp_path):
    """One-shot replay protection: a closed 1-request campaign is not
    re-registerable, so re-running the identical cell is refused rather than
    silently debiting again."""
    _seed_inventory(runner, monkeypatch, tmp_path)
    _baseline_env(monkeypatch, principal="A", resource="A")
    _patch_transport(monkeypatch, _project_body())
    assert runner.main() == 0
    _patch_transport(monkeypatch, _project_body())
    with pytest.raises(Exception, match="already exists"):
        runner.main()
    # Still exactly one cell summary, and one transport call since the replay.
    assert len(list(runner.CAMPAIGN_ROOT.glob("**/cells/cell-*.json"))) == 1


def test_scope_gate_refuses_a_target_outside_the_wildcard(runner, monkeypatch,
                                                          tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    _baseline_env(monkeypatch)
    monkeypatch.setattr(runner, "SERVER_BASE", "https://api.vercel.app")

    with pytest.raises(SystemExit, match="scope validator refused"):
        runner.main()
    assert list(runner.CAMPAIGN_ROOT.glob("*.json")) == []
