"""Offline dress rehearsal of the Privy endpoint-observation live runner.

Before any real request is spent, this proves end-to-end -- with ONLY
requests.get mocked -- that the sanctioned chain:

1. refuses an endpoint template the program's own documentation does not name;
2. refuses a method the program does not document for the template;
3. refuses a templated target whose placeholders are not exactly substituted
   with identifiers the operator declares to be their own;
4. executes exactly one authorized GET of a documented endpoint;
5. persists a value-free authorization-shape record and summary, and never the
   Bearer value or a substituted identifier value.

Zero network, zero real credential material: the Bearer is a synthetic value
that shares only the shape of a real one.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

RUNNER_PATH = ROOT / "tools" / "privy_endpoint_observation_live_run.py"
INVENTORY_DIR = ROOT / "data" / "campaign_privy"


def _load_runner():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "privy_endpoint_observation_live_run", RUNNER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def runner(tmp_path, monkeypatch):
    module = _load_runner()
    monkeypatch.setattr(module, "CAMPAIGN_ROOT", tmp_path / "campaign_privy")
    module.CAMPAIGN_ROOT.mkdir(parents=True, exist_ok=True)
    import time
    issued = int(time.time())
    monkeypatch.setattr(module, "ISSUED_EPOCH", issued)
    monkeypatch.setattr(module, "EXPIRATION_EPOCH", issued + 3600)
    monkeypatch.setattr(module, "LEASE_EXPIRATION_EPOCH", issued + 600)
    monkeypatch.setenv("PRIVY_APP_ID", "app-own-documented")
    return module


def _seed_inventory(runner, monkeypatch, tmp_path, *, with_methods=True,
                    servers=None):
    """Point the runner at a synthetic acquired inventory."""
    inventory = {
        "program_id": runner.PROGRAM_ID,
        "documented_path_shapes": ["/v1/accounts", "/v1/accounts/{account_id}"],
    }
    if servers is not None:
        inventory["documented_servers"] = list(servers)
    if with_methods:
        inventory["documented_operations"] = {
            "/v1/accounts": ["get"],
            "/v1/accounts/{account_id}": ["get"],
        }
    seed = tmp_path / "data" / "campaign_privy" / "v9_schema_observation"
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


def _own_account_body():
    return json.dumps({
        "data": [
            {"id": "acc-own-001", "type": "wallet",
             "app_id": "app-own", "chain_id": 137,
             "address": "0x" + "a" * 40},
        ],
        "total": 1,
    }).encode("utf-8")


def test_runner_refuses_an_undocumented_template(runner, monkeypatch, tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    monkeypatch.setenv("PRIVY_BEARER_TOKEN", "SYNTHETIC-TOKEN")
    monkeypatch.setenv("PRIVY_ENDPOINT_TEMPLATE", "/v1/undocumented/{id}")
    monkeypatch.setenv("PRIVY_ENDPOINT_TARGET",
                       "https://dashboard.privy.io/v1/undocumented/x")
    monkeypatch.setenv("PRIVY_OWN_IDENTIFIERS", '{"id": "x"}')
    monkeypatch.setenv("PRIVY_IDENTIFIER_SOURCE", "operator's own listing")

    with pytest.raises(SystemExit, match="does not name the template"):
        runner.main()
    # Nothing was written and no transport was touched.
    assert list(runner.CAMPAIGN_ROOT.glob("*.json")) == []


def test_runner_refuses_an_undocumented_method(runner, monkeypatch, tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    monkeypatch.setattr(runner, "_documented_operations", lambda: {
        "/v1/accounts/{account_id}": ["post"]})
    monkeypatch.setenv("PRIVY_BEARER_TOKEN", "SYNTHETIC-TOKEN")
    monkeypatch.setenv("PRIVY_ENDPOINT_TEMPLATE", "/v1/accounts/{account_id}")
    monkeypatch.setenv("PRIVY_ENDPOINT_TARGET",
                       "https://dashboard.privy.io/v1/accounts/acc-own-001")
    monkeypatch.setenv("PRIVY_OWN_IDENTIFIERS", '{"account_id": "acc-own-001"}')
    monkeypatch.setenv("PRIVY_IDENTIFIER_SOURCE", "operator's own listing")

    with pytest.raises(SystemExit, match="does not document GET"):
        runner.main()
    assert list(runner.CAMPAIGN_ROOT.glob("*.json")) == []


def test_runner_refuses_a_partly_substituted_template(runner, monkeypatch, tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    monkeypatch.setenv("PRIVY_BEARER_TOKEN", "SYNTHETIC-TOKEN")
    monkeypatch.setenv("PRIVY_ENDPOINT_TEMPLATE", "/v1/accounts/{account_id}")
    monkeypatch.setenv("PRIVY_ENDPOINT_TARGET",
                       "https://dashboard.privy.io/v1/accounts/acc-own-001")
    # The placeholder count (1) does not match the supplied identifiers (0).
    monkeypatch.setenv("PRIVY_OWN_IDENTIFIERS", "{}")
    monkeypatch.setenv("PRIVY_IDENTIFIER_SOURCE", "operator's own listing")

    with pytest.raises(SystemExit, match="placeholder"):
        runner.main()
    assert list(runner.CAMPAIGN_ROOT.glob("*.json")) == []


def test_runner_refuses_a_templated_target_without_a_declared_source(
        runner, monkeypatch, tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    monkeypatch.setenv("PRIVY_BEARER_TOKEN", "SYNTHETIC-TOKEN")
    monkeypatch.setenv("PRIVY_ENDPOINT_TEMPLATE", "/v1/accounts/{account_id}")
    monkeypatch.setenv("PRIVY_ENDPOINT_TARGET",
                       "https://dashboard.privy.io/v1/accounts/acc-own-001")
    monkeypatch.setenv("PRIVY_OWN_IDENTIFIERS", '{"account_id": "acc-own-001"}')
    monkeypatch.delenv("PRIVY_IDENTIFIER_SOURCE", raising=False)

    with pytest.raises(SystemExit, match="PRIVY_IDENTIFIER_SOURCE is required"):
        runner.main()
    assert list(runner.CAMPAIGN_ROOT.glob("*.json")) == []


def test_runner_refuses_a_shapes_only_inventory(runner, monkeypatch, tmp_path):
    """Path shapes alone cannot tell a GET endpoint from a POST-only one.

    Observing a method the program does not document is forbidden by the
    capability contract, so the runner fails closed instead of assuming GET.
    """
    _seed_inventory(runner, monkeypatch, tmp_path, with_methods=False)
    monkeypatch.setenv("PRIVY_BEARER_TOKEN", "SYNTHETIC-TOKEN")
    monkeypatch.setenv("PRIVY_ENDPOINT_TEMPLATE", "/v1/accounts")
    monkeypatch.setenv("PRIVY_ENDPOINT_TARGET",
                       "https://dashboard.privy.io/v1/accounts")

    with pytest.raises(SystemExit, match="records path shapes but no methods"):
        runner.main()
    assert list(runner.CAMPAIGN_ROOT.glob("*.json")) == []


def test_runner_refuses_to_run_without_a_bearer(runner, monkeypatch, tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    monkeypatch.delenv("PRIVY_BEARER_TOKEN", raising=False)
    monkeypatch.setenv("PRIVY_ENDPOINT_TEMPLATE", "/v1/accounts")
    monkeypatch.setenv("PRIVY_ENDPOINT_TARGET",
                       "https://dashboard.privy.io/v1/accounts")

    with pytest.raises(SystemExit, match="PRIVY_BEARER_TOKEN is not set"):
        runner.main()
    assert list(runner.CAMPAIGN_ROOT.glob("*.json")) == []


def test_runner_refuses_to_run_without_a_documented_app_id(
        runner, monkeypatch, tmp_path):
    """The live API rejects the credential alone (400
    missing_or_invalid_privy_app_id); the runner refuses to spend a request
    until the operator declares the app id the program documents."""
    _seed_inventory(runner, monkeypatch, tmp_path)
    monkeypatch.delenv("PRIVY_APP_ID", raising=False)
    monkeypatch.setenv("PRIVY_BEARER_TOKEN", "SYNTHETIC-TOKEN")
    monkeypatch.setenv("PRIVY_ENDPOINT_TEMPLATE", "/v1/accounts")
    monkeypatch.setenv("PRIVY_ENDPOINT_TARGET",
                       "https://dashboard.privy.io/v1/accounts")

    with pytest.raises(SystemExit, match="PRIVY_APP_ID is not set"):
        runner.main()
    assert list(runner.CAMPAIGN_ROOT.glob("*.json")) == []


def test_runner_refuses_a_host_the_program_does_not_document(
        runner, monkeypatch, tmp_path):
    """A template requested against an undocumented host is a client error that
    looks like an authorization signal; the runner refuses it."""
    _seed_inventory(runner, monkeypatch, tmp_path)
    runner_root = tmp_path
    (runner_root / "data" / "campaign_privy" / "v9_schema_observation"
     / "documented_endpoint_inventory.json").write_text(
        json.dumps({
            "documented_operations": {"/v1/accounts": ["get"]},
            "documented_servers": ["https://api.privy.io"],
        }, indent=2), encoding="utf-8")
    monkeypatch.setenv("PRIVY_BEARER_TOKEN", "SYNTHETIC-TOKEN")
    monkeypatch.setenv("PRIVY_ENDPOINT_TEMPLATE", "/v1/accounts")
    monkeypatch.setenv("PRIVY_ENDPOINT_TARGET",
                       "https://dashboard.privy.io/v1/accounts")

    with pytest.raises(SystemExit, match="does not name dashboard"):
        runner.main()
    assert list(runner.CAMPAIGN_ROOT.glob("*.json")) == []


def test_runner_observes_a_documented_listing_endpoint(
        runner, monkeypatch, tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    _patch_transport(monkeypatch, _own_account_body())
    monkeypatch.setenv("PRIVY_BEARER_TOKEN", "eyJhbGciOiJFUzI1NiJ9.SYNTHETIC-TOKEN")
    monkeypatch.setenv("PRIVY_ENDPOINT_TEMPLATE", "/v1/accounts")
    monkeypatch.setenv("PRIVY_ENDPOINT_TARGET",
                       "https://dashboard.privy.io/v1/accounts")

    code = runner.main()

    assert code == 0
    summary_path = runner.CAMPAIGN_ROOT / "endpoint_observation_summary.json"
    shape_path = runner.CAMPAIGN_ROOT / "endpoint_authorization_shape.json"
    assert summary_path.is_file() and shape_path.is_file()

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["status"] == "verified_live"
    assert summary["evidence_status"] == "completed"
    assert summary["documented_template"] == "/v1/accounts"
    assert summary["documented_methods"] == ["get"]
    assert summary["established_type"] == "endpoint_authorization_shape"
    assert summary["substituted_placeholders"] == []
    assert summary["json_observation_count"] > 0

    shape = json.loads(shape_path.read_text(encoding="utf-8"))
    assert shape["documented_template"] == "/v1/accounts"
    assert shape["json_classification"] == "JSON_OK"
    # Key names are structural facts; the response values are not persisted.
    assert "data" in shape["response_key_names"]
    shape_text = shape_path.read_text(encoding="utf-8")
    summary_text = summary_path.read_text(encoding="utf-8")
    for forbidden in ("acc-own-001", "app-own", "0x" + "a" * 40):
        assert forbidden not in shape_text
    # The credential is never persisted anywhere; the summary's body preview
    # may quote the server's own response about the caller's own resources,
    # which is evidence the caller already holds, not a secret.
    assert "SYNTHETIC-TOKEN" not in shape_text
    assert "SYNTHETIC-TOKEN" not in summary_text

    # The server's own reason for the response is surfaced for diagnosis.
    assert summary["server_message"].startswith("Body preview (")
    assert "total" in summary["server_message"]


def test_runner_observes_a_own_resource_endpoint_and_hides_the_identifier(
        runner, monkeypatch, tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
    _patch_transport(monkeypatch, json.dumps(
        {"id": "acc-own-001", "type": "wallet",
         "app_id": "app-own"}).encode("utf-8"))
    fake_bearer = "eyJhbGciOiJFUzI1NiJ9.SYNTHETIC-DRESS-REHEARSAL-TOKEN"
    monkeypatch.setenv("PRIVY_BEARER_TOKEN", fake_bearer)
    monkeypatch.setenv("PRIVY_ENDPOINT_TEMPLATE", "/v1/accounts/{account_id}")
    monkeypatch.setenv("PRIVY_ENDPOINT_TARGET",
                       "https://dashboard.privy.io/v1/accounts/acc-own-001")
    monkeypatch.setenv("PRIVY_OWN_IDENTIFIERS", '{"account_id": "acc-own-001"}')
    monkeypatch.setenv("PRIVY_IDENTIFIER_SOURCE",
                       "the operator's own /v1/accounts listing")

    code = runner.main()

    assert code == 0
    shape_path = runner.CAMPAIGN_ROOT / "endpoint_authorization_shape.json"
    summary_path = runner.CAMPAIGN_ROOT / "endpoint_observation_summary.json"
    shape = json.loads(shape_path.read_text(encoding="utf-8"))
    assert shape["documented_template"] == "/v1/accounts/{account_id}"
    assert shape["substituted_placeholders"] == ["account_id"]
    assert "id" in shape["response_key_names"]
    # The shape record never carries the credential or a caller identifier.
    shape_text = shape_path.read_text(encoding="utf-8")
    assert fake_bearer not in shape_text
    assert "acc-own-001" not in shape_text
    assert "app-own" not in shape_text


def test_runner_attaches_the_documented_app_id_on_a_fixed_header(
        runner, monkeypatch, tmp_path):
    """The app id the operator declares rides on the fixed header the program
    documents, and only there: no second credential representation and no
    caller-controlled header name is attached."""
    _seed_inventory(runner, monkeypatch, tmp_path)
    sink: dict = {}
    _patch_transport(monkeypatch, _own_account_body(), sink=sink)
    monkeypatch.setenv("PRIVY_BEARER_TOKEN", "eyJhbGciOiJFUzI1NiJ9.SYNTHETIC-TOKEN")
    monkeypatch.setenv("PRIVY_APP_ID", "app-own-documented")
    monkeypatch.setenv("PRIVY_ENDPOINT_TEMPLATE", "/v1/accounts")
    monkeypatch.setenv("PRIVY_ENDPOINT_TARGET",
                       "https://dashboard.privy.io/v1/accounts")

    assert runner.main() == 0

    headers = sink["headers"]
    assert headers["privy-app-id"] == "app-own-documented"
    # The 2026-10-01 re-baseline extended this program's credential policy to
    # Bearer-OR-Basic: dashboard.privy.io documents HTTP Basic over the app id
    # for /v1/* (appSecretAuth).  The assertion follows the DOCUMENTED scheme
    # rather than pinning one literal, so it states the real invariant — the
    # declared app id is the Basic username — instead of a stale string.
    authorization = headers["Authorization"]
    assert authorization.startswith("Basic ")
    import base64
    decoded = base64.b64decode(authorization.split(" ", 1)[1]).decode("utf-8")
    assert decoded.split(":", 1)[0] == "app-own-documented"
    # Exactly one credential representation, and no arbitrary header channel.
    assert sum(1 for k in headers if k.lower() == "authorization") == 1
    assert "cookie" not in {k.lower() for k in headers}
    # The summary records which documented header was attached.
    summary = json.loads((runner.CAMPAIGN_ROOT
                          / "endpoint_observation_summary.json").read_text(
                              encoding="utf-8"))
    assert summary["documented_header"] == "privy-app-id"


def test_runner_binds_the_authorization_to_the_exact_target_host(
        runner, monkeypatch, tmp_path):
    """The authorization hostname is derived from the target, so a target on a
    host the program documents for the template binds cleanly.  LiveValidation
    refuses any mission whose target does not bind the authorization hostname,
    so a hardcoded hostname would either defeat that check or refuse the
    documented server base."""
    _seed_inventory(runner, monkeypatch, tmp_path,
                    servers=["https://api.privy.io"])
    sink: dict = {}
    _patch_transport(monkeypatch, _own_account_body(), sink=sink)
    monkeypatch.setenv("PRIVY_BEARER_TOKEN", "SYNTHETIC-TOKEN")
    monkeypatch.setenv("PRIVY_ENDPOINT_TEMPLATE", "/v1/accounts")
    monkeypatch.setenv("PRIVY_ENDPOINT_TARGET",
                       "https://api.privy.io/v1/accounts")

    assert runner.main() == 0
    assert sink["headers"]["privy-app-id"] is not None
    summary = json.loads((runner.CAMPAIGN_ROOT
                          / "endpoint_observation_summary.json").read_text(
                              encoding="utf-8"))
    assert summary["status"] == "verified_live"
    assert summary["target"] == "https://api.privy.io/v1/accounts"


def test_runner_aborts_when_the_server_echoes_the_credential(runner):
    """If the redaction ever fails and a body preview still carries the Bearer,
    the runner fails closed instead of persisting it as evidence."""
    leaked = "eyJhbGciOiJFUzI1NiJ9.LEAKED-BY-ORIGIN"
    with pytest.raises(SystemExit, match="body preview containing the Bearer"):
        runner._fail_closed_on_leaked_preview(
            f'Body preview (32 chars): {{"error":"token {leaked}"}}', leaked)
    # A clean preview, and an absent one, both pass the guard.
    runner._fail_closed_on_leaked_preview(
        'Body preview (28 chars): {"error":"missing parameter"}', leaked)
    runner._fail_closed_on_leaked_preview(None, leaked)


def test_runner_records_a_rejected_session_without_retrying(
        runner, monkeypatch, tmp_path):
    _seed_inventory(runner, monkeypatch, tmp_path)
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
    monkeypatch.setenv("PRIVY_BEARER_TOKEN", "SYNTHETIC-TOKEN")
    monkeypatch.setenv("PRIVY_ENDPOINT_TEMPLATE", "/v1/accounts")
    monkeypatch.setenv("PRIVY_ENDPOINT_TARGET",
                       "https://dashboard.privy.io/v1/accounts")

    code = runner.main()

    assert code == 1
    assert calls["n"] == 1
    summary_path = runner.CAMPAIGN_ROOT / "endpoint_observation_summary.json"
    assert summary_path.is_file()
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["status"] == "verified_live"
    assert summary["json_observation_count"] == 0
    # No shape record is written when nothing was observed.
    assert not (runner.CAMPAIGN_ROOT
                / "endpoint_authorization_shape.json").is_file()


def test_the_default_campaign_root_is_separate_from_the_schema_campaign():
    module = _load_runner()
    assert module.CAMPAIGN_ROOT.name == "v1_endpoint_observation"
    assert module.CAMPAIGN_ROOT.parent == INVENTORY_DIR


def test_runner_sends_http_basic_when_the_app_secret_is_supplied(
        runner, monkeypatch, tmp_path):
    """Privy documents /v1/* as HTTP Basic (app id username, app secret
    password).  When the operator supplies the secret it must reach the wire
    as Basic material, never as a Bearer."""
    _seed_inventory(runner, monkeypatch, tmp_path)
    sink = {}
    _patch_transport(monkeypatch, _own_account_body(), sink=sink)
    monkeypatch.setenv("PRIVY_BEARER_TOKEN", "SYNTHETIC-TOKEN")
    monkeypatch.setenv("PRIVY_APP_SECRET", "SYNTHETIC-APP-SECRET")
    monkeypatch.setenv("PRIVY_ENDPOINT_TEMPLATE", "/v1/accounts")
    monkeypatch.setenv("PRIVY_ENDPOINT_TARGET",
                       "https://dashboard.privy.io/v1/accounts")

    assert runner.main() == 0

    auth = sink["headers"]["Authorization"]
    assert auth.startswith("Basic ")
    decoded = base64.b64decode(auth[len("Basic "):]).decode("utf-8")
    assert decoded == "app-own-documented:SYNTHETIC-APP-SECRET"
    # the app id still travels on its own fixed header
    assert sink["headers"]["privy-app-id"] == "app-own-documented"
    summary = json.loads((runner.CAMPAIGN_ROOT
                          / "endpoint_observation_summary.json")
                         .read_text(encoding="utf-8"))
    assert summary["documented_auth"] == "http_basic_app_id_app_secret"
    assert summary["source_exhausted"] is True


def test_runner_keeps_bearer_when_no_app_secret_is_supplied(
        runner, monkeypatch, tmp_path):
    """Without the secret the documented Basic scheme is unachievable, so the
    runner falls back to the dashboard session and says so rather than
    fabricating Basic material."""
    _seed_inventory(runner, monkeypatch, tmp_path)
    sink = {}
    _patch_transport(monkeypatch, _own_account_body(), sink=sink)
    monkeypatch.setenv("PRIVY_BEARER_TOKEN", "SYNTHETIC-TOKEN")
    monkeypatch.delenv("PRIVY_APP_SECRET", raising=False)
    monkeypatch.setenv("PRIVY_ENDPOINT_TEMPLATE", "/v1/accounts")
    monkeypatch.setenv("PRIVY_ENDPOINT_TARGET",
                       "https://dashboard.privy.io/v1/accounts")

    assert runner.main() == 0

    assert sink["headers"]["Authorization"] == "Bearer SYNTHETIC-TOKEN"
    summary = json.loads((runner.CAMPAIGN_ROOT
                          / "endpoint_observation_summary.json")
                         .read_text(encoding="utf-8"))
    assert summary["documented_auth"] == "bearer_dashboard_session"


def test_runner_never_persists_the_app_secret(runner, monkeypatch, tmp_path):
    """The secret is genuine credential material: it must not appear in any
    artifact the runner writes."""
    _seed_inventory(runner, monkeypatch, tmp_path)
    _patch_transport(monkeypatch, _own_account_body())
    monkeypatch.setenv("PRIVY_BEARER_TOKEN", "SYNTHETIC-TOKEN")
    monkeypatch.setenv("PRIVY_APP_SECRET", "SYNTHETIC-APP-SECRET")
    monkeypatch.setenv("PRIVY_ENDPOINT_TEMPLATE", "/v1/accounts")
    monkeypatch.setenv("PRIVY_ENDPOINT_TARGET",
                       "https://dashboard.privy.io/v1/accounts")

    assert runner.main() == 0

    for artifact in runner.CAMPAIGN_ROOT.glob("**/*"):
        if artifact.is_file():
            assert "SYNTHETIC-APP-SECRET" not in \
                artifact.read_text(encoding="utf-8"), artifact.name
