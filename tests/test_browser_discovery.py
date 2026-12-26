"""Authorized browser discovery against a deterministic SPA fixture.

The fixture's initial HTML declares no parameter; its JavaScript issues
same-origin XHRs carrying a query key, a JSON response with fields, a GET
form and a third-party request.  The adapter must capture the first four,
block the third-party request and every non-GET method, and persist no raw
value.
"""

from __future__ import annotations

import json
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, List

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.browser_discovery import (  # noqa: E402
    BrowserPolicy, capture_browser_surface, normalize_route_template,
    run_browser_journey)


def _chrome_available() -> bool:
    from agent.browser_discovery import _chrome_path
    return bool(_chrome_path())


pytestmark = pytest.mark.skipif(
    not _chrome_available(), reason="Chrome/Chromium is not installed")


HTML = b"""<!doctype html><html><body>
<form action="/search" method="get">
  <input name="q"><input name="page">
</form>
<script src="/app.js"></script>
</body></html>"""

APP_JS = b"""
fetch('/api/items?query=alpha').then(r => r.json()).then(() => {});
fetch('/en/api/items?query=alpha');
fetch('/de/api/items?query=alpha');
fetch('/api/save', {method: 'POST', body: JSON.stringify({term: 'x'})});
fetch('http://127.0.0.1:__THIRD_PORT__/steal');
"""


class _Counter:
    def __init__(self) -> None:
        self.paths: List[str] = []
        self.posts = 0


def _serve(handler_factory):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_factory)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _fixture() -> tuple:
    counter = _Counter()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            counter.paths.append(self.path)
            if self.path == "/":
                body = HTML
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
            elif self.path == "/app.js":
                third = getattr(self.server, "third_port", 1)
                body = APP_JS.replace(b"__THIRD_PORT__",
                                      str(third).encode())
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
            elif self.path.startswith("/api/items"):
                body = json.dumps({
                    "items": [{"id": 1, "name": "first"}],
                    "token": "SECRET-SHOULD-NOT-PERSIST",
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
            else:
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            counter.posts += 1
            self.send_response(204)
            self.end_headers()

    other = _Counter()

    class Third(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            other.paths.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    third_server, third_thread = _serve(Third)
    third_port = third_server.server_address[1]
    main_server, main_thread = _serve(Handler)
    main_server.third_port = third_port
    return main_server, third_server, counter, other


def test_a_javascript_issued_parameter_is_captured_with_provenance(
        tmp_path: Path) -> None:
    main, third, counter, other = _fixture()
    try:
        seed = "http://127.0.0.1:%d/" % main.server_address[1]
        journey = run_browser_journey(
            BrowserPolicy(seed_url=seed, max_network_requests=20,
                          timeout_ms=15000))
        assert journey["executed"], journey
        allowed = [row["url"] for row in journey["allowed"]]
        assert any("query" in url for url in allowed), allowed
        # Duplicate locale routes are all captured but normalize to one
        # semantic template.
        templates = {normalize_route_template(url) for url in allowed}
        assert "/{locale}/api/items?query" in templates, templates
        assert sum("/api/items?query" in t or
                   "/{locale}/api/items?query" in t
                   for t in templates) >= 1
        blocked_reasons = {row["reason"] for row in journey["blocked"]}
        assert "third_party_origin" in blocked_reasons, journey["blocked"]
        assert any(reason.startswith("non_read_method:POST")
                   for reason in blocked_reasons), journey["blocked"]
        assert other.paths == [], other.paths
        assert counter.posts == 0, counter.posts
        assert any("$.items[].id" == path or
                   path.endswith(".items[].id")
                   for path in journey["json_paths"]), journey["json_paths"]
        serialized = json.dumps(journey)
        assert "SECRET-SHOULD-NOT-PERSIST" not in serialized
        surface = capture_browser_surface(
            tmp_path, asset="127.0.0.1", program_id="fixture",
            request_id="browser-fixture", authorization_id="lauth-fixture",
            capability_id="controlled_browser_discovery", journey=journey)
        assert surface is not None
        record = surface["surface"]
        parameters = {p["name"] for p in record["parameters"]}
        assert "query" in parameters, parameters
        assert "q" in parameters and "page" in parameters, parameters
        assert any(e["route_template"] == "/{locale}/api/items?query"
                   for e in record["endpoints"]), record["endpoints"]
        # The two locale requests collapsed to one endpoint; the form and
        # the seed remain distinct.
        assert len([e for e in record["endpoints"]
                    if e["route_template"] ==
                    "/{locale}/api/items?query"]) == 1
        persisted = json.dumps(record)
        assert "alpha" not in persisted
        assert "SECRET-SHOULD-NOT-PERSIST" not in persisted
    finally:
        main.shutdown()
        third.shutdown()


def test_a_browser_journey_requires_an_exact_approval(tmp_path: Path) -> None:
    from agent.browser_discovery import execute_authorized_browser_discovery
    result = execute_authorized_browser_discovery(tmp_path)
    assert result["executed"] is False
    assert result["stop_reason"] == "browser_root_refused"
    assert result["requests_made"] == 0


def test_the_planner_emits_the_browser_journey_with_provenance() -> None:
    from tests.test_capability_input_forms import (
        _fixture_program, _scope_evidence_for_forms)
    from agent.campaign_planner import build_campaign_plan
    plan = build_campaign_plan(
        program=_fixture_program(),
        evidence=_scope_evidence_for_forms(), mode="coverage").to_dict()
    actions = [a for asset in plan["assets"]
               for a in asset["actions"]
               if a.get("capability_id") == "controlled_browser_discovery"]
    assert len(actions) == 1, actions
    action = actions[0]
    assert action["execution_class"] == "class_3_target_facing_execution"
    assert action["resolved_inputs"]["max_network_requests"] == "30"
    provenance = action["selection_factors"]["application_provenance"]
    assert provenance["input_provenance"]["target_path"][
        "source_evidence"]


def test_a_browser_surface_derives_one_parameter_follow_up(
        tmp_path: Path) -> None:
    from agent.campaign_scheduler import (
        AssetCoverage, CampaignScheduler, SchedulerState)
    main, third, counter, other = _fixture()
    try:
        seed = "http://127.0.0.1:%d/" % main.server_address[1]
        journey = run_browser_journey(
            BrowserPolicy(seed_url=seed, max_network_requests=20,
                          timeout_ms=15000))
        assert journey["executed"], journey
        studio = tmp_path / "campaign_studio" / "fixture-browser"
        surface = capture_browser_surface(
            studio, asset="127.0.0.1", program_id="fixture",
            request_id="browser-fixture", authorization_id="lauth-fixture",
            capability_id="controlled_browser_discovery", journey=journey)
        assert surface is not None
        scheduler = CampaignScheduler(campaign_id="camp-browser",
                                      data_dir=tmp_path)
        state = SchedulerState(
            campaign_id="camp-browser", program_id="fixture",
            mode="coverage", status="running", started_utc="",
            updated_utc="",
            plan={"assets": [{"asset": "127.0.0.1", "actions": []}],
                  "research_protocol": ""},
            coverage=(AssetCoverage(asset="127.0.0.1",
                                    state="partially_assessed"),),
            budgets={"campaign_request_limit": 10,
                     "campaign_requests_spent": 1},
            events=(), attempts=(), observations=())
        first = scheduler._derive_surface_follow_ups(state)
        assert first["added"] == 1, first
        actions = state.plan["assets"][0]["actions"]
        assert len(actions) == 1
        assert actions[0]["capability_id"] ==             "controlled_evidence_parameter_observation"
        assert actions[0]["resolved_inputs"]["query_key"] == "query"
        provenance = actions[0]["selection_factors"][
            "application_provenance"]
        assert provenance["surface_provenance"]["source_kind"] ==             "browser_journey"
        second = scheduler._derive_surface_follow_ups(state)
        assert second["added"] == 0
        assert len(state.plan["assets"][0]["actions"]) == 1
    finally:
        main.shutdown()
        third.shutdown()


def test_an_approved_browser_journey_runs_and_persists_safe_evidence(
        tmp_path: Path) -> None:
    from agent.browser_discovery import execute_authorized_browser_discovery
    main, third, counter, other = _fixture()
    try:
        seed = "http://127.0.0.1:%d/" % main.server_address[1]
        root = tmp_path / "prepared"
        root.mkdir()
        (root / "prepared_campaign.json").write_text(json.dumps({
            "schema_version": "bbh-campaign-preparation-v1",
            "campaign_id": "camp-browser-fixture",
            "program_id": "fixture",
            "capability_id": "controlled_browser_discovery",
            "hostname": "127.0.0.1",
            "target_url": seed,
            "target_inputs": {"target_path": "/",
                              "max_network_requests": "10"},
            "budget": {"max_total_requests": 10,
                       "per_operation_max_requests": 1},
        }), encoding="utf-8")
        (root / "issued_context.json").write_text(json.dumps({
            "campaign_id": "camp-issued-fixture",
            "auth_id": "lauth-browser-fixture",
            "target_url": seed,
            "expiration_epoch": 4102444800,
        }), encoding="utf-8")
        (root / "operator_execution_approval.json").write_text(
            json.dumps({"approval_reference": "APPROVE-BROWSER-FIXTURE"}),
            encoding="utf-8")
        result = execute_authorized_browser_discovery(
            root, current_epoch=1700000000)
        assert result["executed"], result
        assert result["requests_made"] >= 1
        assert result["application_surface"]["endpoint_count"] >= 1
        assert Path(result["browser_journey"]["record"]).is_file()
        persisted = " ".join(
            path.read_text(encoding="utf-8", errors="replace")
            for path in root.rglob("*.json"))
        assert "SECRET-SHOULD-NOT-PERSIST" not in persisted
        assert "alpha" not in persisted
        assert other.paths == []
    finally:
        main.shutdown()
        third.shutdown()
