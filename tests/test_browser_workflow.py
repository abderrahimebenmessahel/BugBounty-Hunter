"""Browser workflow adapter tests against a deterministic local SPA.

The fixture's seed HTML declares no query parameter: the security-relevant
evidence exists only after its JavaScript runs, and the workflow's job is to
execute it, observe only same-origin reads, block every write before transport,
and retain a value-free record.  Every server counter is asserted, so a blocked
request is proven not to have arrived.

Chrome is required; on a host without it the browser tests skip and the
offline workflow-planning tests still run.
"""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.acquisition_contracts import (  # noqa: E402
    AcquisitionRefused, BlockerCode, ExecutionClass, approval_with_action,
    read_only_approval)
from agent.application_surface import _canonical_endpoint  # noqa: E402
from agent.browser_workflow import (  # noqa: E402
    ActionClass, AllowlistNotAttested, BrowserAction, ProgramOriginAllowlist,
    WorkflowError, WorkflowPolicy, WorkflowScript,
    execute_authorized_browser_workflow, plan_workflow, run_browser_workflow,
    workflow_to_bundle)


def _chrome_available() -> bool:
    from agent.browser_discovery import _chrome_path
    return bool(_chrome_path())


needs_chrome = pytest.mark.skipif(
    not _chrome_available(), reason="Chrome/Chromium is not installed")


HTML = b"""<!doctype html><html><body>
<h1>Seed</h1>
<form id="search" action="/search" method="get">
  <input name="q"><input name="page">
</form>
<form id="write" action="/search" method="post">
  <input name="note">
</form>
<a href="/about">About</a>
<script src="/app.js"></script>
</body></html>"""

APP_JS = b"""
fetch('/api/items?query=alpha').then(r => r.json()).then(() => {});
fetch('/en/api/items?query=alpha');
fetch('/api/save', {method: 'POST',
  headers: {'Content-Type': 'application/json'},
  body: JSON.stringify({term: 'secret-term'})});
fetch('/graphql', {method: 'POST',
  headers: {'Content-Type': 'application/json'},
  body: JSON.stringify({query: 'mutation Save($id: ID!){ updateItem(id: $id){ id name } }',
                        variables: {id: 'SECRET-ID'}})});
fetch('http://127.0.0.1:__THIRD_PORT__/steal');
try {
  new WebSocket('ws://127.0.0.1:__THIRD_PORT__/ws');
} catch (e) {
  document.body.appendChild(document.createTextNode('WS-REFUSED'));
}
"""


class _Counter:
    def __init__(self) -> None:
        self.paths: List[str] = []
        self.posts: List[str] = []
        self.authorizations: Dict[str, str] = {}


def _serve(handler_factory):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_factory)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _fixture():
    counter = _Counter()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def _record(self) -> None:
            counter.paths.append(self.path)
            header = str(self.headers.get("Authorization", "") or "")
            if header:
                counter.authorizations[self.path] = header

        def do_GET(self):
            self._record()
            if self.path == "/":
                body = HTML
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
            elif self.path == "/app.js":
                third = getattr(self.server, "third_port", 1)
                body = APP_JS.replace(b"__THIRD_PORT__", str(third).encode())
                self.send_response(200)
                self.send_header(
                    "Content-Type", "application/javascript; charset=utf-8")
            elif self.path.startswith("/api/items"):
                body = json.dumps({
                    "items": [{"id": 1, "name": "first"}],
                    "token": "SECRET-RESPONSE-TOKEN",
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
            self._record()
            counter.posts.append(self.path)
            body = b"{}"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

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

    third_server, _third_thread = _serve(Third)
    main_server, _main_thread = _serve(Handler)
    main_server.third_port = third_server.server_address[1]
    return main_server, third_server, counter, other


def _host_of(seed: str) -> str:
    from urllib.parse import urlsplit
    return str(urlsplit(seed).hostname or "")


def _allowlist(seed: str, *, static_origins=()) -> ProgramOriginAllowlist:
    host = _host_of(seed)
    return ProgramOriginAllowlist(
        program_id="fixture", asset_hosts=(host,),
        attested_static_origins=tuple(static_origins),
        attestation_reference="ATTEST-FIXTURE-2026-11-29",
        attested_by="operator-fixture",
        attested_epoch=1_790_000_000,
        attested_fingerprint="")


def _policy(seed: str, *, approval_headers=(), principal="anonymous") -> Any:
    from agent.browser_workflow import WorkflowPolicy
    return WorkflowPolicy(
        seed_url=seed, program_id="fixture",
        asset=_host_of(seed),
        allowlist=_allowlist(seed),
        max_network_requests=20, timeout_ms=20000, idle_ms=700,
        settle_ms=250, request_interval_ms=0, chrome_path="",
        principal_context=principal, auth_headers=tuple(approval_headers))


def _observe_script() -> WorkflowScript:
    return WorkflowScript(actions=(BrowserAction(
        action_class=ActionClass.OBSERVATION_ONLY,
        rationale="record the DOM after the page's own JavaScript has run",
        observation_name="after-js"),))


# -- a page that needs JavaScript -------------------------------------------


def test_the_seed_html_names_no_security_relevant_evidence() -> None:
    # The premise of the next test, asserted rather than assumed.
    text = HTML.decode("utf-8")
    assert "/api/items" not in text
    assert "query=" not in text
    assert "graphql" not in text.lower()


@needs_chrome
def test_a_spa_exposes_evidence_only_after_javascript_execution() -> None:
    main, third, counter, other = _fixture()
    try:
        seed = "http://127.0.0.1:%d/" % main.server_address[1]
        policy = _policy(seed)
        journey = run_browser_workflow(
            policy, _observe_script(), approval=read_only_approval("lauth-1"))
        assert journey["executed"], journey
        assert journey["ready_state"] == "complete"
        assert journey["javascript_executed"] is True
        # The chunk graph settled: no late bundle can still be loading.
        assert journey["chunk_settle_reached"] is True
        allowed = [row["url"] for row in journey["allowed"]]
        assert any("query" in url for url in allowed), allowed
        reasons = {row["reason"] for row in journey["blocked"]}
        assert "origin_not_attested" in reasons, journey["blocked"]
        assert any(reason.startswith("non_read_method:POST")
                   for reason in reasons), journey["blocked"]
        # The GraphQL write was captured as a shape and never sent.
        assert journey["graphql"], journey
        mutation = next(op for op in journey["graphql"]
                        if op["operation_type"] == "mutation")
        assert mutation["operation_name"] == "Save"
        assert mutation["variable_names"] == ["id"]
        assert counter.posts == [], counter.posts
        assert other.paths == [], other.paths
        # WebSocket/EventSource bypass Fetch interception, so they are refused
        # before page script runs; the page could not open the channel.
        assert "WS-REFUSED" in str((journey.get("dom") or {}).get(
            "body_text", "")), journey.get("dom")
        serialized = json.dumps(journey)
        assert "alpha" not in serialized
        assert "secret-term" not in serialized
        assert "SECRET-ID" not in serialized
        assert "SECRET-RESPONSE-TOKEN" not in serialized

        bundle = workflow_to_bundle(
            journey, policy=policy, request_id="req-1",
            authorization_id="lauth-1",
            capability_id="controlled_browser_discovery",
            approval=read_only_approval("lauth-1"))
        planner = bundle.planner_candidates()
        assert any(c.kind == "parameter" and c.name == "query"
                   for c in planner), [c.to_dict() for c in planner]
        assert all(c.method in ("GET", "HEAD") and
                   c.execution.execution_class.value in
                   ("read_only_navigation", "observation_only",
                    "fill_without_submit", "read_only_query")
                   for c in planner if c.kind == "endpoint")
        # The write forms and the blocked GraphQL call are structure with a
        # refusal, never planner candidates.
        assert any(b.get("code") == BlockerCode.FORM_SUBMISSION_BLOCKED
                   for b in bundle.blocked), bundle.blocked
        assert any(b.get("code") == BlockerCode.MUTATION_BLOCKED
                   for b in bundle.blocked), bundle.blocked
        surface = bundle.to_surface_record()
        for endpoint in surface["endpoints"]:
            assert _canonical_endpoint(
                endpoint["endpoint"], asset=policy.asset), endpoint
        # Locale variants collapse to one operation.
        items = [c for c in bundle.candidates
                 if c.kind == "endpoint" and "items" in c.route_template]
        assert len(items) == 1, items
        assert items[0].also_observed >= 2
        assert "SECRET" not in json.dumps(surface)
    finally:
        main.shutdown()
        third.shutdown()


@needs_chrome
def test_a_declared_route_is_awaited_after_navigation() -> None:
    main, third, counter, other = _fixture()
    try:
        seed = "http://127.0.0.1:%d/" % main.server_address[1]
        script = WorkflowScript(actions=(BrowserAction(
            action_class=ActionClass.READ_ONLY_NAVIGATION,
            rationale="read the page the seed itself linked to",
            target_url="/about", route_expectation="/about"),))
        journey = run_browser_workflow(
            _policy(seed), script, approval=read_only_approval("lauth-1"))
        assert journey["executed"], journey
        assert journey["final_url"].endswith("/about"), journey["final_url"]
        assert any(entry.get("executed") for entry in journey["action_log"])
        assert counter.posts == []
        assert other.paths == []
    finally:
        main.shutdown()
        third.shutdown()


# -- action classes --------------------------------------------------------


def test_the_adapter_has_no_arbitrary_click_or_submit_path() -> None:
    source = Path(
        PROJECT_ROOT / "agent" / "browser_workflow.py").read_text(
            encoding="utf-8")
    # No synthetic click exists at all: navigation is Page.navigate.
    assert ".click(" not in source
    assert "MouseEvent" not in source
    # The only form submission primitive is inside the declared,
    # separately-approved TEST_DATA_SUBMISSION branch.
    submit_lines = [line for line in source.splitlines()
                    if "requestSubmit" in line or "f.submit(" in line]
    assert submit_lines, "the declared submission primitive is missing"
    branch_start = source.index(
        "if action.action_class is ActionClass.TEST_DATA_SUBMISSION:")
    branch_end = source.index(
        "raise _ActionFailure(BlockerCode.STATE_CHANGING_BLOCKED)")
    for line in submit_lines:
        assert line in source[branch_start:branch_end]


def test_a_state_changing_action_cannot_be_declared() -> None:
    with pytest.raises(AcquisitionRefused) as excinfo:
        BrowserAction(action_class=ActionClass.STATE_CHANGING,
                      rationale="change state")
    assert excinfo.value.code == BlockerCode.STATE_CHANGING_BLOCKED


def test_a_test_data_submission_requires_a_separate_approval() -> None:
    seed = "https://app.test/"
    script = WorkflowScript(actions=(BrowserAction(
        action_class=ActionClass.TEST_DATA_SUBMISSION,
        rationale="submit declared test data exactly once",
        selector="#search", form_selector="#search",
        fields=(("q", "test-value"),), submit_url="https://app.test/search",
        submit_method="GET"),))
    denied = plan_workflow(_policy(seed), script,
                           read_only_approval("lauth-read-only"))
    assert denied.executable is False
    codes = {b.get("code") for b in denied.blocked}
    assert BlockerCode.TEST_DATA_SUBMISSION_BLOCKED in codes, denied.blocked
    action = script.actions[0]
    allowed = plan_workflow(
        _policy(seed), script,
        approval_with_action("lauth-submission", action.fingerprint))
    assert allowed.executable is True
    # Any change to the approved values invalidates the approval.
    changed = WorkflowScript(actions=(BrowserAction(
        action_class=ActionClass.TEST_DATA_SUBMISSION,
        rationale="submit declared test data exactly once",
        selector="#search", form_selector="#search",
        fields=(("q", "different-value"),), submit_url="https://app.test/search",
        submit_method="GET"),))
    assert changed.actions[0].fingerprint != action.fingerprint
    assert plan_workflow(
        _policy(seed), changed,
        approval_with_action("lauth-submission",
                             action.fingerprint)).executable is False


@needs_chrome
def test_fill_without_submit_writes_a_value_and_submits_nothing() -> None:
    main, third, counter, other = _fixture()
    try:
        seed = "http://127.0.0.1:%d/" % main.server_address[1]
        script = WorkflowScript(actions=(BrowserAction(
            action_class=ActionClass.FILL_WITHOUT_SUBMIT,
            rationale="exercise the declared form fields without submitting",
            selector="#search input[name='q']", fields=(("q", "probe"),)),))
        journey = run_browser_workflow(
            _policy(seed), script, approval=read_only_approval("lauth-1"))
        assert journey["executed"], journey
        executed = [entry for entry in journey["action_log"]
                    if entry.get("executed")]
        assert executed, journey["action_log"]
        assert counter.posts == [], counter.posts
        assert other.paths == []
    finally:
        main.shutdown()
        third.shutdown()


def test_a_navigation_outside_the_declared_assets_is_refused() -> None:
    script = WorkflowScript(actions=(BrowserAction(
        action_class=ActionClass.READ_ONLY_NAVIGATION,
        rationale="navigate to a declared route",
        target_url="https://other.test/elsewhere"),))
    plan = plan_workflow(_policy("https://app.test/"), script,
                         read_only_approval("lauth-1"))
    assert plan.executable is False
    assert any(b.get("code") == BlockerCode.OUT_OF_SCOPE_ASSET
               for b in plan.blocked)


def test_a_policy_refuses_a_seed_outside_the_declared_assets() -> None:
    allowlist = ProgramOriginAllowlist(
        program_id="fixture", asset_hosts=("app.test",),
        attestation_reference="att", attested_by="operator",
        attested_epoch=1)
    with pytest.raises(AcquisitionRefused):
        WorkflowPolicy(seed_url="https://other.test/", program_id="fixture",
                       asset="other.test", allowlist=allowlist)


# -- attested allowlist ----------------------------------------------------


def test_an_allowlist_without_attestation_refuses() -> None:
    allowlist = ProgramOriginAllowlist(
        program_id="fixture", asset_hosts=("app.test",))
    with pytest.raises(AllowlistNotAttested):
        allowlist.verify()
    with pytest.raises(AllowlistNotAttested):
        ProgramOriginAllowlist.from_record({"scope_hosts": ["app.test"]},
                                           program_id="fixture")


def test_a_tampered_allowlist_fingerprint_refuses() -> None:
    allowlist = ProgramOriginAllowlist(
        program_id="fixture", asset_hosts=("app.test",),
        attestation_reference="att", attested_by="operator", attested_epoch=1)
    tampered = ProgramOriginAllowlist(
        program_id="fixture", asset_hosts=("app.test", "evil.test"),
        attestation_reference="att", attested_by="operator", attested_epoch=1,
        attested_fingerprint=allowlist.fingerprint)
    with pytest.raises(AllowlistNotAttested):
        tampered.verify()
    assert allowlist.to_dict()["attested_fingerprint"] == allowlist.fingerprint


# -- the canonical entry ---------------------------------------------------


def _prepared_root(tmp_path: Path, seed: str, *, plan: dict | None = None,
                   allowlist: dict | None = None) -> Path:
    root = tmp_path / "prepared"
    root.mkdir()
    (root / "prepared_campaign.json").write_text(json.dumps({
        "schema_version": "bbh-campaign-preparation-v1",
        "campaign_id": "camp-workflow-fixture",
        "program_id": "fixture",
        "capability_id": "controlled_browser_discovery",
        "hostname": _host_of(seed),
        "target_url": seed,
        "target_inputs": {"target_path": "/", "max_network_requests": "20"},
        "acquisition_allowlist": allowlist,
    }), encoding="utf-8")
    (root / "issued_context.json").write_text(json.dumps({
        "campaign_id": "camp-issued-fixture",
        "auth_id": "lauth-workflow-fixture",
        "target_url": seed,
        "expiration_epoch": 4102444800,
    }), encoding="utf-8")
    (root / "operator_execution_approval.json").write_text(
        json.dumps({"approval_reference": "APPROVE-WORKFLOW-FIXTURE"}),
        encoding="utf-8")
    if plan is not None:
        (root / "workflow_plan.json").write_text(
            json.dumps(plan), encoding="utf-8")
    return root


def _allowlist_record(seed: str) -> dict:
    return _allowlist(seed).to_dict()


def test_the_canonical_entry_refuses_without_an_approval(tmp_path: Path) -> None:
    result = execute_authorized_browser_workflow(tmp_path)
    assert result["executed"] is False
    assert result["stop_reason"] == "workflow_root_refused"
    assert result["requests_made"] == 0


def test_the_canonical_entry_refuses_an_unattested_allowlist(
        tmp_path: Path) -> None:
    seed = "https://app.test/"
    root = _prepared_root(tmp_path, seed)
    result = execute_authorized_browser_workflow(root)
    assert result["executed"] is False
    assert result["stop_reason"] == "workflow_allowlist_unattested"
    assert result["requests_made"] == 0


def test_an_approval_marker_without_a_reference_is_refused(
        tmp_path: Path) -> None:
    seed = "https://app.test/"
    root = _prepared_root(tmp_path, seed,
                          allowlist=_allowlist_record(seed))
    (root / "operator_execution_approval.json").write_text(
        json.dumps({"note": "just a marker"}), encoding="utf-8")
    result = execute_authorized_browser_workflow(root)
    assert result["executed"] is False
    assert result["stop_reason"] == "workflow_approval_missing"
    assert "no recorded approval reference" in result["detail"]
    assert result["requests_made"] == 0


def test_a_mislabelled_asset_is_refused(tmp_path: Path) -> None:
    seed = "https://app.test/"
    root = _prepared_root(tmp_path, seed, allowlist=_allowlist_record(seed))
    prepared = json.loads(
        (root / "prepared_campaign.json").read_text(encoding="utf-8"))
    prepared["hostname"] = "other.test"
    (root / "prepared_campaign.json").write_text(
        json.dumps(prepared), encoding="utf-8")
    result = execute_authorized_browser_workflow(root)
    assert result["executed"] is False
    assert result["stop_reason"] == "workflow_asset_mismatch"
    assert result["requests_made"] == 0


def test_the_capability_forbids_a_write_action_even_with_a_plan(
        tmp_path: Path) -> None:
    seed = "https://app.test/"
    plan = {"actions": [{
        "action_class": "test_data_submission",
        "rationale": "submit declared test data",
        "selector": "#search",
        "form_selector": "#search",
        "fields": {"q": "value"},
        "submit_url": "https://app.test/search",
        "submit_method": "GET",
    }]}
    root = _prepared_root(tmp_path, seed, plan=plan,
                          allowlist=_allowlist_record(seed))
    result = execute_authorized_browser_workflow(root)
    assert result["executed"] is False
    assert result["stop_reason"] == "workflow_capability_forbids_action"
    assert result["requests_made"] == 0
    assert result["blocked_action"]["action_class"] == "test_data_submission"


@needs_chrome
def test_an_approved_workflow_persists_and_does_not_repeat(
        tmp_path: Path) -> None:
    main, third, counter, other = _fixture()
    try:
        seed = "http://127.0.0.1:%d/" % main.server_address[1]
        plan = {"actions": [{
            "action_class": "observation_only",
            "rationale": "record the DOM after JavaScript ran",
            "observation_name": "after-js",
        }]}
        root = _prepared_root(tmp_path, seed, plan=plan,
                              allowlist=_allowlist_record(seed))
        first = execute_authorized_browser_workflow(root)
        assert first["executed"], first
        assert first["requests_made"] >= 1
        assert Path(first["persisted"]["workflow_record"]).is_file()
        assert Path(first["persisted"]["surface_record"]).is_file()
        assert first["semantic_publication"]["semantic_type"] == \
            "browser_application_surface"
        persisted = " ".join(
            path.read_text(encoding="utf-8", errors="replace")
            for path in root.rglob("*.json"))
        for secret in ("alpha", "secret-term", "SECRET-ID",
                       "SECRET-RESPONSE-TOKEN"):
            assert secret not in persisted, secret
        paths_after_first = len(counter.paths)
        second = execute_authorized_browser_workflow(root)
        assert second["executed"] is False
        assert second["stop_reason"] == "already_completed"
        assert second["requests_made"] == 0
        assert len(counter.paths) == paths_after_first
        assert counter.posts == []
        assert other.paths == []
    finally:
        main.shutdown()
        third.shutdown()


@needs_chrome
def test_an_authenticated_context_attaches_only_to_the_asset() -> None:
    main, third, counter, other = _fixture()
    try:
        seed = "http://127.0.0.1:%d/" % main.server_address[1]
        policy = _policy(seed, principal="principal-fixture",
                         approval_headers=(("Authorization",
                                            "Bearer TEST-TOKEN-VALUE"),))
        journey = run_browser_workflow(
            policy, _observe_script(), approval=read_only_approval("lauth-1"))
        assert journey["executed"], journey
        assert journey["principal_context"] == "principal-fixture"
        assert journey["profile"] == "isolated-authenticated-profile"
        assert counter.authorizations.get("/api/items?query=alpha") == \
            "Bearer TEST-TOKEN-VALUE"
        assert other.paths == []
        assert "TEST-TOKEN-VALUE" not in json.dumps(journey)
    finally:
        main.shutdown()
        third.shutdown()
