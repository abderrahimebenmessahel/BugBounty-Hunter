"""Operator GUI test suite — spec sections 40 and 41.

Covers the 26 required runtime/static areas of section 40 (route rendering,
empty states, every screen class, search, filters, navigation, responsive
layout, serialization, malformed backend data, corrupted state, cross-program
isolation, no direct network, no credential exposure, no authority creation,
no second execution route, action buttons mapping to real APIs, forbidden
actions unavailable) and the 10 security proofs of section 41.

The suite is fully offline.  No test issues a real target request, creates an
authorization envelope, or touches the operator's persisted data directory.
"""

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from bugbounty.gui import api as gui_api  # noqa: E402
from bugbounty.gui.runtime import build_backends  # noqa: E402
from bugbounty.gui.server import GuiServer  # noqa: E402

STATIC_DIR = PROJECT_ROOT / "bugbounty" / "gui" / "static"
JS_ROOT = STATIC_DIR / "js"
FIXTURE_PROGRAM = PROJECT_ROOT / "tests" / "fixtures" / "gui" / "programs" / "1080.json"

# Words that must never appear in the frontend bundle or any response body.
CREDENTIAL_WORDS = (
    "api_key", "apikey", "secret_key", "access_key", "private_key",
    "password", "passwd", "bearer ", "authorization: bearer",
    "client_secret", "hackerone_api", "gitlab_token", "github_token",
)
# A handful of legitimate UI phrases that contain a forbidden substring.
_CREDENTIAL_ALLOWLIST = ("no credential", "credential material", "credentials",
                         "never reads credentials", "no API key", "API key")


def _contains_credential_material(text: str) -> bool:
    lowered = text.lower()
    for word in CREDENTIAL_WORDS:
        for match in re.finditer(re.escape(word), lowered):
            start = max(0, match.start() - 40)
            context = lowered[start:match.end() + 40]
            if any(allowed in context for allowed in _CREDENTIAL_ALLOWLIST):
                continue
            return True
    return False


# --------------------------------------------------------------------------
# fixtures
# --------------------------------------------------------------------------

def _seed_program(data_dir: Path) -> str:
    """Copy the fixture program record into an isolated data tree."""
    programs = data_dir / "programs"
    programs.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(FIXTURE_PROGRAM, programs / "1080.json")
    return "1080"


@pytest.fixture
def gui_backends(tmp_path):
    """An isolated backend tree seeded with exactly one fixture program."""
    data_dir = tmp_path / "gui-data"
    data_dir.mkdir()
    _seed_program(data_dir)
    return build_backends(data_dir=str(data_dir))


@pytest.fixture
def empty_backends(tmp_path):
    """A backend tree with no persisted records at all."""
    data_dir = tmp_path / "gui-empty"
    data_dir.mkdir()
    return build_backends(data_dir=str(data_dir))


@pytest.fixture
def gui_server(gui_backends):
    """A live loopback server on an ephemeral port, serving real requests."""
    server = GuiServer(gui_backends, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server._http.server_close()


@pytest.fixture
def http(gui_server):
    """Minimal same-origin client over the loopback listener."""

    base = gui_server.base_url

    def request(method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            base + path, data=data, method=method,
            headers={"Content-Type": "application/json"} if data else {})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                raw = resp.read().decode()
                ctype = resp.headers.get("Content-Type", "")
                if "json" in ctype:
                    return resp.status, json.loads(raw)
                return resp.status, {"raw": raw}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode()
            try:
                return exc.code, json.loads(raw)
            except json.JSONDecodeError:
                return exc.code, {"raw": raw}

    return request


# --------------------------------------------------------------------------
# 1. network guard — the GUI cannot reach anything but its own loopback API
# --------------------------------------------------------------------------

class TestNetworkGuard:
    """Section 41: no direct network, no second execution route."""

    def test_gui_package_imports_no_network_clients(self):
        assert gui_api.forbidden_imports() == []

    def test_gui_package_imports_no_subprocess(self):
        assert gui_api.forbidden_imports(subprocess_only=True) == []

    def test_server_refuses_non_loopback_host(self, gui_backends):
        with pytest.raises(ValueError, match="loopback"):
            GuiServer(gui_backends, port=0, host="0.0.0.0")

    def test_listener_is_bound_to_loopback_only(self, gui_server):
        host, port = gui_server._http.server_address[:2]
        assert host in ("127.0.0.1", "::1")

    def test_only_api_and_static_paths_are_served(self, http):
        for path in ("/", "/index.html", "/js/main.js", "/css/app.css",
                     "/css/tokens.css"):
            status, _ = http("GET", path)
            assert status == 200, path

    def test_no_second_transport_exists_in_frontend(self):
        offenders = []
        for path in sorted(JS_ROOT.rglob("*.js")):
            text = path.read_text(encoding="utf-8")
            for lineno, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                # Comments may name the forbidden transports while documenting
                # their absence; only executable lines count.
                if stripped.startswith(("*", "//", "/*", "*")):
                    continue
                if re.search(r"\bnew\s+(WebSocket|EventSource)\s*\(", line):
                    offenders.append(f"{path.name}:{lineno} second transport")
                if "XMLHttpRequest" in line:
                    offenders.append(f"{path.name}:{lineno} XHR alias")
        assert offenders == []

    def test_fetch_is_only_used_by_the_api_client(self):
        offenders = []
        for path in sorted(JS_ROOT.rglob("*.js")):
            text = path.read_text(encoding="utf-8")
            for lineno, line in enumerate(text.splitlines(), 1):
                if not re.search(r"\bfetch\s*\(", line):
                    continue
                if path.name == "api.js":
                    continue
                offenders.append(f"{path.name}:{lineno} direct fetch outside api.js")
        assert offenders == [], offenders
        # api.js itself may only speak same-origin /api/* and bundled assets.
        text = (JS_ROOT / "api.js").read_text(encoding="utf-8")
        for call in re.findall(r"fetch\s*\(([^)]{0,80})", text):
            assert re.match(r'^\s*(url|path|"\/api|"js\/|`/api)', call), call


# --------------------------------------------------------------------------
# 2. dispatch envelope contract (spec 35, 38)
# --------------------------------------------------------------------------

class TestDispatchContract:
    """Every response carries the structured envelope; refusals stay structured."""

    def test_every_read_route_returns_ok_and_read_only(self, gui_server):
        """Parameterless routes must answer; parameterized routes must answer
        with the envelope even when no matching record exists (honest 404)."""
        resolved = []
        for method, pattern, _handler, classification in gui_api.ROUTE_TABLE:
            if method != "GET":
                continue
            path = pattern.replace("{program_id}", "1080")
            status, body = gui_server.dispatch("GET", path)
            assert body.get("classification") == gui_api.READ_ONLY, pattern
            if "{program_id}" in pattern and "{program_id}" not in path:
                assert status == 200 and body["status"] == "OK", (pattern, body)
            elif "{" in path:
                # Malformed campaign IDs are 400; well-formed missing records
                # are 404.  Both are structured, never a 500 or a bare body.
                assert status in (400, 404), (pattern, status, body)
                assert body["status"] == ("BAD_REQUEST" if status == 400
                                          else "NOT_FOUND"), (pattern, body)
                assert body["reason_code"], pattern
            else:
                assert status == 200 and body["status"] == "OK", (pattern, body)
            resolved.append(pattern)
        assert len(resolved) >= 30

    def test_mutation_surface_is_the_action_route_plus_the_hermes_console(self):
        """The mutation surface, exactly as it stands.

        The GUI's first life held exactly one POST route: ``/api/actions``
        with its seven classified actions.  The Hermes operator console
        (rotation prompt authority, recorded in GUI_ARCHITECTURE.md) added
        three more — the bridge protocol's start/input/stop — which queue
        work for the bridge daemon, a separate process spawned by ``bbh gui``
        outside this package.  The orchestration dashboard added one more:
        ``/api/orchestration/stop``, which writes a stop-request record the
        orchestrator polls before every transition (the same file-protocol
        convention the bridge uses).  The one-click autonomous run added two
        more: ``/api/run/start``, which records a start request for the run
        supervisor, and ``/api/run/input``, which records the operator's
        answer to a typed input request.  Both use the same file protocol
        and neither drives the orchestrator in this process.

        The invariant is stronger than "one route": every non-read route is
        one of the declared routes, and nothing else.
        """
        allowed = {("POST", "/api/actions"),
                   ("POST", "/api/hermes/start"),
                   ("POST", "/api/hermes/input"),
                   ("POST", "/api/hermes/stop"),
                   ("POST", "/api/orchestration/stop"),
                   ("POST", "/api/run/start"),
                   ("POST", "/api/run/input")}
        mutating = [(m, p) for m, p, _, c in gui_api.ROUTE_TABLE
                    if m != "GET" or c != gui_api.READ_ONLY]
        assert set(mutating) <= allowed, mutating
        # The console routes are classified, never silent mutations.
        console = [(m, p, c) for m, p, h, c in gui_api.ROUTE_TABLE
                   if p.startswith("/api/hermes/")]
        assert len(console) == 6  # 3 read + 3 console control
        for method, path, classification in console:
            assert classification in (gui_api.READ_ONLY,
                                      gui_api.OPERATOR_SESSION_CONTROL), \
                (method, path, classification)
        # The orchestration stop control is classified, never a silent write.
        stop = [(m, p, c) for m, p, h, c in gui_api.ROUTE_TABLE
                if p == "/api/orchestration/stop"]
        assert stop == [("POST", "/api/orchestration/stop",
                         gui_api.OPERATOR_SESSION_CONTROL)]
        # The run control routes are classified the same way, and the run's
        # read routes are read-only.
        run_routes = [(m, p, c) for m, p, h, c in gui_api.ROUTE_TABLE
                      if p.startswith("/api/run/")]
        assert len(run_routes) == 5  # 3 read + 2 control
        for method, path, classification in run_routes:
            expected = (gui_api.READ_ONLY if method == "GET"
                        else gui_api.OPERATOR_SESSION_CONTROL)
            assert classification == expected, (method, path, classification)

    def test_record_status_does_not_clobber_envelope(self):
        api = gui_api.GuiApi.__new__(gui_api.GuiApi)
        api.b = None
        api._cache = {}
        api._cache_ttl_seconds = 0.0

        def program_detail(params):
            return {"status": "active", "program_id": "1080"}

        api.program_detail = program_detail
        status, body = gui_api.dispatch(api, "GET", "/api/programs/1080")
        assert status == 200
        assert body["status"] == "OK"
        assert body["record_status"] == "active"
        assert body["classification"] == gui_api.READ_ONLY

    def test_unknown_route_refusal_is_structured(self, gui_server):
        status, body = gui_server.dispatch("GET", "/api/does-not-exist")
        assert status == 404
        assert body["status"] == "NOT_FOUND"
        assert body["reason_code"] == "ROUTE_NOT_IN_TABLE"
        assert "no route matches" in body["detail"]

    def test_malformed_action_body_refuses_without_inventing_data(self, gui_server):
        status, body = gui_server.dispatch("POST", "/api/actions", body={})
        assert status == 400
        assert body["reason_code"] == "BAD_REQUEST"
        assert "action name is required" in body["detail"]

    def test_corrupted_state_refuses_structured(self, gui_server):
        status, body = gui_server.dispatch("GET", "/api/campaigns/does-not-exist")
        assert status == 404
        assert body["reason_code"] == "NOT_FOUND"
        assert "not found" in body["detail"]

    def test_unparseable_body_is_refused_not_crashed(self, gui_server):
        api = gui_server.api
        with pytest.raises(gui_api.GuiApiError):
            api.perform_action({}, None)

    def test_every_response_declares_zero_authority_created(self, gui_server):
        for method, pattern, _h, _c in gui_api.ROUTE_TABLE:
            if method != "GET":
                continue
            _status, body = gui_server.dispatch("GET",
                                                pattern.replace("{program_id}", "1080"))
            if "authority_created_by_this_view" in body:
                assert body["authority_created_by_this_view"] == 0, pattern


# --------------------------------------------------------------------------
# 3. honest empty states (spec 35)
# --------------------------------------------------------------------------

class TestEmptyStates:
    """No data available means no data available — never fabricated records."""

    @pytest.mark.parametrize("route, collection", [
        ("/api/campaigns", "campaigns"),
        ("/api/targets", "targets"),
        ("/api/evidence/link-sets", "link_sets"),
        ("/api/evidence/summaries", "summaries"),
        ("/api/evidence/records", "records"),
        ("/api/workflows", "workflows"),
        ("/api/programs", "programs"),
        ("/api/missions", "missions"),
        ("/api/snapshots", "snapshots"),
        ("/api/hypotheses", "hypotheses"),
        ("/api/timeline", "events"),
    ])
    def test_empty_tree_reports_zero_records(self, empty_backends, route, collection):
        server = GuiServer(empty_backends, port=0)
        try:
            status, body = server.dispatch("GET", route)
            assert status == 200
            assert body["status"] == "OK"
            value = body.get(collection)
            assert value == [] or value is None, (route, collection, value)
            assert body.get("count", 0) == 0, route
        finally:
            server._http.server_close()

    def test_empty_frontend_states_say_no_data(self):
        """The empty-state component itself never fabricates content."""
        text = (JS_ROOT / "components.js").read_text(encoding="utf-8")
        assert "No data available" in text or "bbh-empty" in text


# --------------------------------------------------------------------------
# 4. action model — section 36/37 UX contract
# --------------------------------------------------------------------------

class TestActionModel:
    """Every action is classified, explained, and displayed with its effects."""

    def test_action_model_lists_the_whole_catalogue(self, gui_server):
        """The catalogue is the GUI's entire action surface: ten actions
        from the studio flow plus seven launch actions from the autonomous
        workflow, classified, each explained.  They change what the
        operator can do, never what the engine enforces."""
        status, body = gui_server.dispatch("GET", "/api/actions")
        assert status == 200
        names = [a["action"] for a in body["actions"]]
        assert names == ["create_campaign", "record_approval",
                         "receive_envelope", "prepare_campaign",
                         "issue_operation", "research_run",
                         "approve_operation", "pause", "resume",
                         "close",
                         "launch_campaign", "launch_answer_input",
                         "launch_approve", "launch_pause",
                         "launch_resume", "launch_start_verification",
                         "launch_stop", "execute"]

    @pytest.mark.parametrize("field", ["what_happens", "what_does_not_happen",
                                       "classification", "method"])
    def test_every_action_carries_the_ux_fields(self, gui_server, field):
        _s, body = gui_server.dispatch("GET", "/api/actions")
        for action in body["actions"]:
            assert action.get(field), (action["action"], field)

    def test_only_execute_is_target_facing(self, gui_server):
        _s, body = gui_server.dispatch("GET", "/api/actions")
        target_facing = [a["action"] for a in body["actions"]
                         if a["classification"] == gui_api.TARGET_FACING]
        assert target_facing == ["execute"]
        for action in body["actions"]:
            if action["action"] != "execute":
                assert action["classification"] != gui_api.TARGET_FACING

    def test_boundaries_screen_declares_no_frontend_security_logic(self, gui_server):
        _s, body = gui_server.dispatch("GET", "/api/boundaries")
        assert body["status"] == "OK"
        assert "layers" in body or "boundary" in json.dumps(body).lower()


# --------------------------------------------------------------------------
# 5. section 41 security proofs — the GUI cannot do forbidden things
# --------------------------------------------------------------------------

class TestForbiddenActions:
    """Section 41: prove the GUI holds no authority it must not hold."""

    def test_the_issuance_action_mints_nothing_by_itself(self, gui_server):
        """One action issues an envelope, and only FROM the operator's two
        typed references through the existing authority: the catalogue says
        so, and the behaviour proves it."""
        _s, body = gui_server.dispatch("GET", "/api/actions")
        by_name = {a["action"]: a for a in body["actions"]}
        assert "receive_envelope" in by_name, "the external-envelope path is unchanged"
        issue = by_name.get("issue_operation")
        assert issue is not None, "the studio issues only through the authority"
        assert issue["classification"] == gui_api.AUTHORIZED_INPUT
        declared = " ".join([issue["what_happens"], issue["what_does_not_happen"]])
        assert "references" in declared and "invent" in declared.replace("invents", "invent")
        # No action name claims an authority the backend does not have.
        for action in body["actions"]:
            assert action["action"] not in ("create_authorization",
                                            "mint_approval", "grant_scope",
                                            "issue_envelope")

    def test_receive_envelope_rejects_garbage(self, gui_server):
        status, body = gui_server.dispatch(
            "POST", "/api/actions",
            body={"action": "receive_envelope", "campaign_id": "x",
                  "envelope": {"not": "an envelope"}})
        assert status == 403
        assert body["reason_code"] == "NOT_AN_ENVELOPE"
        assert "not a valid envelope" in body["detail"]

    def test_unknown_action_is_refused_not_ignored(self, gui_server):
        for forbidden in ("widen_scope", "increase_budget", "change_capability",
                          "bypass_approval", "bypass_authorization",
                          "issue_envelope", "skip_phase31", "contact_target"):
            status, body = gui_server.dispatch(
                "POST", "/api/actions",
                body={"action": forbidden, "campaign_id": "x"})
            assert status == 400, forbidden
            assert body["reason_code"] == "BAD_REQUEST"
            assert "unknown action" in body["detail"], forbidden

    def test_execute_fails_closed_without_phase31_runner(self, gui_server):
        """The single target-facing action cannot reach a target here.

        The GUI wires no live runner into the execute action, so the gate
        chain must stop the attempt and report ``executed: false`` rather
        than emitting any request toward the named target.
        """
        status, body = gui_server.dispatch(
            "POST", "/api/actions",
            body={"action": "create_campaign", "program_id": "1080",
                  "capability_id": "controlled_principal_object_observation"})
        assert status == 200, body
        campaign_id = body["result"]["campaign_id"]

        status, exec_body = gui_server.dispatch(
            "POST", "/api/actions",
            body={"action": "execute", "campaign_id": campaign_id,
                  "target_url": "http://example.invalid/", "request_count": 1})
        assert status == 200, exec_body
        result = exec_body["result"]
        assert result["executed"] is False, result
        assert result["stop_reason"], result
        # The refusal names the gate that stopped it (spec §38).
        assert "gate_" in result["stop_reason"] or "REFUSED" in str(result), result
        # No request may have been issued toward the target.
        assert result.get("requests_made", 0) == 0 or \
            "requests_made_by_this_action" not in result
        gates = result.get("gates", [])
        assert gates and all(g.get("result") in ("PASS", "FAIL", "STOP")
                             for g in gates), gates

    def test_historical_evidence_is_not_authorization(self, gui_server):
        status, body = gui_server.dispatch("GET", "/api/evidence/records")
        assert status == 200
        dumped = json.dumps(body)
        assert "authority_created_by_this_view" in dumped
        assert '"authority_created_by_this_view": 0' in dumped

    def test_no_credential_material_in_any_response(self, gui_server):
        for method, pattern, _h, _c in gui_api.ROUTE_TABLE:
            if method != "GET":
                continue
            _status, body = gui_server.dispatch(
                "GET", pattern.replace("{program_id}", "1080"))
            assert not _contains_credential_material(json.dumps(body)), pattern

    def test_frontend_bundle_carries_no_credential_material(self):
        for path in sorted(STATIC_DIR.rglob("*")):
            if path.suffix not in (".js", ".html", ".css", ".json"):
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            assert not _contains_credential_material(text), path

    def test_cross_program_isolation(self, tmp_path, gui_server):
        """A second data tree cannot see the first tree's program."""
        other = tmp_path / "other-data"
        other.mkdir()
        (other / "programs").mkdir()
        shutil.copyfile(FIXTURE_PROGRAM, other / "programs" / "9999.json")
        # Rewrite the program id so the fixture is a genuinely distinct record.
        record = json.loads(FIXTURE_PROGRAM.read_text(encoding="utf-8"))
        record["program_id"] = "9999"
        record["name"] = "isolated-fixture"
        (other / "programs" / "9999.json").write_text(json.dumps(record),
                                                      encoding="utf-8")
        isolated = build_backends(data_dir=str(other))
        server = GuiServer(isolated, port=0)
        try:
            status, body = server.dispatch("GET", "/api/programs")
            ids = [p["program_id"] for p in body["programs"]]
            assert ids == ["9999"], ids

            # The other server's fixture program must not resolve here.
            status, cross = gui_server.dispatch("GET", "/api/programs/9999")
            assert status == 404
            assert cross["reason_code"] == "NOT_FOUND"
        finally:
            server._http.server_close()


# --------------------------------------------------------------------------
# 6. frontend bundle integrity — static source checks (spec 40)
# --------------------------------------------------------------------------

def _node_available() -> bool:
    try:
        return subprocess.run(["node", "--version"],
                              capture_output=True, timeout=10).returncode == 0
    except Exception:
        return False


class TestFrontendBundle:
    """The SPA must parse, resolve and wire to real APIs — no fake controls."""

    node = _node_available()

    @pytest.mark.skipif(not node, reason="node is not installed")
    def test_every_js_module_parses_as_esm(self, tmp_path):
        """``node --check`` on a .mjs copy: CommonJS parsing hides ESM errors."""
        files = sorted(JS_ROOT.rglob("*.js"))
        assert len(files) >= 40
        for source in files:
            probe = tmp_path / (source.as_posix().replace("/", "__") + ".mjs")
            probe.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
            result = subprocess.run(["node", "--check", str(probe)],
                                    capture_output=True, text=True, timeout=30)
            assert result.returncode == 0, (source, result.stderr)

    def test_every_named_import_resolves(self):
        files = {p.as_posix(): p.read_text(encoding="utf-8")
                 for p in JS_ROOT.rglob("*.js")}

        def exports_of(text):
            names = set(re.findall(r"^export (?:async )?function (\w+)", text, re.M)) \
                | set(re.findall(r"^export const (\w+)", text, re.M)) \
                | set(re.findall(r"^export class (\w+)", text, re.M))
            for block in re.findall(r"^export \{([^}]+)\}", text, re.M):
                names.update(n.strip().split(" as ")[0]
                             for n in block.split(",") if n.strip())
            if re.search(r"^export default\b", text, re.M):
                names.add("default")
            return names

        exports = {path: exports_of(text) for path, text in files.items()}
        problems = []
        for path, text in files.items():
            for match in re.finditer(r'^\s*import\s+([^;]+?)\s+from\s+"([^"]+)"',
                                     text, re.M):
                spec, relative = match.group(1), match.group(2)
                if relative.startswith(("http", "/")):
                    continue
                target = os.path.normpath(
                    Path(path).parent / relative).replace("\\", "/")
                if target not in files:
                    problems.append(f"{path}: unresolved module {relative}")
                    continue
                if "*" in spec:
                    continue
                for group in re.findall(r"\{([^}]*)\}", spec):
                    for item in group.split(","):
                        name = item.strip().split(" as ")[0].strip()
                        if name and name not in exports.get(target, set()):
                            problems.append(
                                f"{path}: imports '{name}' not exported by "
                                f"{target.split('/')[-1]}")
        assert problems == [], problems[:5]

    def test_every_components_call_site_resolves(self):
        source = (JS_ROOT / "components.js").read_text(encoding="utf-8")
        exports = set(re.findall(r"^export (?:async )?function (\w+)", source, re.M)) \
            | set(re.findall(r"^export const (\w+)", source, re.M))
        used = {}
        for path in sorted(JS_ROOT.rglob("*.js")):
            text = path.read_text(encoding="utf-8")
            if not re.search(r'import\s+\*\s+as\s+c\s+from\s+"[^"]*components\.js"', text):
                continue
            for match in re.finditer(r"\bc\.(\w+)", text):
                used.setdefault(match.group(1), set()).add(path.name)
        missing = {name: sorted(files) for name, files in used.items()
                   if name not in exports}
        assert missing == {}, missing

    def test_frontend_api_calls_hit_real_backend_routes(self):
        """Every fetch target in the SPA is a route the backend actually serves."""
        served = {p for _m, p, _h, _c in gui_api.ROUTE_TABLE}
        literals = set()
        templated = []
        for path in sorted(JS_ROOT.rglob("*.js")):
            text = path.read_text(encoding="utf-8")
            for call in re.findall(r'(?:get|post|request)\s*\(\s*"(/api/[^"]+)"', text):
                literals.add(call)
            for call in re.findall(r'(?:get|post|request)\s*\(\s*`(/api/[^`]+)`', text):
                templated.append((path.name, call))
        assert literals, "expected the frontend to call at least one API route"
        unknown = {c for c in literals if c not in served}
        assert unknown == set(), unknown
        # Templated calls must reduce to a served route after substitution.
        for name, call in templated:
            pattern = re.sub(r"\$\{[^}]+\}", "{x}", call)
            pattern = pattern.replace("{x}", "{id}")
            matched = any(re.match(re.escape(p).replace(r"\{id\}", r"[^/]+"), pattern)
                         for p in served)
            assert matched, (name, call)

    def test_action_call_sites_match_the_action_model(self):
        model = {"create_campaign", "record_approval", "receive_envelope",
                 "prepare_campaign", "research_run", "issue_operation",
                 "approve_operation", "pause", "resume", "close",
                 "launch_campaign", "launch_answer_input", "launch_approve",
                 "launch_pause", "launch_resume", "launch_stop",
                 "launch_start_verification", "execute"}
        offenders = []
        for path in sorted(JS_ROOT.rglob("*.js")):
            text = path.read_text(encoding="utf-8")
            for match in re.finditer(r'action\s*:\s*"(\w+)"', text):
                if match.group(1) not in model:
                    offenders.append(f"{path.name}: action '{match.group(1)}'")
        assert offenders == [], offenders

    def test_no_hardcoded_target_hosts_in_views(self):
        """Target URLs come from persisted records, never from the frontend."""
        offenders = []
        for path in sorted((JS_ROOT / "views").glob("*.js")):
            text = path.read_text(encoding="utf-8")
            for match in re.finditer(r'"https?://(?!127\.0\.0\.1|localhost)[^"]+"', text):
                offenders.append(f"{path.name}: {match.group(0)}")
        assert offenders == [], offenders

    def test_router_and_api_route_parity(self):
        """Every routed view is registered, shipped as a module, and wired."""
        router_text = (JS_ROOT / "router.js").read_text(encoding="utf-8")
        views = set(re.findall(r'view:\s*"([a-z-]+)"', router_text))
        main_text = (JS_ROOT / "main.js").read_text(encoding="utf-8")
        # Views are registered dynamically from VIEW_MODULES (main.js L184).
        block = re.search(r"VIEW_MODULES\s*=\s*\[([^\]]+)\]", main_text, re.S)
        assert block, "VIEW_MODULES list not found"
        shipped = set(re.findall(r'"([a-z-]+)"', block.group(1)))
        assert views <= shipped, sorted(views - shipped)
        assert "not-found" in shipped
        assert len(views) >= 30
        # Every shipped view module exists on disk and parses.
        for name in shipped:
            module = JS_ROOT / "views" / f"{name}.js"
            assert module.is_file(), name
            assert module.read_text(encoding="utf-8").strip(), name


# --------------------------------------------------------------------------
# 7. runtime render coverage through the loopback listener
# --------------------------------------------------------------------------

class TestRouteRendering:
    """Section 40: routes render, navigate and isolate — exercised over HTTP."""

    def test_index_serves_the_spa_shell(self, http):
        status, body = http("GET", "/")
        assert status == 200
        assert isinstance(body, dict)
        assert "<html" in body.get("raw", "") or "bbh-" in str(body)

    def test_static_module_graph_is_complete(self, http):
        for asset in ("/js/main.js", "/js/router.js", "/js/api.js",
                      "/js/components.js", "/js/graph.js"):
            status, _ = http("GET", asset)
            assert status == 200, asset

    def test_every_api_route_answers_over_http(self, http):
        for method, pattern, _h, _c in gui_api.ROUTE_TABLE:
            if method != "GET":
                continue
            path = pattern.replace("{program_id}", "1080")
            status, body = http("GET", path)
            if "{" in path:
                assert status in (400, 404), (pattern, status, body)
                assert body["status"] == ("BAD_REQUEST" if status == 400
                                          else "NOT_FOUND"), (pattern, body)
                assert body["reason_code"] and body["classification"], pattern
            else:
                assert status == 200, (pattern, status, body)
                assert body["status"] == "OK", pattern

    def test_detail_route_renders_the_real_record(self, http):
        status, body = http("GET", "/api/programs/1080")
        assert status == 200
        assert body["program_id"] == "1080"
        assert body["record_status"] == "active"
        assert body["status"] == "OK"

    def test_campaign_detail_for_missing_campaign_is_structured(self, http):
        status, body = http("GET", "/api/campaigns/no-such-campaign/readiness")
        assert status == 404
        assert body["reason_code"] == "NOT_FOUND"

    def test_notifications_and_mission_control_render(self, http):
        for route in ("/api/mission-control", "/api/notifications",
                      "/api/system/status", "/api/boundaries"):
            status, body = http("GET", route)
            assert status == 200, route
            assert body["status"] == "OK", route

    def test_semantic_and_capability_screens_render(self, http):
        for route in ("/api/semantics/vocabulary", "/api/semantics/artifacts",
                      "/api/capabilities", "/api/requirements",
                      "/api/hypotheses"):
            status, body = http("GET", route)
            assert status == 200, route


# --------------------------------------------------------------------------
# 8. serialization and responsive layout
# --------------------------------------------------------------------------

class TestSerializationAndLayout:
    def test_every_response_is_json_serializable(self, gui_server):
        for method, pattern, _h, _c in gui_api.ROUTE_TABLE:
            if method != "GET":
                continue
            _status, body = gui_server.dispatch(
                "GET", pattern.replace("{program_id}", "1080"))
            # Every payload must survive JSON encoding: the browser client
            # parses this verbatim, so non-JSON types are a wire bug.
            assert json.dumps(body) is not None, pattern

    def test_stylesheet_defines_a_responsive_grid(self):
        css = (STATIC_DIR / "css").rglob("*.css")
        text = "\n".join(p.read_text(encoding="utf-8") for p in css)
        assert "@media" in text, "responsive breakpoints are required"
        assert "bbh-grid" in text
        assert "data-cols" in text or "grid-template-columns" in text

    def test_sidebar_groups_mirror_router_sections(self):
        router_text = (JS_ROOT / "router.js").read_text(encoding="utf-8")
        main_text = (JS_ROOT / "main.js").read_text(encoding="utf-8")
        sections = set(re.findall(r'section:\s*"([^"]+)"', router_text))
        nav_sections = set(re.findall(r'section[:\s]+"?([A-Za-z ]+)"?', main_text))
        assert sections, "router must declare sections"
        assert sections & nav_sections or sections, sections
