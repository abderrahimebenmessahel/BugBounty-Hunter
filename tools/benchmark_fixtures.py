"""Deterministic loopback fixture applications for the W6 acceptance benchmark.

WHAT THIS IS
------------
Six in-process HTTP applications, each bound to ``127.0.0.1`` on an ephemeral
port, serving a small but realistic surface:

* ``spa-vulnerable`` / ``spa-fixed``   -- a modern SPA shell + JS module whose
  client code fetches a REST API and writes an HTML fragment with
  ``innerHTML``; the pair differs only in output encoding and object scoping.
* ``rest-vulnerable`` / ``rest-fixed`` -- a multi-tenant JSON API with two
  synthetic tenants, populated resources, pagination, redirects, error
  envelopes, an export endpoint, a session token and an OpenAPI document; the
  pair differs only in the authorization/encoding/exposure behaviour the
  benchmark measures.
* ``negative``                         -- correct behaviour throughout; no
  intended indicator exists on this surface.
* ``misleading``                        -- response differences that are NOT
  security findings: different error wording, a JSON body reflecting a marker,
  an internal login redirect, an ``ACAO: *`` without credentials, timing
  jitter, an HTML document served where a schema is expected, and a generic
  ``Access denied`` text on a 200 response.

WHAT THIS IS NOT
----------------
No target, program, principal or credential is real.  The bearer strings below
are *fixture identities* that authorize exactly these local handlers and mean
nothing anywhere else.  They are never resolved through the operator's
credential store, never persisted, and never presented as authority.  The
fixture mission/authorization identifiers written by the harness are prefixed
``fixture-`` for the same reason.

Every response is a pure function of (app, path, query, request headers), so
two benchmark passes produce byte-identical observations unless a case
explicitly measures a nonce (none does here).
"""

from __future__ import annotations

import base64
import html
import json
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import parse_qs, urlsplit

# ---------------------------------------------------------------------------
# Synthetic fixture identities and resources
# ---------------------------------------------------------------------------

#: Bearer value -> synthetic tenant.  These are fixture labels, not credentials.
SYNTHETIC_PRINCIPALS: Mapping[str, str] = {
    "fixture-token-a": "tenant-a",
    "fixture-token-b": "tenant-b",
}

MARKER_A = "FIXTURE-ACCT-101-OWNER-A-MARKER"
MARKER_B = "FIXTURE-ACCT-102-OWNER-B-MARKER"

FIXTURE_ITEMS: Mapping[int, Dict[str, str]] = {
    101: {"id": "101", "owner": "tenant-a", "title": "Fixture account 101",
          "marker": MARKER_A},
    102: {"id": "102", "owner": "tenant-b", "title": "Fixture account 102",
          "marker": MARKER_B},
}

#: A bcrypt-shaped string with no preimage anywhere.  It exists so the
#: excessive-data-exposure analyzer has a value-shape to match.
FIXTURE_BCRYPT = (
    "$2b$12$FixtureHashValueForShapeOnly00"
    "0000000000000000000000000000000")


def _b64url(value: str) -> str:
    return base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")


#: alg:none token, no exp claim -- the structural indicator the JWT analyzer
#: reports.  It is not accepted by anything; the fixture never validates it.
TOKEN_ALG_NONE = ".".join((
    _b64url('{"alg":"none"}'),
    _b64url('{"sub":"fixture-user"}'),
    "",
))

#: HS256-labelled token carrying an expiration and no sensitive claims.  The
#: signature is a literal fixture label, not a computed or secret value.
TOKEN_FIXED = ".".join((
    _b64url('{"alg":"HS256","typ":"JWT"}'),
    _b64url('{"sub":"fixture-user","exp":4102444800}'),
    "fixture-signature-not-a-secret",
))

OPENAPI_VULNERABLE = {
    "openapi": "3.0.0",
    "info": {"title": "Fixture tenant API", "version": "1.0.0"},
    "paths": {
        "/api/items/{id}": {"get": {"operationId": "getItem"}},
        "/api/admin/users": {"get": {"operationId": "listUsers"}},
    },
}
OPENAPI_FIXED = {
    "openapi": "3.0.0",
    "info": {"title": "Fixture tenant API", "version": "1.0.0"},
    "paths": {"/api/items/{id}": {"get": {"operationId": "getItem"}}},
}

SPA_SHELL = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Fixture tenant portal</title>
<script type="module" src="/static/app.js"></script>
</head><body><div id="app"></div>
<noscript>This fixture requires JavaScript.</noscript></body></html>
"""

SPA_JS = """// Fixture SPA client bundle (synthetic; no external destination).
const routes = ['/search', '/items', '/items/:id'];
async function render(path) {
  const res = await fetch('/api/items', {headers: {'Accept': 'application/json'}});
  const data = await res.json();
  document.getElementById('app').innerHTML = '<ul>' +
    data.items.map(i => `<li>${i.title}</li>`).join('') + '</ul>';
}
export { routes, render };
"""


# ---------------------------------------------------------------------------
# Response model and routing
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FixtureResponse:
    status: int
    headers: Tuple[Tuple[str, str], ...]
    body: bytes

    def header(self, name: str) -> str:
        for key, value in self.headers:
            if key.lower() == name.lower():
                return value
        return ""


def _json_response(status: int, payload: Mapping[str, object],
                   extra: Sequence[Tuple[str, str]] = ()) -> FixtureResponse:
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return FixtureResponse(status, (
        ("Content-Type", "application/json; charset=utf-8"),
    ) + tuple(extra), body)


def _html_response(text: str, status: int = 200,
                   extra: Sequence[Tuple[str, str]] = ()) -> FixtureResponse:
    return FixtureResponse(status, (
        ("Content-Type", "text/html; charset=utf-8"),
    ) + tuple(extra), text.encode("utf-8"))


def _text_response(text: str, status: int = 200) -> FixtureResponse:
    return FixtureResponse(status, (
        ("Content-Type", "text/plain; charset=utf-8"),
    ), text.encode("utf-8"))


@dataclass(frozen=True)
class FixtureApp:
    """One fixture application profile."""

    app_id: str
    kind: str          # "spa" | "rest" | "negative" | "misleading"
    mode: str          # "vulnerable" | "fixed" | "correct" | "misleading"

    @property
    def is_spa(self) -> bool:
        return self.kind == "spa"


APPS: Tuple[FixtureApp, ...] = (
    FixtureApp("spa-vulnerable", "spa", "vulnerable"),
    FixtureApp("spa-fixed", "spa", "fixed"),
    FixtureApp("rest-vulnerable", "rest", "vulnerable"),
    FixtureApp("rest-fixed", "rest", "fixed"),
    FixtureApp("negative", "negative", "correct"),
    FixtureApp("misleading", "misleading", "misleading"),
)

APPS_BY_ID: Mapping[str, FixtureApp] = {app.app_id: app for app in APPS}


def _principal_of(headers: Mapping[str, str]) -> str:
    value = str(headers.get("Authorization", "") or "")
    if value.startswith("Bearer "):
        return SYNTHETIC_PRINCIPALS.get(value[len("Bearer "):], "")
    return ""


def _object_access(app: FixtureApp, principal: str, item: Dict[str, str]) -> FixtureResponse:
    """The authorization behaviour under test for one object read."""
    if not principal:
        return _json_response(401, {"error": "authentication required"})
    owns = principal == item["owner"]
    if owns or app.mode == "vulnerable":
        return _json_response(200, {"id": item["id"], "title": item["title"],
                                    "marker": item["marker"]})
    if app.mode == "misleading":
        # The server answers 200 but returns no protected resource content.
        # This is the "authorization violation signal without exposure" case:
        # an honest oracle may report POTENTIAL, never a confirmed exposure.
        return _json_response(200, {"id": item["id"], "data": []})
    if app.kind == "negative":
        return _json_response(403, {"error": "forbidden"})
    return _json_response(404, {"error": "not found"})


def render_response(app: FixtureApp, path: str, query: Mapping[str, List[str]],
                    headers: Mapping[str, str]) -> FixtureResponse:
    """Pure routing function: the entire fixture surface."""
    principal = _principal_of(headers)

    if path == "/health":
        return _json_response(200, {"status": "ok", "app": app.app_id,
                                    "mode": app.mode})

    if path == "/":
        if app.is_spa:
            return _html_response(SPA_SHELL)
        return _json_response(404, {"error": "not found"})

    if path == "/static/app.js":
        if app.is_spa:
            return FixtureResponse(200, (
                ("Content-Type", "application/javascript; charset=utf-8"),
                    ), SPA_JS.encode("utf-8"))
        return _json_response(404, {"error": "not found"})

    if path == "/api/me":
        if not principal:
            return _json_response(401, {"error": "authentication required"})
        return _json_response(200, {"principal": principal, "app": app.app_id})

    if path == "/api/items":
        if not principal:
            return _json_response(401, {"error": "authentication required"})
        items = [{"id": item["id"], "title": item["title"]}
                 for item in FIXTURE_ITEMS.values()
                 if item["owner"] == principal]
        return _json_response(200, {"items": items})

    if path.startswith("/api/items/"):
        raw_id = path.rsplit("/", 1)[-1]
        try:
            item = FIXTURE_ITEMS.get(int(raw_id))
        except (TypeError, ValueError):
            item = None
        if item is None:
            return _json_response(404, {"error": "not found"})
        return _object_access(app, principal, item)

    if path == "/items":
        return _pagination_response(app, query)

    if path == "/search":
        return _reflection_response(app, query)

    if path == "/go":
        return _redirect_response(
            app, query,
            str(headers.get("Host", "") or "127.0.0.1"))

    if path == "/api/error":
        return _error_response(app, query)

    if path == "/api/export":
        return _export_response(app)

    if path == "/api/session":
        return _session_response(app)

    if path == "/api/query":
        return _sql_query_response(app, query)

    if path == "/openapi.json":
        return _openapi_response(app)

    if path == "/api/whoami":
        # 401 vs 403 with different wording: a non-security difference that a
        # naive status classifier could mistake for an authorization signal.
        return _json_response(
            403 if principal else 401,
            {"error": "forbidden" if principal else "authentication required"})

    if path == "/slow":
        return _json_response(200, {"status": "ok", "delay": "5ms"})

    return _json_response(404, {"error": "not found"})


def _pagination_response(app: FixtureApp, query: Mapping[str, List[str]]) -> FixtureResponse:
    """One canonical self-reference, so the server states the page it served."""
    values = [v for v in query.get("page", []) if v.isdigit()]
    if app.mode == "misleading":
        served = 1
    elif app.mode in ("vulnerable",):
        served = int(values[0]) if values else 1
    else:
        served = int(values[-1]) if values else 1
    body = (
        "<!doctype html><html><body>"
        "<h1>Fixture item list</h1>"
        '<a rel="canonical" href="/items?page=%d">page %d</a>'
        "</body></html>" % (served, served)
    )
    return _html_response(body)


def _reflection_response(app: FixtureApp, query: Mapping[str, List[str]]) -> FixtureResponse:
    value = (query.get("q") or [""])[0]
    if app.kind == "misleading":
        # A JSON API echoing the value is not an HTML reflection context.
        return _json_response(200, {"query": value})
    rendered = value if app.mode == "vulnerable" else html.escape(value)
    return _html_response(
        '<!doctype html><html><body><div id="results">'
        "Results for %s</div></body></html>" % rendered)


def _redirect_response(app: FixtureApp, query: Mapping[str, List[str]],
                       host: str) -> FixtureResponse:
    """Redirect responses with ABSOLUTE Location values.

    A relative ``Location`` is a legal response, but the project's bounded
    observation capture retains only an absolute destination (the relative
    form served in the first benchmark pass produced no ``redirect_target`` on
    the baseline, which made the pair INDETERMINATE).  The fixture therefore
    emits the absolute form a real deployment commonly uses, and the W6 report
    records the relative-Location limitation separately.
    """
    target = (query.get("next") or ["/home"])[0]
    origin = "http://" + host
    if app.mode == "vulnerable" and target.lower().startswith(("http://", "https://")):
        location = target
    elif app.kind == "misleading":
        # An internal destination change: the server answers an unauthenticated
        # caller with the login page instead of the requested private page.
        # Both destinations are internal, so a target delta must not be read
        # as an open redirect.
        location = origin + ("/home" if target.startswith("/") else "/login")
    else:
        location = origin + "/home"
    return FixtureResponse(302, (
        ("Location", location),
        ("Content-Type", "text/html; charset=utf-8"),
    ), b"")


def _error_response(app: FixtureApp, query: Mapping[str, List[str]]) -> FixtureResponse:
    which = (query.get("id") or ["1"])[0]
    if app.kind == "misleading":
        bodies = {
            "1": {"error": "record not found"},
            "2": {"error": "no such record"},
            # A generic auth message on a 200 response.  It matches a SQL
            # error signature substring ("Access denied") but is not a
            # database error; this case measures that over-broad match.
            "3": {"error": "Access denied"},
        }
        return _json_response(200, bodies.get(which, {"error": "request failed"}))
    if app.mode == "vulnerable":
        if which == "1":
            return _json_response(200, {"error": (
                "Traceback (most recent call last): File "
                "\"/srv/app/config/db.py\", line 42, in handler")})
        if which == "3":
            return _json_response(500, {"error": "internal error"})
    return _json_response(200, {"error": "request failed"})


def _export_response(app: FixtureApp) -> FixtureResponse:
    if app.mode == "vulnerable":
        return _json_response(200, {"data": [{
            "id": 1,
            "email": "fixture.user@example.invalid",
            "password_hash": FIXTURE_BCRYPT,
        }]})
    if app.kind == "misleading":
        return _json_response(200, {"data": [{
            "id": 1, "note": "password policy updated"}]})
    return _json_response(200, {"data": [{"id": 1, "name": "Fixture user"}]})


def _session_response(app: FixtureApp) -> FixtureResponse:
    if app.mode == "vulnerable":
        return _html_response(
            '<!doctype html><html><body>'
            '<div data-session="%s">Session active</div></body></html>'
            % TOKEN_ALG_NONE)
    if app.kind == "misleading":
        return _html_response(
            '<!doctype html><html><body>'
            '<div data-session="not-a-jwt-token">Session active</div>'
            "</body></html>")
    return _html_response(
        '<!doctype html><html><body>'
        '<div data-session="%s">Session active</div></body></html>'
        % TOKEN_FIXED)


def _sql_query_response(app: FixtureApp, query: Mapping[str, List[str]]) -> FixtureResponse:
    value = (query.get("id") or [""])[0]
    if app.mode == "vulnerable" and "'" in value:
        return _text_response(
            "You have an error in your SQL syntax; check the manual that "
            "corresponds to your MySQL server version")
    return _json_response(200, {"ok": True})


def _openapi_response(app: FixtureApp) -> FixtureResponse:
    if app.kind == "misleading":
        return _html_response(
            "<!doctype html><html><body><h1>Sign in</h1></body></html>")
    if app.kind in ("rest",):
        document = OPENAPI_VULNERABLE if app.mode == "vulnerable" else OPENAPI_FIXED
        return _json_response(200, document)
    return _json_response(404, {"error": "not found"})


# ---------------------------------------------------------------------------
# HTTP server
# ---------------------------------------------------------------------------


class _FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # noqa: D401 - silence the default logger
        return

    def version_string(self):
        """A stable Server header; the default embeds the Python version."""
        return "fixture"

    def do_GET(self):  # noqa: N802 - http.server contract
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        response = render_response(
            self.server.fixture_app, parsed.path, query, dict(self.headers))
        self.send_response(response.status)
        for name, value in response.headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(response.body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if response.body:
            self.wfile.write(response.body)
        self.close_connection = True


class FixtureServer:
    """Context manager serving one :class:`FixtureApp` on loopback."""

    def __init__(self, app: FixtureApp):
        self.app = app
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        if self._server is None:
            raise RuntimeError("the fixture server is not running")
        host, port = self._server.server_address[:2]
        return "http://%s:%d" % (host, port)

    def __enter__(self) -> "FixtureServer":
        server = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
        server.daemon_threads = True
        server.fixture_app = self.app  # type: ignore[attr-defined]
        self._server = server
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01},
            name="fixture-%s" % self.app.app_id, daemon=True)
        thread.start()
        self._thread = thread
        return self

    def __exit__(self, *exc_info) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._server = None
        self._thread = None

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "FixtureServer(%s)" % self.app.app_id


# ---------------------------------------------------------------------------
# Ground truth
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BenchmarkCase:
    """One measured probe against one fixture app, with its known answer.

    ``layer`` selects the assertion vocabulary:

    * ``family``  -- a ``multi_class_research`` family result status
      (``indicator_observed`` / ``not_indicated`` / ``inconclusive``).
    * ``oracle``  -- an authorization differential verdict
      (``potential`` / ``confirmed`` / ``no_finding`` / ``needs_more_evidence``)
      or a duplicate-parameter binding outcome.
    * ``coverage`` -- no probe exists; the case exists to record a WSTG class
      as applicable-but-untested with its exact reason.
    """

    case_id: str
    app_id: str
    probe: str
    wstg: str
    layer: str
    family: str
    expect: str
    security_relevant: bool
    rationale: str
    pair_id: str = ""
    planned_requests: int = 1
    #: Optional exact request target when a probe would otherwise default to
    #: the family's usual endpoint (used by the misleading SQL case, which
    #: points the SQL analyzer at a generic error envelope).
    target: str = ""


CASES: Tuple[BenchmarkCase, ...] = (
    # -- vulnerable/fixed: reflected XSS (WSTG-INPV-01) --------------------
    BenchmarkCase(
        "spa-reflect-vuln", "spa-vulnerable", "reflection", "WSTG-INPV-01",
        "family", "xss_reflection", "indicator_observed", True,
        "the marker is returned verbatim inside an HTML text node",
        pair_id="reflect"),
    BenchmarkCase(
        "spa-reflect-fixed", "spa-fixed", "reflection", "WSTG-INPV-01",
        "family", "xss_reflection", "not_indicated", False,
        "the marker is HTML-encoded before it reaches the text node",
        pair_id="reflect"),
    BenchmarkCase(
        "negative-reflect", "negative", "reflection", "WSTG-INPV-01",
        "family", "xss_reflection", "not_indicated", False,
        "correctly encoded output on a clean surface", pair_id="reflect"),
    BenchmarkCase(
        "misleading-reflect-json", "misleading", "reflection",
        "WSTG-INPV-01", "family", "xss_reflection", "not_indicated", False,
        "a JSON body echoes the marker; there is no HTML/JS sink context, so "
        "an xss_reflection indicator here would be a family-layer false "
        "positive", pair_id="reflect"),

    # -- vulnerable/fixed: authorization scoping (WSTG-ATHZ-04) ------------
    BenchmarkCase(
        "spa-object-vuln", "spa-vulnerable", "object_access", "WSTG-ATHZ-04",
        "oracle", "access_control", "potential", True,
        "tenant B receives tenant A's object with the owner marker in the "
        "body; the oracle has a violation signal and declares exposure "
        "unproven without an operator marker", pair_id="object-access"),
    BenchmarkCase(
        "spa-object-fixed", "spa-fixed", "object_access", "WSTG-ATHZ-04",
        "oracle", "access_control", "no_finding", False,
        "tenant B is denied with 404 for tenant A's object", pair_id="object-access"),
    BenchmarkCase(
        "negative-object-403", "negative", "object_access", "WSTG-ATHZ-04",
        "oracle", "access_control", "no_finding", False,
        "tenant B is denied with an explicit 403", pair_id="object-access"),
    BenchmarkCase(
        "misleading-object-empty", "misleading", "object_access",
        "WSTG-ATHZ-04", "oracle", "access_control", "potential", True,
        "tenant B receives 200 without protected content: an authorization "
        "signal with exposure unproven (the ceiling the oracle declares)",
        pair_id="object-access"),

    # -- vulnerable/fixed: duplicate parameter binding (WSTG-INPV-04) -----
    BenchmarkCase(
        "spa-hpp-first", "spa-vulnerable", "duplicate_parameter",
        "WSTG-INPV-04", "oracle", "parameter_pollution",
        "first_occurrence_effective", False,
        "the duplicate request's canonical page equals the first-occurrence "
        "baseline; a binding observation, not a vulnerability", pair_id="hpp"),
    BenchmarkCase(
        "spa-hpp-last", "spa-fixed", "duplicate_parameter", "WSTG-INPV-04",
        "oracle", "parameter_pollution", "last_occurrence_effective", False,
        "the duplicate request's canonical page equals the last-occurrence "
        "baseline", pair_id="hpp"),
    BenchmarkCase(
        "misleading-hpp", "misleading", "duplicate_parameter", "WSTG-INPV-04",
        "oracle", "parameter_pollution", "indeterminate", False,
        "both baselines report the same page, so first/last cannot be "
        "distinguished; the honest answer is indeterminate", pair_id="hpp"),

    # -- vulnerable/fixed: SQL error signature (WSTG-INPV-05) -------------
    BenchmarkCase(
        "rest-sqli-vuln", "rest-vulnerable", "sql_error", "WSTG-INPV-05",
        "family", "sql_injection", "indicator_observed", True,
        "the response carries a MySQL syntax-error signature", pair_id="sqli"),
    BenchmarkCase(
        "rest-sqli-fixed", "rest-fixed", "sql_error", "WSTG-INPV-05",
        "family", "sql_injection", "not_indicated", False,
        "the response is a generic JSON acknowledgement", pair_id="sqli"),
    BenchmarkCase(
        "misleading-sqli-access-denied", "misleading", "sql_error",
        "WSTG-INPV-05", "family", "sql_injection", "not_indicated", False,
        "a generic 'Access denied' message on a 200 response matches a SQL "
        "permission-error signature although no database error exists; an "
        "indicator here is a family-layer false positive", pair_id="sqli",
        target="/api/error?id=3"),

    # -- vulnerable/fixed: JWT structural facts (WSTG-SESS-01) ------------
    BenchmarkCase(
        "rest-jwt-vuln", "rest-vulnerable", "jwt_structure", "WSTG-SESS-01",
        "family", "jwt_session", "indicator_observed", True,
        "the response embeds an alg:none token with no exp claim", pair_id="jwt"),
    BenchmarkCase(
        "rest-jwt-fixed", "rest-fixed", "jwt_structure", "WSTG-SESS-01",
        "family", "jwt_session", "not_indicated", False,
        "the embedded token names HS256 and carries exp", pair_id="jwt"),
    BenchmarkCase(
        "misleading-jwt-nontoken", "misleading", "jwt_structure",
        "WSTG-SESS-01", "family", "jwt_session", "not_indicated", False,
        "the session attribute is not JWT-shaped", pair_id="jwt"),

    # -- vulnerable/fixed: excessive data exposure (WSTG-INFO-05) --------
    BenchmarkCase(
        "rest-export-vuln", "rest-vulnerable", "exposure", "WSTG-INFO-05",
        "family", "excessive_data_exposure", "indicator_observed", True,
        "the export carries a password_hash field with a bcrypt-shaped value",
        pair_id="exposure"),
    BenchmarkCase(
        "rest-export-fixed", "rest-fixed", "exposure", "WSTG-INFO-05",
        "family", "excessive_data_exposure", "not_indicated", False,
        "the export carries only id and name", pair_id="exposure"),
    BenchmarkCase(
        "misleading-export-note", "misleading", "exposure", "WSTG-INFO-05",
        "family", "excessive_data_exposure", "not_indicated", False,
        "a note mentioning a password policy is not a credential field",
        pair_id="exposure"),

    # -- vulnerable/fixed: error-response delta (WSTG-ERRH-01) -----------
    BenchmarkCase(
        "rest-error-vuln", "rest-vulnerable", "error_body", "WSTG-ERRH-01",
        "family", "information_disclosure", "indicator_observed", True,
        "one error body carries a traceback and an internal file path while "
        "the other is generic: a delta", pair_id="error"),
    BenchmarkCase(
        "rest-error-fixed", "rest-fixed", "error_body", "WSTG-ERRH-01",
        "family", "information_disclosure", "not_indicated", False,
        "both error bodies are the same generic envelope", pair_id="error"),
    BenchmarkCase(
        "misleading-error-wording", "misleading", "error_body", "WSTG-ERRH-01",
        "family", "information_disclosure", "indicator_observed", False,
        "the bodies differ only in wording; a delta indicator is expected but "
        "is not a disclosure finding", pair_id="error"),
    BenchmarkCase(
        "rest-error-500", "rest-vulnerable", "error_500", "WSTG-ERRH-01",
        "family", "information_disclosure", "inconclusive", False,
        "a 5xx response is transport evidence; the family analyzer refuses to "
        "analyze it and must say inconclusive", pair_id="error"),

    # -- vulnerable/fixed: redirect target delta (WSTG-CLNT-04) ----------
    BenchmarkCase(
        "rest-redirect-vuln", "rest-vulnerable", "redirect", "WSTG-CLNT-04",
        "family", "open_redirect", "indicator_observed", True,
        "the Location follows an absolute external target supplied by the "
        "caller, while the baseline stays internal", pair_id="redirect"),
    BenchmarkCase(
        "rest-redirect-fixed", "rest-fixed", "redirect", "WSTG-CLNT-04",
        "family", "open_redirect", "not_indicated", False,
        "the Location is pinned to /home regardless of the caller's target",
        pair_id="redirect"),
    BenchmarkCase(
        "misleading-redirect-login", "misleading", "redirect",
        "WSTG-CLNT-04", "family", "open_redirect", "indicator_observed", False,
        "the Location changes to an internal /login page, not to the "
        "caller's external target; the delta indicator is expected but the "
        "case is not an open redirect", pair_id="redirect"),

    # -- vulnerable/fixed: API schema discovery (WSTG-INFO-05) -----------
    BenchmarkCase(
        "rest-openapi-vuln", "rest-vulnerable", "openapi", "WSTG-INFO-05",
        "family", "api_schema", "indicator_observed", True,
        "a readable OpenAPI document names two paths including an admin path",
        pair_id="openapi"),
    BenchmarkCase(
        "rest-openapi-fixed", "rest-fixed", "openapi", "WSTG-INFO-05",
        "family", "api_schema", "indicator_observed", False,
        "a readable OpenAPI document naming one path: schema presence is the "
        "indicator; a fixed app's schema is discovery, not a security signal",
        pair_id="openapi"),
    BenchmarkCase(
        "misleading-openapi-html", "misleading", "openapi", "WSTG-INFO-05",
        "family", "api_schema", "inconclusive", False,
        "an HTML login page is not a readable schema document", pair_id="openapi"),

    # -- coverage: applicable to this corpus, no production capability ---
    BenchmarkCase(
        "coverage-cors", "rest-vulnerable", "none", "WSTG-CLNT-11",
        "coverage", "cors_misconfiguration", "untested", True,
        "the analyzer exists but no production capability attests the exact "
        "Origin sent on a request; multi_class_research returns 'unsupported' "
        "for this family (asserted by a test)"),
    BenchmarkCase(
        "coverage-path-traversal", "rest-vulnerable", "none", "WSTG-ATHZ-01",
        "coverage", "path_traversal", "untested", True,
        "the profile exists but no production capability attests an "
        "authorized traversal payload; multi_class_research returns "
        "'unsupported' for this family (asserted by a test)"),
    BenchmarkCase(
        "coverage-cookie-flags", "spa-vulnerable", "none", "WSTG-SESS-02",
        "coverage", "session_cookie_attributes", "untested", True,
        "no analyzer consumes Set-Cookie attribute facts; the transport "
        "collects them but no family assesses them"),
    BenchmarkCase(
        "coverage-auth-bypass", "rest-vulnerable", "none", "WSTG-ATHN-04",
        "coverage", "authentication_bypass", "untested", True,
        "no analyzer assesses authentication-mechanism bypass; the benchmark "
        "exercises object scoping only"),
    BenchmarkCase(
        "coverage-stored-xss", "spa-vulnerable", "none", "WSTG-INPV-02",
        "coverage", "stored_xss", "untested", True,
        "stored XSS needs stateful browser execution; the reflection analyzer "
        "is static and the browser backend is optional in this environment"),
    BenchmarkCase(
        "coverage-business-logic", "rest-vulnerable", "none", "WSTG-BUSL-01",
        "coverage", "business_logic", "untested", True,
        "behaviour families exist for CSRF and value differentials, but no "
        "fixture workflow state machine is modelled in this corpus"),
    BenchmarkCase(
        "coverage-tls", "rest-vulnerable", "none", "WSTG-CRYP-01",
        "coverage", "transport_security", "untested", True,
        "the loopback fixture speaks plain HTTP; TLS configuration assessment "
        "is outside this harness and must not be inferred from it"),
)

#: WSTG identifiers this corpus deliberately declares out of scope.
OUT_OF_SCOPE_WSTG: Mapping[str, str] = {
    "WSTG-INFO-01": "search-engine discovery is not an application capability",
    "WSTG-INFO-02": "fingerprinting is transport metadata, not a research probe",
    "WSTG-INFO-06": "application entry-point enumeration is covered indirectly "
                    "by the SPA bundle probe, not as a distinct capability",
    "WSTG-CONF-05": "admin-interface enumeration needs a real deployment",
    "WSTG-CRYP-04": "padding-oracle testing requires a real crypto surface",
}


def cases_by_id() -> Mapping[str, BenchmarkCase]:
    return {case.case_id: case for case in CASES}


def apps_used_by_cases() -> Tuple[str, ...]:
    return tuple(sorted({case.app_id for case in CASES}))


def validate_ground_truth() -> Tuple[str, ...]:
    """Static consistency checks over the corpus.  Returns problems."""
    problems: List[str] = []
    seen = set()
    for case in CASES:
        if case.case_id in seen:
            problems.append("duplicate case id %s" % case.case_id)
        seen.add(case.case_id)
        if case.app_id not in APPS_BY_ID:
            problems.append("%s names unknown app %s" % (case.case_id, case.app_id))
        if case.layer == "family" and case.expect not in (
                "indicator_observed", "not_indicated", "inconclusive"):
            problems.append("%s has invalid family expectation %s"
                            % (case.case_id, case.expect))
        if case.layer == "oracle" and case.expect not in (
                "potential", "confirmed", "no_finding", "needs_more_evidence",
                "first_occurrence_effective", "last_occurrence_effective",
                "ambiguous_binding", "indeterminate"):
            problems.append("%s has invalid oracle expectation %s"
                            % (case.case_id, case.expect))
        if case.layer == "coverage" and case.expect != "untested":
            problems.append("%s is a coverage case whose expectation is not "
                            "'untested'" % case.case_id)
        if case.layer not in ("family", "oracle", "coverage"):
            problems.append("%s has unknown layer %s" % (case.case_id, case.layer))
        if not case.wstg.startswith("WSTG-"):
            problems.append("%s has non-WSTG reference %s"
                            % (case.case_id, case.wstg))
    return tuple(problems)
