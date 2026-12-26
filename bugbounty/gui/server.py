"""bugbounty.gui.server — the loopback HTTP front end for the operator GUI.

This is the *only* module in the package that touches a socket, and it only
ever listens on ``127.0.0.1``.  The constructor refuses any other host so a
misconfiguration cannot expose the GUI to the network.

The server is deliberately small: it serves the static SPA bundle and dispatches
JSON API routes to :mod:`bugbounty.gui.api`.  It is not a proxy and cannot
become one — there is no code path from a request to an outbound connection.

Run it with::

    bbh gui                 # default port 7431, opens the browser
    bbh gui --port 8080 --no-browser
"""

from __future__ import annotations

import json
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple

from bugbounty.gui import GUI_SCHEMA_VERSION, GUI_VERSION
from bugbounty.gui import api as api_module
from bugbounty.gui.runtime import Backends, build_backends

HOST = "127.0.0.1"
DEFAULT_PORT = 7431
STATIC_DIR = Path(__file__).resolve().parent / "static"
INDEX_FILE = "index.html"

#: Content types for the (small, static) SPA bundle.
CONTENT_TYPES: Dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".map": "application/json; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".woff2": "font/woff2",
}

MAX_STATIC_BYTES = 8 * 1024 * 1024


class GuiServer:
    """A bound loopback server with one API dispatcher.

    Constructing the object opens the listening socket; :meth:`serve_forever`
    then serves requests.  Tests construct the object, exercise the API through
    :meth:`dispatch`, and call :meth:`shutdown`.
    """

    def __init__(self, backends: Backends, port: int = DEFAULT_PORT,
                 host: str = HOST) -> None:
        if host not in (HOST, "localhost", "::1"):
            raise ValueError("the operator GUI binds to loopback only, "
                             "refusing host %r" % host)
        self.backends = backends
        self.api = api_module.GuiApi(backends)
        self.port = int(port)
        self.host = host
        # socketserver sets ``self.server`` on every handler it instantiates, so
        # the handler reaches this object through that attribute; a partial that
        # bound ``server=`` as a keyword would collide with the positional
        # ``server`` argument socketserver itself passes.  The handler therefore
        # reaches back through ``self.server.gui``.
        self._http = ThreadingHTTPServer((host, self.port), _GuiRequestHandler)
        self._http.gui = self  # type: ignore[attr-defined]
        self.port = self._http.server_address[1]

    # -- dispatch --------------------------------------------------------

    def dispatch(self, method: str, path: str,
                 query: Optional[Mapping[str, str]] = None,
                 body: Optional[Mapping[str, Any]] = None
                 ) -> Tuple[int, Mapping[str, Any]]:
        """Route one request; always returns ``(status, payload)``."""
        return api_module.dispatch(self.api, method, path,
                                   query=dict(query or {}), body=body)

    # -- lifecycle -------------------------------------------------------

    def serve_forever(self) -> None:
        self._http.serve_forever()

    def shutdown(self) -> None:
        self._http.shutdown()
        self._http.server_close()

    @property
    def base_url(self) -> str:
        return "http://%s:%d" % (HOST if self.host != "::1" else "[::1]",
                                 self.port)

    def open_browser(self) -> None:
        try:
            webbrowser.open(self.base_url + "/")
        except Exception:
            pass


class _GuiRequestHandler(BaseHTTPRequestHandler):
    """Static-file + JSON-API handler.  Never reads credentials."""

    server: ThreadingHTTPServer
    protocol_version = "HTTP/1.1"

    # -- helpers ---------------------------------------------------------

    @property
    def gui(self) -> GuiServer:
        return self.server.gui  # type: ignore[attr-defined]

    def _send_json(self, status: int, payload: Mapping[str, Any]) -> None:
        raw = json.dumps(payload, indent=None, ensure_ascii=False,
                         default=_to_dict_or_raise).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(raw)

    def _send_static(self, path: Path) -> None:
        if not path.is_file():
            self._send_json(404, {"status": "NOT_FOUND",
                                 "detail": "no static file at this path",
                                 "reason_code": "STATIC_NOT_FOUND"})
            return
        size = path.stat().st_size
        if size > MAX_STATIC_BYTES:
            self._send_json(413, {"status": "REFUSED",
                                  "detail": "static file exceeds the bound",
                                  "reason_code": "STATIC_TOO_LARGE"})
            return
        content_type = CONTENT_TYPES.get(path.suffix.lower(),
                                         "application/octet-stream")
        raw = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        etag = '"%x"' % (hash(raw) & 0xFFFFFFFF)
        self.send_header("ETag", etag)
        self.end_headers()
        self.wfile.write(raw)

    def _resolve_static(self, path: str) -> Path:
        """Resolve a request path under the static root, without traversal."""
        root = STATIC_DIR.resolve()
        if path.startswith("/"):
            path = path[1:]
        if not path:
            path = INDEX_FILE
        candidate = (root / path).resolve()
        try:
            candidate.relative_to(root)
        except ValueError:
            return root / INDEX_FILE
        if candidate.is_dir():
            candidate = candidate / INDEX_FILE
        return candidate

    @staticmethod
    def _parse_query(query: str) -> Dict[str, str]:
        from urllib.parse import parse_qs
        parsed = parse_qs(query, keep_blank_values=True)
        return {k: v[-1] for k, v in parsed.items()}

    def _read_json_body(self) -> Tuple[Optional[Mapping[str, Any]], str]:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return None, "no body was supplied"
        if length > 1 * 1024 * 1024:
            return None, "request body exceeds one megabyte"
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            return None, "request body is not valid JSON: %s" % exc
        if not isinstance(payload, Mapping):
            return None, "request body must be a JSON object"
        return payload, ""

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write("[%s] %s\n" % (self.log_date_time_string(),
                                        fmt % args))

    # -- verbs -----------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802 (stdlib naming)
        path, _, query = self.path.partition("?")
        if path.startswith("/api/"):
            status, payload = self.gui.dispatch("GET", path,
                                                self._parse_query(query))
            self._send_json(status, payload)
            return
        self._send_static(self._resolve_static(path))

    def do_POST(self) -> None:  # noqa: N802 (stdlib naming)
        path, _, query = self.path.partition("?")
        if not path.startswith("/api/"):
            self._drain_request_body()
            self._send_json(405, {"status": "REFUSED",
                                 "detail": "POST is only permitted to "
                                           "/api/actions",
                                 "reason_code": "METHOD_NOT_ALLOWED"})
            return
        cross_site = self._cross_site_reason()
        if cross_site is not None:
            # The console has no session token, so its state-changing routes
            # lean on the browser's same-origin model. A page in the
            # operator's browser can otherwise issue a POST that the server
            # honours — a JSON body sent with a non-preflighted content type is
            # accepted without any token — and drive the bridge or the action
            # route without the operator's intent. ``Origin`` and
            # ``Sec-Fetch-Site`` are the browser's own statements about where
            # the request came from, so they are enforced here. Non-browser
            # clients (the CLI, curl) send neither header and are unaffected.
            #
            # The body is consumed and discarded first. A refusal that leaves
            # its body unread in the socket closes the connection with unread
            # data pending, which the TCP stack turns into a reset, and the
            # client can then see a connection abort instead of the refusal
            # the server sent it. The body is never parsed and never acted
            # on — only drained, so the refusal is reliably observable.
            self._drain_request_body()
            self._send_json(403, {
                "status": "REFUSED",
                "detail": "state-changing requests must be same-origin",
                "reason_code": "CROSS_SITE_REQUEST",
                "detail_extra": cross_site,
            })
            return
        body, problem = self._read_json_body()
        if body is None:
            self._send_json(400, {"status": "BAD_REQUEST", "detail": problem,
                                  "reason_code": "MALFORMED_BODY"})
            return
        status, payload = self.gui.dispatch("POST", path,
                                            self._parse_query(query), body)
        self._send_json(status, payload)

    def _drain_request_body(self) -> None:
        """Consume the request body without acting on it.

        A request that is refused before its body is read leaves that body
        in the socket. The connection is then closed with unread data
        pending, which the TCP stack turns into a reset, and the client may
        see a connection abort rather than the refusal the server sent it.
        Draining the body makes the close graceful, so the refusal is what
        the client actually observes.

        The body is bounded by the same one-megabyte limit the JSON reader
        uses; a larger one is left alone and the connection is closed.
        """
        length = self.headers.get("Content-Length")
        if not length:
            return
        try:
            remaining = int(length)
        except (TypeError, ValueError):
            return
        if remaining <= 0 or remaining > 1 * 1024 * 1024:
            return
        try:
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    break
                remaining -= len(chunk)
        except OSError:
            return

    def _cross_site_reason(self) -> Optional[str]:
        """Why this request looks cross-site, or ``None`` when it does not.

        Read-only GETs are exempt: they cannot change state, and the response
        is CORS-blocked for a cross-origin caller anyway.
        """
        fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if fetch_site and fetch_site not in ("same-origin", "none"):
            return "Sec-Fetch-Site: %s" % fetch_site
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return None
        host = (self.headers.get("Host") or "").strip()
        expected = "http://%s" % host.lower()
        if origin.lower() != expected:
            return "Origin %r does not match this listener (%r)" % (
                origin[:200], expected)
        return None

    def do_HEAD(self) -> None:  # noqa: N802 (stdlib naming)
        path, _, _query = self.path.partition("?")
        if path.startswith("/api/"):
            self._send_json(405, {"status": "REFUSED",
                                 "detail": "HEAD is not supported on API routes",
                                 "reason_code": "METHOD_NOT_ALLOWED"})
            return
        target = self._resolve_static(path)
        if target.is_file():
            self.send_response(200)
            self.send_header("Content-Type",
                             CONTENT_TYPES.get(target.suffix.lower(),
                                               "application/octet-stream"))
            self.send_header("Content-Length", str(target.stat().st_size))
            self.end_headers()
            return
        self._send_json(404, {"status": "NOT_FOUND",
                             "detail": "no static file at this path",
                             "reason_code": "STATIC_NOT_FOUND"})

    def do_OPTIONS(self) -> None:  # noqa: N802 (stdlib naming)
        self.send_response(204)
        self.send_header("Allow", "GET, POST, HEAD, OPTIONS")
        self.end_headers()


def _to_dict_or_raise(obj: Any) -> Any:
    """Serialize a presentation object that declares a ``to_dict`` contract."""
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        return to_dict()
    raise TypeError("object of type %s is not JSON serializable"
                    % type(obj).__name__)


def build_server(port: int = DEFAULT_PORT, host: str = HOST,
                 data_dir: Optional[str] = None,
                 config_path: Optional[str] = None) -> GuiServer:
    """Build a bound server (used by the CLI and by tests)."""
    backends = build_backends(data_dir=data_dir, config_path=config_path)
    return GuiServer(backends, port=port, host=host)


def run_gui(port: int = DEFAULT_PORT, host: str = HOST, open_browser: bool = True,
            data_dir: Optional[str] = None,
            config_path: Optional[str] = None) -> int:
    """Start the GUI and block until interrupted.  Returns an exit code."""
    server = build_server(port=port, host=host, data_dir=data_dir,
                          config_path=config_path)
    url = server.base_url
    sys.stderr.write("BugBounty-Hunter operator GUI %s\n" % GUI_VERSION)
    sys.stderr.write("listening on %s (loopback only)\n" % url)
    sys.stderr.write("static bundle: %s\n" % STATIC_DIR)
    sys.stderr.write("data dir:      %s\n" % server.backends.data_dir)
    forbidden = api_module.forbidden_imports()
    if forbidden:
        sys.stderr.write("WARNING: forbidden imports detected:\n")
        for line in forbidden:
            sys.stderr.write("  %s\n" % line)
    else:
        sys.stderr.write("security check: no network client or subprocess "
                         "import in bugbounty/gui (0 violations)\n")
    if open_browser:
        thread = threading.Thread(target=server.open_browser, daemon=True)
        thread.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        sys.stderr.write("\nshutting down\n")
    finally:
        server.shutdown()
    return 0
