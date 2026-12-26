"""A loopback application that authenticates by ALL THREE schemes.

The peer for the integrated authentication test.  One target authenticates by
whichever credential the request carries; one endpoint is the principal-
differential target and serves a record whose owner is NOT the caller.

Handlers live here, in the fixture, so the test file reads as assertions rather
than as plumbing.  Nothing in this module imports project code: it is the thing
under test's peer, the same role a live program plays during a hunt.

The credential tables are CLASS attributes and every method reads them through
``self`` -- a test that assigns ``MultiSchemeAuthHandler.EXPECTED = {...}`` then
configures the handler the requests are served by.  Reading a module global here
instead silently left the table empty, and every request came back anonymous:
the failure mode this layout avoids.
"""

from __future__ import annotations

import base64
import json
from http.server import BaseHTTPRequestHandler
from typing import Any, Dict, Mapping

#: scheme -> the material and the principal it authenticates.
EXPECTED: Dict[str, Dict[str, str]] = {}
#: principal -> the record the differential target serves.
ACCOUNTS: Dict[str, Mapping[str, Any]] = {}
#: The differential defect: which principal's record belongs to someone else.
MISATTRIBUTED: str = ""


class MultiSchemeAuthHandler(BaseHTTPRequestHandler):
    """``/vault/account`` is the differential target; any other path is the
    single authenticated target that accepts all three schemes."""

    protocol_version = "HTTP/1.1"

    #: class-level copies, so ``self`` finds even a default fixture.
    EXPECTED: Dict[str, Dict[str, str]] = dict(EXPECTED)
    ACCOUNTS: Dict[str, Mapping[str, Any]] = dict(ACCOUNTS)
    MISATTRIBUTED: str = MISATTRIBUTED

    def do_GET(self) -> None:  # noqa: N802
        header = str(self.headers.get("Authorization") or "")
        cookie = str(self.headers.get("Cookie") or "")
        principal = self._principal_for(header, cookie)
        self.server.requests.append({
            "path": self.path,
            "scheme": self._scheme_used(header, cookie),
            "principal": principal,
            # Recorded IN FULL so the test can assert the exact bytes that
            # reached the peer.  This list is in-memory only -- nothing here is
            # written to disk, so it is never part of a leak scan.
            "authorization": header,
            "cookie": cookie,
            "host": self.headers.get("Host")})
        if self.path.rstrip("/").endswith("/vault/account"):
            self._serve_account(principal)
            return
        self._serve_any_scheme(principal)

    def _serve_any_scheme(self, principal: str) -> None:
        """The single target: authenticate by whichever credential arrived.

        A correct credential of ANY supported scheme authenticates; a wrong or
        absent one is a 401.  So one target serves Bearer, Basic and Cookie, and
        the handler records which principal the request proved itself to be.
        """
        if not principal:
            self._respond(401, b"<html><body>not authenticated</body></html>")
            return
        body = json.dumps({"scheme": self._scheme_used(
            self.headers.get("Authorization") or "",
            self.headers.get("Cookie") or ""),
            "principal": principal, "authenticated": True},
            sort_keys=True).encode("utf-8")
        self._respond(200, b"<html><body><pre>" + body
                      + b"</pre></body></html>")

    def _serve_account(self, principal: str) -> None:
        """The differential target: the caller's own record, if it is one.

        The defect is that one principal's record names an owner who is not that
        principal -- so the differential has something to observe.
        """
        record = self.ACCOUNTS.get(principal)
        if record is None:
            self._respond(401, b"<html><body>no principal</body></html>")
            return
        self._respond(200, b"<html><body><pre>"
                      + json.dumps(record, sort_keys=True).encode("utf-8")
                      + b"</pre></body></html>")

    def _scheme_used(self, header: str, cookie: str) -> str:
        if header.lower().startswith("bearer "):
            return "bearer"
        if header.lower().startswith("basic "):
            return "basic"
        if cookie:
            return "cookie"
        return "none"

    def _principal_for(self, header: str, cookie: str) -> str:
        """Which principal this request is, judged ONLY by its credential."""
        if header.lower().startswith("bearer "):
            expected = self.EXPECTED.get("bearer") or {}
            token = header[len("Bearer "):]
            return expected.get("principal", "") if token == \
                expected.get("token") else ""
        if header.lower().startswith("basic "):
            try:
                username, password = base64.b64decode(
                    header[6:]).decode("utf-8").split(":", 1)
            except Exception:  # noqa: BLE001 - malformed is anonymous
                return ""
            for expected in self.EXPECTED.values():
                if not isinstance(expected, dict) or \
                        expected.get("scheme") != "basic":
                    continue
                if username == expected.get("username") and \
                        password == expected.get("password"):
                    return str(expected.get("principal", ""))
            return ""
        if cookie:
            expected = self.EXPECTED.get("cookie") or {}
            return expected.get("principal", "") if cookie == \
                expected.get("token") else ""
        return ""

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "local-multi-scheme-app")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args) -> None:  # pragma: no cover - quiet peer
        return