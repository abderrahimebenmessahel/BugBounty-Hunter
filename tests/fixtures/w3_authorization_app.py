"""A loopback application with a real authorization defect and its fix.

The peer for the W3 vulnerable/fixed proofs.  Two modes serve the same routes:

``vulnerable``
    ``/api/accounts/<owner>`` and ``/api/billing/<owner>`` return the named
    owner's record to ANY authenticated principal.  ``/api/collections/<owner>``
    returns a generic empty envelope to a non-owner (the honest "no results"
    behaviour that must NOT become a finding).

``fixed``
    both owner-scoped routes answer a non-owner with 403 and a generic
    rejection body.  The public notice route is identical in both modes.

Nothing here imports project code.  Fixture identities are synthetic, scoped
to ``127.0.0.1``, and are never presented as operator authority: a test that
uses them labels the resulting evidence ``trusted_test_fixture``.
"""

from __future__ import annotations

import base64
import json
import os
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Mapping, Tuple

ACCOUNTS: Mapping[str, Mapping[str, Any]] = {
    "alice": {
        "principal": "alice",
        "account": {
            "id": "acct-alice",
            "owner": "alice",
            "display_name": "Alice Example",
            "plan": "enterprise",
        },
        "billing": {
            "id": "bill-alice",
            "owner": "alice",
            "invoice": "INV-2026-0042",
            "amount_cents": 129900,
        },
        "collection": {
            "id": "coll-alice",
            "owner": "alice",
            "items": ["alpha", "beta"],
        },
    },
    "bob": {
        "principal": "bob",
        "account": {
            "id": "acct-bob",
            "owner": "bob",
            "display_name": "Bob Example",
            "plan": "free",
        },
        "billing": {
            "id": "bill-bob",
            "owner": "bob",
            "invoice": "INV-2026-0099",
            "amount_cents": 0,
        },
        "collection": {
            "id": "coll-bob",
            "owner": "bob",
            "items": [],
        },
    },
}

#: The non-owner receives this in the fixed mode.  It is deliberately generic:
#: a denial is not a finding and not a refutation.
DENIED_BODY = json.dumps({"error": "forbidden", "detail": "not your resource"},
                         sort_keys=True)
#: The empty/generic envelope the vulnerable collection route returns.
GENERIC_EMPTY_BODY = json.dumps({"items": [], "error": "no results"},
                                sort_keys=True)


def _principal_of(header: str) -> str:
    if not str(header).lower().startswith("basic "):
        return ""
    try:
        decoded = base64.b64decode(str(header)[6:]).decode("utf-8")
    except Exception:  # noqa: BLE001 - a malformed header is anonymous
        return ""
    return decoded.split(":", 1)[0]


class _W3Handler(BaseHTTPRequestHandler):
    """Serves the fixture routes in the configured mode."""

    protocol_version = "HTTP/1.1"
    mode = "vulnerable"

    def do_GET(self) -> None:  # noqa: N802
        principal = _principal_of(str(self.headers.get("Authorization") or ""))
        self.server.requests.append({
            "path": self.path, "principal": principal,
            "host": self.headers.get("Host")})
        if not principal:
            self._respond(401, json.dumps({"error": "unauthenticated"}))
            return
        path = self.path.split("?", 1)[0].rstrip("/")
        parts = [part for part in path.split("/") if part]
        if parts[:2] == ["api", "notices"]:
            # Public content.  The per-response nonce changes the raw bytes
            # but not the normalized content: the proof that a nonce is not a
            # semantic delta.
            nonce = os.urandom(8).hex()
            body = ("<html><head><script nonce=\"%s\">var x=1;</script>"
                    "</head><body><p>service notice</p></body></html>" % nonce)
            self._respond(200, body, content_type="text/html")
            return
        if len(parts) != 3 or parts[0] != "api":
            self._respond(404, json.dumps({"error": "not found"}))
            return
        route, owner = parts[1], parts[2]
        record = ACCOUNTS.get(owner)
        if record is None:
            self._respond(404, json.dumps({"error": "not found"}))
            return
        if route == "collections":
            if self.mode == "vulnerable" and principal != owner:
                # A generic empty envelope, not the owner's data.  It must
                # remain inconclusive, never a finding.
                self._respond(200, GENERIC_EMPTY_BODY)
                return
            if principal != owner:
                self._respond(403, DENIED_BODY)
                return
            self._respond(200, json.dumps(record["collection"],
                                          sort_keys=True))
            return
        field = {"accounts": "account", "billing": "billing"}.get(route)
        if field is None:
            self._respond(404, json.dumps({"error": "not found"}))
            return
        if self.mode == "fixed" and principal != owner:
            self._respond(403, DENIED_BODY)
            return
        self._respond(200, json.dumps(record[field], sort_keys=True))

    def _respond(self, status: int, body: str,
                 content_type: str = "application/json") -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Server", "w3-fixture")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # The fixture is silent: a test's assertion is the record, not stderr.
        return


def start_app(mode: str = "vulnerable") -> Tuple[ThreadingHTTPServer, str]:
    """Start the fixture on an ephemeral loopback port; returns (server, base)."""
    if mode not in ("vulnerable", "fixed"):
        raise ValueError("mode must be vulnerable or fixed")
    handler = type("W3Handler", (_W3Handler,), {"mode": mode})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    server.requests = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, "http://127.0.0.1:%d" % server.server_address[1]


def get(url: str, principal: str) -> Dict[str, Any]:
    """Issue one real GET to the fixture with Basic authentication."""
    encoded = base64.b64encode(
        ("%s:fixture-credential" % principal).encode("utf-8")).decode("ascii")
    request = urllib.request.Request(
        url, headers={"Authorization": "Basic " + encoded})
    # No proxy: the fixture is the only destination this helper may reach.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=10) as response:
            body = response.read().decode("utf-8", "replace")
            headers = dict(response.headers)
            status = int(response.status)
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", "replace")
        headers = dict(error.headers)
        status = int(error.code)
    return {"status": status, "headers": headers, "body": body,
            "url": url, "principal": principal}


def evidence_lines(response: Mapping[str, Any]) -> list:
    """Render one response as the bounded evidence lines the project parses."""
    lines = ["GET %s -> %d OK" % (response["url"], int(response["status"]))]
    headers = response.get("headers") or {}
    for name in ("Content-Type", "Server", "Location"):
        value = headers.get(name)
        if value:
            lines.append("%s: %s" % (name, value))
    declared = headers.get("Content-Length")
    if declared:
        lines.append("Content-Length: %s" % declared)
    body = str(response.get("body") or "")
    lines.append("Body preview (%d chars): %s" % (len(body), body))
    return lines
