"""Authenticated principal contexts: isolation, real-state validation, capture."""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.authenticated_browser_session import (  # noqa: E402
    AuthenticatedBrowserSession, SessionError)


def _chrome_available() -> bool:
    from agent.browser_discovery import _chrome_path
    return bool(_chrome_path())


pytestmark = pytest.mark.skipif(
    not _chrome_available(), reason="Chrome/Chromium is not installed")

REF_A = "credential-ref-principal-a"
REF_B = "credential-ref-principal-b"


class _Server:
    def __init__(self) -> None:
        self.requests = []

    def start(self):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def _send(self, code, body, location=""):
                raw = body.encode()
                self.send_response(code)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                if location:
                    self.send_header("Location", location)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                outer.requests.append((self.path, dict(self.headers)))
                auth = str(self.headers.get("Authorization", ""))
                if self.path == "/login":
                    return self._send(200, "<html>Sign in</html>")
                if self.path == "/redirect":
                    return self._send(302, "<html>redirect</html>",
                                      "/account")
                if self.path.startswith("/object"):
                    if auth == "Bearer token-alpha":
                        return self._send(200, "<html>Object detail</html>")
                    return self._send(403, "<html>forbidden</html>")
                if self.path == "/trips":
                    if auth in ("Bearer token-alpha", "Bearer token-beta"):
                        return self._send(
                            200, "<html>My trips · No trips yet · Sign out</html>")
                    return self._send(401, "<html>Sign in</html>")
                if self.path.startswith("/account"):
                    if auth == "Bearer token-alpha":
                        return self._send(
                            200, "<html>My account · Sign out · "
                                 "<a href='/billing?plan'>Billing</a></html>")
                    if auth == "Bearer token-beta":
                        return self._send(
                            200, "<html>My account · Sign out · Team</html>")
                    return self._send(401, "<html>Sign in</html>")
                return self._send(404, "<html>not found</html>")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]

    def stop(self):
        self.server.shutdown()


def _store(tmp: Path, reference: str, token: str) -> Path:
    directory = tmp / ".bbh" / "credentials"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / ("%s.json" % reference)).write_text(json.dumps({
        "credential_ref": reference,
        "program_id": "fixture",
        "material": {"token": token},
        "stored_at": "2026-11-28",
    }), encoding="utf-8")
    return directory


def test_two_principal_contexts_are_isolated_and_validate_real_state(
        tmp_path: Path) -> None:
    server = _Server()
    server.start()
    a = AuthenticatedBrowserSession(
        REF_A, server.url + "/login",
        credential_store_dir=_store(tmp_path, REF_A, "token-alpha"))
    b = AuthenticatedBrowserSession(
        REF_B, server.url + "/login",
        credential_store_dir=_store(tmp_path, REF_B, "token-beta"))
    try:
        assert a.profile != b.profile
        assert a.principal_id != b.principal_id
        assert a.apply_credential_reference()["scheme"] == "bearer"
        assert b.apply_credential_reference()["scheme"] == "bearer"
        result_a = a.validate(server.url + "/account")
        result_b = b.validate(server.url + "/account")
        assert result_a["effective"] is True, result_a
        assert result_b["effective"] is True, result_b
        assert result_a["principal_id"] != result_b["principal_id"]
        public = a.validate(server.url + "/login")
        assert public["effective"] is False
        assert public["outcome"] == "public_response"
        redirected = a.validate(server.url + "/redirect")
        assert redirected["outcome"] == "canonical_redirect"
        assert redirected["effective"] is False
        surface = a.capture(
            server.url + "/account", root=tmp_path / "surface",
            asset="127.0.0.1", program_id="fixture",
            request_id="req-auth-a", authorization_id="lauth-auth-a",
            max_network_requests=10)
        assert surface is not None
        record = surface["surface"]
        assert any("plan" in (e.get("parameters") or ())
                   for e in record["endpoints"]), record["endpoints"]
        # The durable surface carries the opaque principal context, never a
        # token value.
        assert all(p.get("provenance", {}).get("principal_context") != ""
                   for p in record["endpoints"])
        serialized = json.dumps(record)
        assert "token-alpha" not in serialized
        assert "token-beta" not in serialized
        # The headers reached the same-origin fixture, not the public path.
        assert any(auth == "Bearer token-alpha"
                   for path, headers in server.requests
                   for auth in [headers.get("Authorization")])
    finally:
        a.close()
        b.close()
        server.stop()


def test_an_unauthorized_endpoint_is_not_effective(tmp_path: Path) -> None:
    server = _Server()
    server.start()
    session = AuthenticatedBrowserSession(
        REF_A, server.url + "/login",
        credential_store_dir=_store(tmp_path, REF_A, "wrong-token"))
    try:
        session.apply_credential_reference()
        result = session.validate(server.url + "/account")
        assert result["effective"] is False
        assert result["outcome"] == "invalid_or_expired_session"
    finally:
        session.close()
        server.stop()


def test_session_refuses_credentials_without_an_approved_store(
        tmp_path: Path) -> None:
    session = AuthenticatedBrowserSession(REF_A, "https://example.test/login")
    with pytest.raises(SessionError):
        session.apply_credential_reference()
    session.close()


def test_page_comparison_is_explicitly_not_a_shared_object(
        tmp_path: Path) -> None:
    server = _Server()
    server.start()
    a = AuthenticatedBrowserSession(
        REF_A, server.url + "/login",
        credential_store_dir=_store(tmp_path, REF_A, "token-alpha"))
    b = AuthenticatedBrowserSession(
        REF_B, server.url + "/login",
        credential_store_dir=_store(tmp_path, REF_B, "token-beta"))
    try:
        a.apply_credential_reference()
        b.apply_credential_reference()
        same = a.compare_with(b, server.url + "/trips")
        assert same["verdict"] == "SAME", same
        assert same["shared_object_established"] is False
        delta = a.compare_with(b, server.url + "/account")
        assert delta["verdict"] == "DELTA", delta
        assert delta["shared_object_established"] is False
        # The observation carries no raw body or credential value.
        observation = a.observe_page(server.url + "/account")
        assert "token-alpha" not in json.dumps(observation)
        assert "My account" not in json.dumps(observation)
    finally:
        a.close()
        b.close()
        server.stop()


def test_object_parameter_discovery_never_returns_values(
        tmp_path: Path) -> None:
    server = _Server()
    server.start()
    session = AuthenticatedBrowserSession(
        REF_A, server.url + "/login",
        credential_store_dir=_store(tmp_path, REF_A, "token-alpha"))
    try:
        session.apply_credential_reference()
        result = session.discover_object_parameters(
            server.url + "/object?booking_id=SECRET123")
        assert result["executed"] is True
        parameters = {p["name"]: p for p in result["object_parameters"]}
        assert parameters["booking_id"]["value_length"] == 9
        serialized = json.dumps(result)
        assert "SECRET123" not in serialized
    finally:
        session.close()
        server.stop()
