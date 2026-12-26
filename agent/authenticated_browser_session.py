"""Separate authenticated browser contexts for principal research.

Each principal gets its own isolated browser profile.  Two acquisition modes
are supported:

* **credential header** -- an approved credential reference in the operator's
  secure store is resolved once into a header held only in browser memory and
  attached to same-origin requests only.  No personal profile is used.
* **operator-assisted login** -- a visible Chrome window on an isolated
  profile is left for the operator to complete login, MFA or CAPTCHA.  The
  agent never types a password, solves a challenge or bypasses a control.

After either mode, authentication is established only by a documented
endpoint's real account-state content, never by a redirect or a 200 alone.
The session keeps no credential value, cookie jar or raw body in campaign
state; closing it deletes the temporary profile.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Sequence
from urllib.parse import urlsplit

from agent.browser_discovery import (
    BrowserPolicy, _chrome_path, _free_port, _http_json, _launch_browser,
    _wait_devtools, capture_browser_surface, run_browser_journey)
from agent.credential_reference_store import (
    CredentialReferenceStore, CredentialReferenceStoreError)
from agent.credential_validation import (
    AUTHENTICATED_EFFECTIVE, ValidationOutcome,
    classify_principal_response)

__all__ = ["AuthenticatedBrowserSession", "SessionError"]

SESSION_SCHEMA_VERSION = "bbh-authenticated-browser-session-v1"


class SessionError(RuntimeError):
    pass


@dataclasses.dataclass
class AuthenticatedBrowserSession:
    principal_reference: str
    login_url: str
    credential_store_dir: Optional[Path] = None
    headless: bool = True
    timeout_ms: int = 30000
    max_network_requests: int = 20
    first_party_hosts: tuple = ()
    profile: Path = dataclasses.field(default_factory=lambda: Path(
        tempfile.mkdtemp(prefix="bbh-auth-profile-")))
    _auth_headers: tuple = ()
    _interactive_process: Optional[subprocess.Popen] = None
    _closed: bool = False
    _login_open: bool = False

    @property
    def principal_id(self) -> str:
        """Opaque, non-secret session identity."""
        return "principal-" + hashlib.sha256(
            str(self.principal_reference).encode("utf-8")).hexdigest()[:16]

    def _require_open(self) -> None:
        if self._closed:
            raise SessionError("the authenticated browser session is closed")
        if not self.principal_reference:
            raise SessionError("a principal reference is required")

    def apply_credential_reference(self) -> Dict[str, Any]:
        """Resolve one approved reference into an in-memory header.

        The value is never returned, serialized or logged.  It is attached to
        same-origin requests only by the browser policy.
        """
        self._require_open()
        if self.credential_store_dir is None:
            raise SessionError("no approved credential store is configured")
        try:
            record = CredentialReferenceStore(
                self.credential_store_dir).load(self.principal_reference)
            bindings = record.bindings()
        except (CredentialReferenceStoreError, ValueError) as exc:
            raise SessionError(str(exc)) from None
        value = bindings.get(self.principal_reference, "")
        if not value:
            raise SessionError("the credential reference resolved no material")
        if record.scheme == "basic":
            header = ("Authorization",
                      "Basic " + base64.b64encode(
                          value.encode("utf-8")).decode("ascii"))
        elif record.scheme == "bearer":
            header = ("Authorization", "Bearer " + value)
        elif record.scheme == "cookie":
            header = ("Cookie", value)
        else:
            raise SessionError("unsupported credential scheme")
        self._auth_headers = (header,)
        return {"principal_id": self.principal_id,
                "scheme": record.scheme,
                "material_persisted": False}

    def open_operator_login(self) -> Dict[str, Any]:
        """Open a visible isolated browser for the operator to log in.

        The agent does not type credentials, solve MFA/CAPTCHA or submit a
        form.  The operator completes the login in the window; the profile
        remains isolated and is deleted by ``close``.
        """
        self._require_open()
        chrome = _chrome_path()
        if not chrome:
            raise SessionError("Chrome/Chromium is unavailable")
        if self._interactive_process is not None and \
                self._interactive_process.poll() is None:
            raise SessionError("an operator login window is already open")
        port = _free_port()
        self._interactive_process = _launch_browser(
            chrome, self.profile, port, headless=False,
            initial_url=self.login_url)
        self._login_open = True
        self._login_port = port
        return {"principal_id": self.principal_id,
                "browser": "visible isolated profile",
                "login_url": self.login_url,
                "operator_action": ("complete login, MFA and CAPTCHA in the "
                                    "visible browser window; then close it "
                                    "and call finish_operator_login"),
                "credentials_typed_by_agent": False,
                "profile": "isolated"}

    def finish_operator_login(self) -> Dict[str, Any]:
        """Close the visible window after the operator says login is done."""
        self._require_open()
        process = self._interactive_process
        if process is None:
            raise SessionError("no operator login window is open")
        try:
            process.terminate()
            process.wait(timeout=8)
        except Exception:
            try:
                process.kill()
            except Exception:
                pass
        self._interactive_process = None
        self._login_open = False
        return {"principal_id": self.principal_id,
                "login_window": "closed",
                "profile_retained_for_validation": True}

    def _policy(self, seed_url: str, *, max_requests: int) -> BrowserPolicy:
        return BrowserPolicy(
            seed_url=seed_url,
            max_network_requests=max(1, min(int(max_requests), 60)),
            timeout_ms=self.timeout_ms,
            chrome_path=_chrome_path(),
            first_party_hosts=tuple(self.first_party_hosts),
            auth_headers=tuple(self._auth_headers),
            profile_dir=str(self.profile))

    def validate(self, endpoint_url: str) -> Dict[str, Any]:
        """Classify the session on one documented endpoint.

        Only the derived body text (12000 chars, memory only) is used to
        distinguish an authenticated application marker from a public/login
        page.  A redirect is classified as a redirect, never as success.
        """
        self._require_open()
        journey = run_browser_journey(self._policy(
            endpoint_url, max_requests=60))
        if not journey.get("executed"):
            return {"principal_id": self.principal_id,
                    "endpoint": endpoint_url,
                    "outcome": "unknown",
                    "reason": journey.get("stop_reason", "browser_failed"),
                    "effective": False,
                    "material_persisted": False}
        responses = list(journey.get("responses", {}).values())
        seed_path = urlsplit(endpoint_url).path or "/"
        redirect = next(iter(journey.get("redirects") or ()), {})
        document = {}
        if redirect:
            document = {"status": redirect.get("status", 0),
                        "url": redirect.get("url", ""),
                        "content_type": "text/html"}
        else:
            document = next(
                (r for r in responses
                 if urlsplit(str(r.get("url", ""))).path == seed_path), {})
        if not document:
            document = next((r for r in responses
                             if str(r.get("content_type", "")).startswith(
                                 "text/html")),
                            responses[0] if responses else {})
        status = int(document.get("status", 0) or 0)
        redirect = str(redirect.get("location", "") or "")
        if 300 <= status < 400 and not redirect:
            redirect = str(journey.get("final_url", "") or "")
        body_text = str((journey.get("dom") or {}).get("body_text", ""))
        result = classify_principal_response(
            reference=self.principal_reference,
            endpoint=endpoint_url,
            status_code=status,
            body_preview=body_text,
            redirect_target=redirect,
            target_host=(urlsplit(endpoint_url).hostname or ""))
        return {
            "schema_version": SESSION_SCHEMA_VERSION,
            "principal_id": self.principal_id,
            "endpoint": endpoint_url,
            "outcome": result.outcome,
            "effective": result.effective,
            "status_code": status,
            "reason": result.reason,
            "redirect_target": result.redirect_target,
            "marker": result.marker,
            "material_persisted": False,
            "cookies_persisted": False,
        }


    def observe_page(self, endpoint_url: str, *, max_network_requests: int = 60
                     ) -> Dict[str, Any]:
        """A value-free page observation for the comparison registry."""
        self._require_open()
        journey = run_browser_journey(self._policy(
            endpoint_url, max_requests=max_network_requests))
        if not journey.get("executed"):
            return {"status_code": 0, "body_digest": "",
                    "normalized_body_digest": "", "body_length": 0,
                    "target_url": endpoint_url,
                    "application_provenance": {}}
        responses = list(journey.get("responses", {}).values())
        document = next((r for r in responses
                         if str(r.get("content_type", "")).startswith(
                             "text/html")), responses[0] if responses else {})
        text = str((journey.get("dom") or {}).get("body_text", ""))
        normalized = re.sub(
            r"(?i)\b(?:nonce|csrf|xsrf|request[_-]?id|timestamp)\s*[=:]\s*"
            r"[A-Za-z0-9+/=._-]+", "<volatile>", text)
        digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
        normalized_digest = hashlib.sha256(
            normalized.encode("utf-8", "replace")).hexdigest()
        parsed = urlsplit(endpoint_url)
        canonical = "%s://%s%s" % (parsed.scheme, parsed.netloc,
                                   parsed.path or "/")
        return {
            "capability_id": "controlled_principal_object_observation",
            "target_url": canonical,
            "status_code": int(document.get("status", 0) or 0),
            "response_status": int(document.get("status", 0) or 0),
            "body_digest": digest,
            "normalized_body_digest": normalized_digest,
            "body_length": len(text),
            "content_type": str(document.get("content_type", "")),
            "structural_markers": (),
            "authorization_id": self.principal_id,
            "credential_reference": self.principal_id,
            "application_provenance": {
                "source_evidence": "browser-session:%s:%s" % (
                    self.principal_id, canonical),
                "extraction_method": "authenticated_browser_page",
                "confidence": 0.9,
                "eligibility_reason": "an authenticated, documented page "
                                      "under this principal",
                "principal_context": self.principal_id,
            },
        }

    def discover_object_parameters(self, endpoint_url: str, *,
                                   max_network_requests: int = 60
                                   ) -> Dict[str, Any]:
        """Report object-bearing request parameters without their values.

        Only names, value lengths and principal-scoped fingerprints leave the
        browser process.  A non-empty ``b_ref``/``booking_id``/``reservation``
        parameter is evidence that the account owns an object; the value
        itself is never persisted.
        """
        self._require_open()
        journey = run_browser_journey(self._policy(
            endpoint_url, max_requests=max_network_requests))
        if not journey.get("executed"):
            return {"executed": False, "object_parameters": [],
                    "stop_reason": journey.get("stop_reason", "browser_failed")}
        import re as _re
        from urllib.parse import parse_qsl, urlsplit as _urlsplit
        objectish = _re.compile(
            r"(?i)(?:^|_)(?:id|ref|reference|booking|reservation|order|trip|"
            r"transaction|payment|coupon|review|user|account)(?:$|_)")
        tracking = frozenset({
            "bundle_id", "ref_action", "request_id", "session_id", "pid",
            "stid", "sqk", "tracker_id", "user_id",
        })
        found: Dict[str, Dict[str, Any]] = {}
        for response in journey.get("responses", {}).values():
            raw = str(response.get("url", "") or "")
            parsed = _urlsplit(raw)
            for name, value in parse_qsl(parsed.query, keep_blank_values=True):
                if (not objectish.search(name) or not value
                        or name.lower() in tracking):
                    continue
                fingerprint = hashlib.sha256(
                    (self.principal_id + "\x00" + name + "\x00" +
                     value).encode("utf-8", "replace")).hexdigest()[:16]
                found.setdefault(name, {
                    "name": name,
                    "value_length": len(value),
                    "value_fingerprint": fingerprint,
                    "source_path": parsed.path[:200],
                    "present": True,
                })
            for part in parsed.path.split("/"):
                if len(part) >= 8 and (_re.fullmatch(r"[0-9]+", part) or
                                       _re.fullmatch(
                                           r"[0-9a-fA-F-]{8,}", part)):
                    fingerprint = hashlib.sha256(
                        (self.principal_id + "\x00path\x00" + part).encode(
                            "utf-8", "replace")).hexdigest()[:16]
                    found.setdefault("path_segment", {
                        "name": "path_segment",
                        "value_length": len(part),
                        "value_fingerprint": fingerprint,
                        "source_path": parsed.path[:200],
                        "present": True,
                    })
        return {"executed": True,
                "object_parameters": sorted(found.values(),
                                            key=lambda item: item["name"]),
                "material_persisted": False}

    def compare_with(self, other: "AuthenticatedBrowserSession",
                     endpoint_url: str) -> Dict[str, Any]:
        """Compare one documented page under two independent principals.

        This is a page-context comparison, not proof that the page is a
        shared object.  Callers must not promote a DELTA on a per-principal
        account page into an access-control finding.
        """
        from agent.comparison_registry import compare_observations
        left = self.observe_page(endpoint_url)
        right = other.observe_page(endpoint_url)
        result = compare_observations(left, right).to_dict()
        result["context"] = "two independent authenticated page contexts"
        result["shared_object_established"] = False
        return result

    def capture(self, endpoint_url: str, *, root: Path, asset: str,
                program_id: str, request_id: str,
                authorization_id: str,
                max_network_requests: int = 20) -> Optional[Dict[str, Any]]:
        """Read one authenticated page and derive its account surface."""
        self._require_open()
        journey = run_browser_journey(self._policy(
            endpoint_url, max_requests=max_network_requests))
        if not journey.get("executed"):
            raise SessionError(str(journey.get("detail", "browser failed")))
        return capture_browser_surface(
            root, asset=asset, program_id=program_id,
            request_id=request_id, authorization_id=authorization_id,
            capability_id="controlled_browser_discovery",
            journey=journey,
            principal_context=self.principal_id)

    def to_public_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": SESSION_SCHEMA_VERSION,
            "principal_id": self.principal_id,
            "profile": "isolated",
            "headless": bool(self.headless),
            "credential_header_present": bool(self._auth_headers),
            "operator_login_open": bool(self._login_open),
            "closed": bool(self._closed),
            "material_persisted": False,
            "cookies_persisted": False,
        }

    def close(self) -> None:
        if self._closed:
            return
        process = self._interactive_process
        if process is not None:
            try:
                process.terminate()
                process.wait(timeout=5)
            except Exception:
                try:
                    process.kill()
                except Exception:
                    pass
            self._interactive_process = None
        self._auth_headers = ()
        self._closed = True
        for attempt in range(4):
            try:
                shutil.rmtree(self.profile)
                break
            except OSError:
                if attempt == 3:
                    break
                time.sleep(0.2)
