"""Phase 31.1: Live Scope Gate — deterministic per-request validation.

Every live request MUST pass this gate before network execution.
Validates: scheme, hostname, port, path, method, userinfo/authority
confusion, traversal, redirect destinations. Reuses the authorization
model's decisions; never weakens the existing ScopeValidator (which
still runs inside the adapters at execution time — this gate is the
deterministic pre-flight check on the AUTHORIZATION object's terms).

FAIL-CLOSED: any ambiguity, mismatch, or missing field refuses the
request with a typed error.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional
from urllib.parse import unquote, urlparse

from agent.live_authorization import (
    LiveAuthorization, LiveAuthError, RedirectPolicy)

__all__ = [
    "LiveScopeGateError",
    "LiveRequestDecision",
    "validate_live_request",
    "validate_redirect_destination",
]

_REQUEST_ID_RE = None  # no regex precompile needed; urlparse suffices


class LiveScopeGateError(ValueError):
    """Fail-closed live-request rejection."""


@dataclass(frozen=True)
class LiveRequestDecision:
    """Deterministic decision for one live request (immutable)."""
    authorized: bool
    reason: str
    auth_id: str
    target: str
    method: str

    def to_dict(self) -> dict:
        return {
            "authorized": self.authorized,
            "reason": self.reason,
            "auth_id": self.auth_id,
            "target": self.target,
            "method": self.method,
        }


def validate_live_request(auth: LiveAuthorization, url: str,
                          method: str) -> LiveRequestDecision:
    """Validate one live request against the authorization object.

    Refuses (returns authorized=False) on any mismatch; raises
    LiveScopeGateError only for malformed INPUT (url/method not
    strings). The decision object is the deterministic record."""
    if not isinstance(auth, LiveAuthorization):
        raise LiveScopeGateError("auth must be a LiveAuthorization")
    if not isinstance(url, str) or not url.strip():
        raise LiveScopeGateError("url must be a non-empty string")
    if not isinstance(method, str) or not method.strip():
        raise LiveScopeGateError("method must be a non-empty string")

    method_up = method.strip().upper()
    target = url.strip()

    # 1. Scheme: HTTPS only for live validation
    try:
        parsed = urlparse(target)
        parsed_port = parsed.port
    except (TypeError, ValueError):
        return LiveRequestDecision(
            authorized=False, reason="malformed URL authority or port",
            auth_id=auth.auth_id, target=target, method=method_up)
    if parsed.scheme != auth.scheme:
        return LiveRequestDecision(
            authorized=False,
            reason=(f"scheme {parsed.scheme!r} != authorized "
                    f"{auth.scheme!r} (protocol downgrade/refused)"),
            auth_id=auth.auth_id, target=target, method=method_up)

    # 2. Hostname: exact match (case-insensitive), no userinfo/port tricks
    host = (parsed.hostname or "").lower()
    if not host:
        return LiveRequestDecision(
            authorized=False, reason="no resolvable hostname",
            auth_id=auth.auth_id, target=target, method=method_up)
    if parsed.username or parsed.password:
        return LiveRequestDecision(
            authorized=False,
            reason="userinfo embedded in URL (credential confusion refused)",
            auth_id=auth.auth_id, target=target, method=method_up)
    if host != auth.hostname:
        return LiveRequestDecision(
            authorized=False,
            reason=(f"hostname {host!r} != authorized "
                    f"{auth.hostname!r} (hostname confusion refused)"),
            auth_id=auth.auth_id, target=target, method=method_up)

    # 3. Port: must be in the authorized set (default 443 when absent)
    port = parsed_port if parsed_port is not None else (
        443 if parsed.scheme == "https" else 80)
    if port not in auth.ports:
        return LiveRequestDecision(
            authorized=False,
            reason=f"port {port} not in authorized set {sorted(auth.ports)}",
            auth_id=auth.auth_id, target=target, method=method_up)

    # 4. Path: must be under one of the allowed path prefixes
    path = parsed.path or "/"
    # Reject both literal and percent-encoded traversal.  Decode repeatedly
    # to close double-encoding ambiguities before the prefix comparison.
    decoded_path = path
    for _ in range(3):
        next_path = unquote(decoded_path)
        if next_path == decoded_path:
            break
        decoded_path = next_path
    if ".." in decoded_path or "\\" in decoded_path:
        return LiveRequestDecision(
            authorized=False, reason="path traversal or separator ambiguity refused",
            auth_id=auth.auth_id, target=target, method=method_up)
    matched = any(
        path == allowed or path.startswith(allowed.rstrip("/") + "/")
        or allowed == "/"
        for allowed in auth.allowed_paths)
    if not matched:
        return LiveRequestDecision(
            authorized=False,
            reason=(f"path {path!r} not under any allowed path prefix "
                    f"{list(auth.allowed_paths)}"),
            auth_id=auth.auth_id, target=target, method=method_up)

    # 5. Method: must be explicitly permitted
    if method_up not in auth.permitted_methods:
        return LiveRequestDecision(
            authorized=False,
            reason=f"method {method_up!r} not in permitted methods "
                   f"{sorted(auth.permitted_methods)}",
            auth_id=auth.auth_id, target=target, method=method_up)

    # 6. Expiration (if the authorization declared a window)
    if auth.expiration_epoch is not None:
        import time
        if time.time() > auth.expiration_epoch:
            return LiveRequestDecision(
                authorized=False, reason="authorization expired",
                auth_id=auth.auth_id, target=target, method=method_up)

    return LiveRequestDecision(
        authorized=True, reason="authorized (all checks passed)",
        auth_id=auth.auth_id, target=target, method=method_up)


def validate_redirect_destination(auth: LiveAuthorization, redirect_url: str,
                                  original_url: str,
                                  ) -> LiveRequestDecision:
    """Validate a redirect destination against the authorization.

    REFUSE policy: any redirect is refused outright. SAME_HOST_ONLY: the
    destination must pass the same host/scheme/port checks (path may
    differ). A redirect to a different scheme/host/port is refused."""
    if not isinstance(redirect_url, str) or not redirect_url.strip():
        raise LiveScopeGateError("redirect_url must be a non-empty string")

    if auth.redirect_policy is RedirectPolicy.REFUSE:
        return LiveRequestDecision(
            authorized=False,
            reason="redirect policy is REFUSE; redirects are never followed",
            auth_id=auth.auth_id, target=redirect_url, method="GET")

    # SAME_HOST_ONLY: validate destination under the same authorization,
    # reusing the full request validation (scheme/host/port/path/method).
    return validate_live_request(auth, redirect_url, "GET")
