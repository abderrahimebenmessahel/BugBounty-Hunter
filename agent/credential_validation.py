"""Classify one principal reference against one documented endpoint.

The campaign may use a principal reference elsewhere only after it has
established, on ONE endpoint, which of four things the response actually
shows:

* the session is invalid or expired;
* the endpoint is public (the response is the same without a principal);
* the endpoint issued a canonical redirect (not authentication);
* the principal is effective (authenticated application content).

Only the last state enables a principal differential, and only when the
same object-bearing path is established by application evidence.  This
module is pure: it reads response facts the campaign already retained and
never issues a request, never reads a credential value, and never echoes
the reference.

It deliberately does not treat a 200 as "authenticated": a public login
page is a 200.  The classification requires a positive authenticated
marker in the retained response body preview or headers, plus the absence
of a login-form marker.
"""

from __future__ import annotations

import dataclasses
import re
from typing import Any, Mapping, Optional

__all__ = ["PrincipalValidation", "ValidationOutcome",
           "classify_principal_response"]

_AUTH_MARKERS = (
    "sign out", "signout", "log out", "logout", "my account",
    "account settings", "dashboard", "profile", "signed in as",
    # Booking serves localized account chrome.  These are the same positive
    # markers in the locales observed on the authenticated landing pages.
    "mon compte", "mes réservations", "déconnexion", "se déconnecter",
    "mi cuenta", "mis reservas", "cerrar sesión",
    "mein konto", "abmelden", "il mio account", "esci",
)
_LOGIN_MARKERS = (
    "sign in", "signin", "log in", "login", "create account",
    "forgot password", "password", "email address",
)
_LOGIN_PATH = re.compile(
    r"(?i)(?:^|/)(?:login|log-in|signin|sign-in|auth|oauth|sso)(?:/|$|\\?)")


class ValidationOutcome(str):
    pass


AUTHENTICATED_EFFECTIVE = "authenticated_effective"
INVALID_OR_EXPIRED_SESSION = "invalid_or_expired_session"
PUBLIC_RESPONSE = "public_response"
CANONICAL_REDIRECT = "canonical_redirect"
NO_CREDENTIAL_REFERENCE = "no_credential_reference"
UNKNOWN = "unknown"


@dataclasses.dataclass(frozen=True)
class PrincipalValidation:
    reference: str
    endpoint: str
    outcome: str
    status_code: int
    reason: str
    redirect_target: str = ""
    marker: str = ""
    evidence: Mapping[str, Any] = dataclasses.field(default_factory=dict)

    @property
    def effective(self) -> bool:
        return self.outcome == AUTHENTICATED_EFFECTIVE

    def to_dict(self) -> dict:
        return {
            "reference": self.reference[:128],
            "endpoint": self.endpoint[:512],
            "outcome": self.outcome,
            "status_code": int(self.status_code or 0),
            "reason": self.reason[:500],
            "redirect_target": self.redirect_target[:512],
            "marker": self.marker[:80],
            "evidence": dict(self.evidence),
            "effective": self.effective,
        }


def _contains(text: str, markers: tuple) -> str:
    lowered = str(text or "").lower()
    for marker in markers:
        if marker in lowered:
            return marker
    return ""


def classify_principal_response(
        *, reference: str, endpoint: str, status_code: int,
        body_preview: str = "", redirect_target: str = "",
        target_host: str = "",
) -> PrincipalValidation:
    """Classify ONE retained response; never request anything."""
    reference = str(reference or "").strip()
    endpoint = str(endpoint or "").strip()
    if not reference:
        return PrincipalValidation(
            reference="", endpoint=endpoint,
            outcome=NO_CREDENTIAL_REFERENCE, status_code=int(status_code or 0),
            reason="no principal reference was supplied, so no authentication "
                   "can be attributed to this response")
    status = int(status_code or 0)
    # A credential-bearing header or cookie never reaches this function by
    # the retention contract; the body preview is credential-screened too.
    if 300 <= status < 400:
        location = str(redirect_target or "")
        try:
            from urllib.parse import urlsplit
            parsed = urlsplit(location)
            same_host = (not parsed.hostname or
                         parsed.hostname.lower() == target_host.lower())
            path = parsed.path or "/"
        except ValueError:
            same_host = False
            path = ""
        if path and not _LOGIN_PATH.search(path):
            return PrincipalValidation(
                reference=reference, endpoint=endpoint,
                outcome=CANONICAL_REDIRECT, status_code=status,
                reason="a redirect that does not name a login/authorization "
                       "path, not an authenticated response; a redirect is "
                       "not evidence that the principal is effective",
                redirect_target=location)
        return PrincipalValidation(
            reference=reference, endpoint=endpoint,
            outcome=INVALID_OR_EXPIRED_SESSION, status_code=status,
            reason="the endpoint redirects toward a login/authorization path; "
                   "the supplied session is invalid or expired",
            redirect_target=location)
    if status in (401, 403):
        return PrincipalValidation(
            reference=reference, endpoint=endpoint,
            outcome=INVALID_OR_EXPIRED_SESSION, status_code=status,
            reason="the endpoint refused the principal with an "
                   "authentication/authorization status")
    if status < 200 or status >= 300:
        return PrincipalValidation(
            reference=reference, endpoint=endpoint, outcome=UNKNOWN,
            status_code=status,
            reason="the response is not a comparable application response")
    auth_marker = _contains(body_preview, _AUTH_MARKERS)
    login_marker = _contains(body_preview, _LOGIN_MARKERS)
    if auth_marker and not login_marker:
        return PrincipalValidation(
            reference=reference, endpoint=endpoint,
            outcome=AUTHENTICATED_EFFECTIVE, status_code=status,
            reason="the response carries an authenticated-application marker "
                   "and no login-form marker", marker=auth_marker)
    if login_marker or not auth_marker:
        return PrincipalValidation(
            reference=reference, endpoint=endpoint,
            outcome=PUBLIC_RESPONSE, status_code=status,
            reason="the response is a public/login surface; a 200 alone "
                   "establishes no effective principal",
            marker=login_marker)
