"""Pure validation helpers for the Phase 64 campaign driver.

These helpers intentionally perform no I/O.  They keep the campaign's
platform response parsing and target construction deterministic before any
authorization or transport path is reached.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit, urlunsplit


def canonical_campaign_target(value: str) -> str:
    """Return one URL representation without wrapping an existing URL.

    A bare host is made an HTTPS root URL.  An already URL-shaped target is
    parsed once and reassembled; it is never prefixed with a second scheme.
    Scope validation remains the authority for whether the resulting target
    is allowed.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError("campaign target must be a non-empty string")
    candidate = value.strip()
    if not candidate.startswith(("http://", "https://")):
        candidate = "https://" + candidate
    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        raise ValueError("campaign target is malformed") from exc
    if (parts.scheme not in ("http", "https") or not parts.hostname
            or parts.username or parts.password
            or parts.hostname.lower() in {"http", "https"}):
        raise ValueError("campaign target is malformed")
    path = parts.path or "/"
    if path.startswith("//"):
        raise ValueError("campaign target is malformed")
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path,
                       parts.query, parts.fragment))


def program_identity(payload: Any) -> tuple[str, str]:
    """Extract program identity from one HackerOne response fail-closed."""
    if not isinstance(payload, dict):
        raise ValueError("program payload must be an object")
    attrs = payload.get("attributes")
    program_id = payload.get("id")
    if not isinstance(attrs, dict) or not isinstance(program_id, (str, int)):
        raise ValueError("program payload lacks identity or attributes")
    submission_state = attrs.get("submission_state")
    if not isinstance(submission_state, str):
        raise ValueError("program payload lacks submission_state")
    return str(program_id), submission_state
