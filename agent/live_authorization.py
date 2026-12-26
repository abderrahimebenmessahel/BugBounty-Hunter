"""Phase 31.0: Deterministic Live Authorization Model.

A live test requires an explicit `LiveAuthorization` object containing:
authorized target/hostname/scheme/ports/paths/methods, permitted
capability, request budget, redirect policy, credential policy, test-case
identifier, human approval state, authorization provenance, and an
expiration/test window.

FAIL-CLOSED: absent, ambiguous, malformed, expired, or inconsistent
authorization is rejected at validation time. The model REUSES existing
project primitives (RequiredAuthorization values; ScopeValidator
semantics at the gate layer) — no second authorization system.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import FrozenSet, Optional, Tuple

__all__ = [
    "LIVE_AUTH_SCHEMA_VERSION",
    "LiveAuthError",
    "RedirectPolicy",
    "CredentialPolicy",
    "LiveAuthorization",
    "validate_live_authorization",
]

LIVE_AUTH_SCHEMA_VERSION = "bbh-live-auth-v1"

_VALID_SCHEMES = frozenset({"https"})  # live validation is HTTPS-only
_MAX_PORTS = frozenset({80, 443, 8080, 8443})
_HOSTNAME_RE = re.compile(
    r"^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?"
    r"(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)+$")


class LiveAuthError(ValueError):
    """Fail-closed live authorization rejection."""


class RedirectPolicy(str, Enum):
    """Redirect handling for live requests. REFUSE is the safe default
    (redirects can leave authorized scope)."""
    REFUSE = "refuse"
    SAME_HOST_ONLY = "same_host_only"


class CredentialPolicy(str, Enum):
    """Credential handling for live requests."""
    NONE = "none"                    # no credentials attached (default)
    AUTHORIZED_INPUT_ONLY = "authorized_input_only"  # via existing registry


@dataclass(frozen=True)
class LiveAuthorization:
    """Frozen live authorization object (the operator supplies every
    field explicitly; nothing is discovered)."""
    auth_id: str                     # deterministic content digest
    program_id: str
    test_case_id: str
    capability: str                  # permitted capability (route name)
    hostname: str                    # authorized hostname (exact)
    scheme: str                      # "https" only for live
    ports: FrozenSet[int]            # authorized ports
    allowed_paths: Tuple[str, ...]   # path prefixes (exact-prefix match)
    permitted_methods: FrozenSet[str]
    max_requests: int
    redirect_policy: RedirectPolicy
    credential_policy: CredentialPolicy
    human_approval_recorded: bool
    authorization_reference: str     # human authorization reference
    expiration_epoch: int            # explicit, finite authorization window
    credential_reference: Optional[str] = None  # opaque metadata only; never material

    def to_dict(self) -> dict:
        data = {
            "schema_version": LIVE_AUTH_SCHEMA_VERSION,
            "auth_id": self.auth_id,
            "program_id": self.program_id,
            "test_case_id": self.test_case_id,
            "capability": self.capability,
            "hostname": self.hostname,
            "scheme": self.scheme,
            "ports": sorted(self.ports),
            "allowed_paths": list(self.allowed_paths),
            "permitted_methods": sorted(self.permitted_methods),
            "max_requests": self.max_requests,
            "redirect_policy": self.redirect_policy.value,
            "credential_policy": self.credential_policy.value,
            "human_approval_recorded": self.human_approval_recorded,
            "authorization_reference": self.authorization_reference,
            "expiration_epoch": self.expiration_epoch,
        }
        # Preserve the historical NONE serialization exactly.  The metadata
        # field exists only for the explicitly authenticated capability.
        if self.credential_reference is not None:
            data["credential_reference"] = self.credential_reference
        return data


def _auth_id(program_id: str, test_case_id: str, hostname: str,
             capability: str, authorization_reference: str,
             credential_reference: Optional[str] = None) -> str:
    import hashlib
    parts = [
        LIVE_AUTH_SCHEMA_VERSION, program_id, test_case_id, hostname,
        capability, authorization_reference,
    ]
    # Preserve the historical NONE identity exactly; an authenticated
    # authorization binds its non-secret reference into its own identity.
    if credential_reference is not None:
        parts.append(credential_reference)
    canonical = "|".join(parts)
    return "lauth-" + hashlib.sha256(
        canonical.encode("utf-8", errors="replace")).hexdigest()[:16]


def validate_live_authorization(
    program_id: str,
    test_case_id: str,
    capability: str,
    hostname: str,
    authorization_reference: str,
    allowed_paths: Tuple[str, ...] = ("/",),
    ports: FrozenSet[int] = frozenset({443}),
    permitted_methods: FrozenSet[str] = frozenset({"GET"}),
    max_requests: int = 2,
    redirect_policy: RedirectPolicy = RedirectPolicy.REFUSE,
    credential_policy: CredentialPolicy = CredentialPolicy.NONE,
    credential_reference: Optional[str] = None,
    human_approval_recorded: bool = False,
    expiration_epoch: Optional[int] = None,
    current_epoch: Optional[int] = None,
) -> LiveAuthorization:
    """Build + validate a LiveAuthorization. Fail-closed on every
    absent/ambiguous/malformed/expired field. The human approval state
    is recorded as supplied — the EXECUTION gate (existing per-TC
    approval) independently enforces approval before any request."""
    if not program_id or not program_id.strip():
        raise LiveAuthError("program_id is required")
    if not test_case_id or not test_case_id.strip():
        raise LiveAuthError("test_case_id is required")
    if not capability or not capability.strip():
        raise LiveAuthError("capability is required")
    if not authorization_reference or not authorization_reference.strip():
        raise LiveAuthError(
            "authorization_reference is required (live validation without "
            "a human authorization reference is refused)")
    if not human_approval_recorded:
        raise LiveAuthError(
            "human_approval_recorded must be True for live validation; "
            "live execution without recorded human approval is refused")

    host = hostname.strip().lower().rstrip(".")
    if not host or ":" in host or "@" in host or "%" in host:
        raise LiveAuthError(
            f"hostname {hostname!r} is malformed or contains "
            "port/userinfo/percent-encoding (ambiguous authority refused)")
    if not _HOSTNAME_RE.match(host):
        raise LiveAuthError(f"hostname {host!r} is not a valid FQDN")

    if (not isinstance(allowed_paths, tuple) or not allowed_paths
            or any(not isinstance(p, str) for p in allowed_paths)):
        raise LiveAuthError("at least one allowed path is required")
    for p in allowed_paths:
        if not isinstance(p, str) or not p.startswith("/"):
            raise LiveAuthError(
                f"allowed path {p!r} must start with '/' (path-anchored)")
        if ".." in p:
            raise LiveAuthError(
                f"allowed path {p!r} contains traversal (refused)")

    if not isinstance(ports, frozenset) or not ports:
        raise LiveAuthError("at least one authorized port is required")
    for port in ports:
        if isinstance(port, bool) or not isinstance(port, int) or port not in _MAX_PORTS:
            raise LiveAuthError(
                f"port {port} is not in the authorized port set "
                f"{sorted(_MAX_PORTS)}")

    scheme = "https"

    if not isinstance(permitted_methods, frozenset) or not permitted_methods:
        raise LiveAuthError("at least one permitted method is required")
    for method in permitted_methods:
        if method not in ("GET", "HEAD"):
            raise LiveAuthError(
                f"method {method!r} is not permitted for live validation "
                "(read-only GET/HEAD only in this authorization model)")
    if isinstance(max_requests, bool) or not isinstance(max_requests, int) or max_requests < 1 or max_requests > 10:
        raise LiveAuthError("max_requests outside [1, 10]")
    if not isinstance(credential_policy, CredentialPolicy):
        raise LiveAuthError("credential_policy must be a CredentialPolicy")
    if credential_policy is CredentialPolicy.NONE:
        if credential_reference is not None:
            raise LiveAuthError("CredentialPolicy.NONE cannot carry a credential reference")
    elif credential_policy is CredentialPolicy.AUTHORIZED_INPUT_ONLY:
        try:
            from agent.credential_boundary import validate_opaque_credential_reference
            validate_opaque_credential_reference(credential_reference)
        except Exception:
            raise LiveAuthError(
                "AUTHORIZED_INPUT_ONLY requires a bounded opaque credential reference")

    # Live authority must have a finite test window.  An omitted or stale
    # timestamp is not an authorization; accepting either would leave a
    # reusable, indefinite capability after the operator's intended window.
    if isinstance(expiration_epoch, bool) or not isinstance(expiration_epoch, int):
        raise LiveAuthError("a finite integer expiration_epoch is required")
    if current_epoch is None:
        import time
        current_epoch = int(time.time())
    if isinstance(current_epoch, bool) or not isinstance(current_epoch, int):
        raise LiveAuthError("current_epoch must be an integer when supplied")
    if current_epoch >= expiration_epoch:
        raise LiveAuthError(
            "authorization expired (current epoch at or beyond expiration)")

    return LiveAuthorization(
        auth_id=_auth_id(program_id, test_case_id, host, capability,
                         authorization_reference, credential_reference),
        program_id=program_id,
        test_case_id=test_case_id,
        capability=capability,
        hostname=host,
        scheme=scheme,
        ports=frozenset(ports),
        allowed_paths=tuple(allowed_paths),
        permitted_methods=frozenset(permitted_methods),
        max_requests=max_requests,
        redirect_policy=redirect_policy,
        credential_policy=credential_policy,
        human_approval_recorded=human_approval_recorded,
        authorization_reference=authorization_reference,
        expiration_epoch=expiration_epoch,
        credential_reference=credential_reference,
    )
