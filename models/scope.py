from __future__ import annotations

import json
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Optional
from urllib.parse import urlsplit, urlunsplit


class AssetType(str, Enum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    IP_RANGE = "ip_range"
    URL = "url"
    PATH = "path"
    API_ENDPOINT = "api_endpoint"
    MOBILE_APP = "mobile_app"
    OTHER = "other"


class ScopeRestriction(str, Enum):
    NO_AUTH_BYPASS = "no_auth_bypass"
    NO_DDOS = "no_ddos"
    NO_SOCIAL_ENGINEERING = "no_social_engineering"
    NO_PHYSICAL_ACCESS = "no_physical_access"
    RATE_LIMITED = "rate_limited"
    OUT_OF_SCOPE_DURING_OFF_HOURS = "out_of_scope_during_off_hours"
    OTHER = "other"


SCOPE_SEMANTICS_LEGACY = 1
SCOPE_SEMANTICS_WILDCARD_V2 = 2
_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class ScopeCanonicalizationError(ValueError):
    """A scope target cannot be represented safely and deterministically."""


@dataclass(frozen=True)
class CanonicalTarget:
    hostname: str
    target_url: str
    scheme: str
    path: str
    port: Optional[int]


def _canonical_hostname(hostname: str) -> str:
    if not isinstance(hostname, str) or not hostname or hostname != hostname.strip():
        raise ScopeCanonicalizationError("hostname is required")
    if any(ord(char) > 127 for char in hostname):
        raise ScopeCanonicalizationError("unicode hostnames require an approved IDNA policy")
    host = hostname.lower()
    if host.endswith("."):
        host = host[:-1]
    if not host or host.startswith(".") or host.endswith(".") or ".." in host:
        raise ScopeCanonicalizationError("hostname has empty labels")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if len(host) > 253 or any(not _DNS_LABEL.fullmatch(label) for label in host.split(".")):
        raise ScopeCanonicalizationError("hostname is malformed")
    return host


def canonicalize_scope_target(value: str, *, require_url: bool = False) -> CanonicalTarget:
    """Parse one local hostname or credential-free HTTP(S) target.

    This performs no DNS and intentionally rejects Unicode rather than applying
    an implicit IDNA transformation.
    """
    if not isinstance(value, str) or not value or value != value.strip():
        raise ScopeCanonicalizationError("target is required")
    parsed = urlsplit(value)
    if parsed.scheme:
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or not parsed.netloc or parsed.username or parsed.password:
            raise ScopeCanonicalizationError("target URL must be credential-free HTTP(S)")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ScopeCanonicalizationError("target URL port is malformed") from exc
        hostname = _canonical_hostname(parsed.hostname or "")
        if port is not None and not (1 <= port <= 65535):
            raise ScopeCanonicalizationError("target URL port is invalid")
        effective_port = None if port in (None, 80 if scheme == "http" else 443) else port
        netloc = hostname if effective_port is None else f"{hostname}:{effective_port}"
        path = parsed.path or "/"
        return CanonicalTarget(hostname, urlunsplit((scheme, netloc, path, parsed.query, "")),
                               scheme, path, effective_port)
    if require_url or any(token in value for token in ("/", ":", "@", "?", "#")):
        raise ScopeCanonicalizationError("a concrete HTTP(S) URL is required")
    return CanonicalTarget(_canonical_hostname(value), "", "", "", None)


@dataclass(frozen=True)
class ScopeMatch:
    """One immutable, non-authorizing proof that a supplied target matched scope."""
    program_id: str
    scope_snapshot_fingerprint: str
    semantics_version: int
    matched_asset_value: str
    matched_asset_type: str
    match_kind: str
    hostname: str
    target_url: str
    scheme: str
    path: str
    port: Optional[int]

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def fingerprint(self) -> str:
        material = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass
class ScopeAsset:
    value: str
    asset_type: AssetType = AssetType.OTHER
    description: str = ""
    # Original source representation when an ingestion adapter canonicalizes a
    # safe root URL into the hostname used by the internal scope matcher.
    authoritative_value: str = ""
    # True only when ingestion recorded this URL asset as a declared API base
    # (e.g. "http://api.example.com/v3.1/") on the program's own evidence.
    # The matcher then treats its path as a same-host/scheme/port prefix.
    # A path-bearing URL that is NOT marked stays an inert literal and
    # authorizes nothing beyond its exact string, so nothing is broadened.
    is_url_base: bool = False

    def __post_init__(self):
        if isinstance(self.asset_type, str):
            self.asset_type = AssetType(self.asset_type)

    def matches(self, candidate: str, *, semantics_version: int = SCOPE_SEMANTICS_LEGACY) -> bool:
        """Check if a candidate string matches this scope asset.

        Supports exact match and trailing-wildcard (e.g. "example.com" matches
        "www.example.com").
        """
        # Legacy records intentionally retain their historical literal
        # treatment of wildcard-looking values.
        if semantics_version < SCOPE_SEMANTICS_WILDCARD_V2:
            candidate = candidate.rstrip("/")
            pattern = self.value.rstrip("/")
            if candidate == pattern:
                return True
            return candidate.endswith("." + pattern)
        try:
            host = canonicalize_scope_target(candidate).hostname
        except ScopeCanonicalizationError:
            return False
        pattern = self.value
        if pattern.startswith("*."):
            suffix = pattern[2:]
            try:
                suffix = _canonical_hostname(suffix)
            except ScopeCanonicalizationError:
                return False
            # Only the single leading-label grammar is supported.
            if pattern != "*." + suffix:
                return False
            return host.endswith("." + suffix) and host != suffix
        try:
            normalized = _canonical_hostname(pattern)
        except ScopeCanonicalizationError:
            return False
        if host == normalized:
            return True
        # Preserve existing explicit DOMAIN/SUBDOMAIN legacy behavior.
        return host.endswith("." + normalized)

    def to_dict(self) -> dict:
        data = {**asdict(self), "asset_type": self.asset_type.value}
        # Omit the declared-API-base marker at its default so records that do
        # not use it keep their canonical fingerprint byte-for-byte.  The
        # snapshot validator treats the key as optional for the same reason.
        if not data.get("is_url_base"):
            data.pop("is_url_base", None)
        return data

    @classmethod
    def from_dict(cls, data: dict) -> ScopeAsset:
        return cls(**data)


@dataclass
class Scope:
    program_id: str
    in_scope: list[ScopeAsset] = field(default_factory=list)
    out_of_scope: list[ScopeAsset] = field(default_factory=list)
    allowed_types: list[AssetType] = field(default_factory=list)
    restrictions: list[ScopeRestriction] = field(default_factory=list)
    testing_limitations: list[str] = field(default_factory=list)
    notes: str = ""
    source: str = ""
    last_validated: Optional[str] = None
    semantics_version: int = SCOPE_SEMANTICS_LEGACY

    def __post_init__(self):
        self.in_scope = [
            a if isinstance(a, ScopeAsset) else ScopeAsset(**a) for a in self.in_scope
        ]
        self.out_of_scope = [
            a if isinstance(a, ScopeAsset) else ScopeAsset(**a) for a in self.out_of_scope
        ]
        self.allowed_types = [
            t if isinstance(t, AssetType) else AssetType(t) for t in self.allowed_types
        ]
        self.restrictions = [
            r if isinstance(r, ScopeRestriction) else ScopeRestriction(r)
            for r in self.restrictions
        ]
        if self.semantics_version not in (SCOPE_SEMANTICS_LEGACY, SCOPE_SEMANTICS_WILDCARD_V2):
            raise ValueError("unsupported scope semantics version")

    def touch_validated(self) -> None:
        self.last_validated = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict:
        return {
            "program_id": self.program_id,
            "in_scope": [a.to_dict() for a in self.in_scope],
            "out_of_scope": [a.to_dict() for a in self.out_of_scope],
            "allowed_types": [t.value for t in self.allowed_types],
            "restrictions": [r.value for r in self.restrictions],
            "testing_limitations": self.testing_limitations,
            "notes": self.notes,
            "source": self.source,
            "last_validated": self.last_validated,
            "semantics_version": self.semantics_version,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> Scope:
        return cls(**data)

    @classmethod
    def from_json(cls, json_str: str) -> Scope:
        return cls.from_dict(json.loads(json_str))
