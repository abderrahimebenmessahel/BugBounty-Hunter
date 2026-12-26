from __future__ import annotations

from enum import Enum
from typing import Optional

import hashlib
import json
from urllib.parse import urlsplit

from models.scope import (
    Scope, ScopeAsset, AssetType, ScopeMatch, CanonicalTarget,
    ScopeCanonicalizationError, canonicalize_scope_target,
)


class AuthorizationResult(Enum):
    AUTHORIZED = "authorized"
    NOT_AUTHORIZED = "not_authorized"
    MISSING_SCOPE = "missing_scope"


class ScopeValidator:
    """Strict, fail-closed scope validator.

    Every network action in the future system MUST pass through this validator
    before any request is made.

    Rules:
    - If no scope is loaded for the program, return MISSING_SCOPE.
    - If the candidate matches any out-of-scope asset, return NOT_AUTHORIZED.
    - If the candidate matches any in-scope asset, return AUTHORIZED.
    - If the candidate matches nothing, return NOT_AUTHORIZED.

    This means: if an asset cannot be positively established as in-scope,
    it is NOT AUTHORIZED.  Never default to authorization.
    """

    def __init__(self) -> None:
        self._scopes: dict[str, Scope] = {}

    def load_scope(self, scope: Scope) -> None:
        self._scopes[scope.program_id] = scope

    def load_scope_from_dict(self, program_id: str, data: dict) -> None:
        self._scopes[program_id] = Scope.from_dict(data)

    def get_scope(self, program_id: str) -> Optional[Scope]:
        return self._scopes.get(program_id)

    def validate(
        self,
        program_id: str,
        candidate: str,
    ) -> AuthorizationResult:
        """Check whether *candidate* is authorized under the given program's scope.

        Operates only on locally loaded scope data.
        """
        return (AuthorizationResult.AUTHORIZED if self.match(program_id, candidate)
                else (AuthorizationResult.MISSING_SCOPE if program_id not in self._scopes
                      else AuthorizationResult.NOT_AUTHORIZED))

    def validate_url(
        self,
        program_id: str,
        candidate: str,
    ) -> AuthorizationResult:
        """Authorize a full URL, honouring path-scoped assets.

        ``validate`` is hostname-only and stays exactly as it was: every
        existing caller and every existing test keeps its answer, because a
        hostname has no path to misconstrue.  A program that publishes a PATH
        (``example.com/account/*``) needs the path honoured, and the
        hostname-only call structurally cannot -- which is why Booking.com's
        own ``www.booking.com/bbmanage/*`` authorized nothing, under either
        scope semantics version.

        For a scope with no path-scoped assets this returns exactly what
        ``validate`` returns, so nothing is widened by using it.
        """
        return (AuthorizationResult.AUTHORIZED
                if self.match(program_id, candidate, require_url=True)
                else (AuthorizationResult.MISSING_SCOPE if program_id not in self._scopes
                      else AuthorizationResult.NOT_AUTHORIZED))

    def match(self, program_id: str, candidate: str, *, require_url: bool = False) -> Optional[ScopeMatch]:
        """Return a proof for one supplied target, or ``None`` fail-closed.

        Version 1 keeps historical text matching. Version 2 uses the approved
        hostname grammar and never turns scope into target discovery.
        """
        scope = self._scopes.get(program_id)
        if scope is None:
            return None
        if scope.semantics_version >= 2:
            try:
                target = canonicalize_scope_target(candidate, require_url=require_url)
            except ScopeCanonicalizationError:
                return None
            candidate_value = target.hostname
# An ambiguous wildcard-looking exclusion must never be silently
            # weakened into a non-match: it blocks v2 authorization until
            # the authoritative record is clarified.
            #
            # A value that DECLARES a path is not ambiguous: it is a
            # readable path scope, and it is honoured as one -- it excludes
            # exactly that path and nothing else.  Reading it as ambiguous
            # blocked the whole program instead, which is how a single
            # published exclusion ("www.booking.com/bbmanage/*") took
            # every other scope asset with it.
            if any("*" in asset.value and not _is_valid_wildcard(asset.value)
                   and _path_prefix_base(asset) is None
                   for asset in scope.out_of_scope):
                return None
        else:
            target = CanonicalTarget(candidate.rstrip("/"), candidate, "", "", None)
            if require_url:
                # A URL-carrying authorization is matched by its HOST, never
                # by its raw text.  Version 1's historical text matching let
                # a URL's PATH component impersonate a scope entry: a
                # candidate like ``https://evil.example/.com.tinder``
                # suffix-matched the in-scope asset ``com.tinder`` (type
                # ``other``), so an out-of-scope host with a crafted path
                # passed the scope gate.  (Census of the persisted records
                # at the time of that fix: 54 of 81 with semantics_version
                # 1 and 387 ``other``-typed assets.  The 2026-11-19 census
                # is 138 explicit-v1 records of 221 files, 9 scope-bearing
                # records without a version key, 7 at v2 -- the argument is
                # unchanged; the numbers date the comment.)
                #
                # Canonicalizing and matching the hostname is exactly what
                # version 2 does, is strictly MORE fail-closed than the raw
                # string, and cannot weaken any existing decision: a
                # legitimate in-scope URL still matches by its host, and a
                # bare-host candidate (which has no host to speak of when a
                # URL is required) fails closed rather than matching text.
                try:
                    target = canonicalize_scope_target(candidate,
                                                       require_url=True)
                except ScopeCanonicalizationError:
                    return None
                candidate_value = target.hostname
            else:
                candidate_value = candidate.rstrip("/")
        def asset_matches(asset: ScopeAsset) -> bool:
            # A value carrying a PATH is path-scoped, whatever asset_type the
            # record gave it.  A program publishes "example.com/account/*" as
            # plainly as it publishes "https://api.example.com/v3.1/", and
            # routing the former through the hostname contract is what left it
            # authorising nothing -- Booking.com's own
            # "www.booking.com/bbmanage/*" was authorized nowhere, under either
            # scope semantics version, for exactly this reason.
            #
            # Host values (no path) never reach here and keep their existing,
            # path-blind contract unchanged.
            base = _path_prefix_base(asset)
            if base is not None:
                if candidate == asset.value:
                    return True
                try:
                    supplied = canonicalize_scope_target(candidate,
                                                         require_url=True)
                except ScopeCanonicalizationError:
                    return False
                hostname, scheme, port, prefix = base
                if scheme is not None and supplied.scheme != scheme:
                    return False
                if port is not None:
                    if supplied.port != port:
                        return False
                elif supplied.port is not None and supplied.port != 443:
                    # The asset declares no port, so the port must be the
                    # scheme's implicit default.  Accepting any port here would
                    # let :9999 carry a path the program never authorised.
                    return False
                if hostname is None:
                    # A wildcard host: the path must sit under the prefix AND
                    # the host must satisfy the same single-label grammar the
                    # host contract uses.  A path alone must never authorise a
                    # host the wildcard does not cover.
                    host = _canonical_hostname_strict(supplied.hostname)
                    if host is None or not host.endswith("." + _wildcard_suffix(asset.value)):
                        return False
                elif supplied.hostname != hostname:
                    return False
                return _path_under(supplied.path, prefix)

            # URL assets are concrete authoritative records.  They are never
            # expanded by hostname dot-boundary matching; DOMAIN/SUBDOMAIN
            # assets retain their existing matching contract.
            if asset.asset_type is AssetType.URL:
                # A path-bearing URL asset that ingestion explicitly recorded
                # as a declared API base (e.g. "http://api.example.com/v3.1/")
                # authorises endpoints under that path on that host, and
                # nothing else.  Matching it only to its literal string would
                # leave the entire declared API surface unauthorized, so the
                # base is honoured as a same-host, same-scheme path prefix.
                # A path-bearing URL that is NOT marked is never treated this
                # way: it stays an inert exact-match literal and authorizes
                # nothing beyond itself, preserving the fail-closed contract.
                base = _url_base_prefix(asset.value) if asset.is_url_base else None
                if base is not None:
                    if candidate == asset.value:
                        return True
                    try:
                        supplied = canonicalize_scope_target(candidate,
                                                             require_url=True)
                    except ScopeCanonicalizationError:
                        return False
                    return (supplied.hostname == base[0]
                            and supplied.scheme in base[1]
                            and supplied.port == base[2]
                            and _path_under(supplied.path, base[3]))
                if asset.authoritative_value:
                    if candidate == asset.value:
                        return True
                    try:
                        # Fragments are never a scope-bearing part of the
                        # normalized-root compatibility route.  Reject before
                        # canonicalization, which otherwise intentionally
                        # drops fragments from URL identity.
                        if urlsplit(candidate).fragment:
                            return False
                        authoritative = canonicalize_scope_target(
                            asset.authoritative_value, require_url=True)
                        supplied = canonicalize_scope_target(candidate, require_url=True)
                    except ScopeCanonicalizationError:
                        return False
                    return authoritative.target_url == supplied.target_url
                return asset.value.rstrip("/") == candidate_value
            return asset.matches(candidate_value, semantics_version=scope.semantics_version)

        exclusions = [asset for asset in scope.out_of_scope if asset_matches(asset)]
        if exclusions:
            return None
        matches = [asset for asset in scope.in_scope
                   if asset_matches(asset)
                   and (not scope.allowed_types or asset.asset_type in scope.allowed_types)]
        if not matches:
            return None
        if scope.semantics_version >= 2:
            # Exact takes precedence; otherwise select the longest suffix.
            def rank(asset: ScopeAsset):
                wildcard = asset.value.startswith("*.")
                return (0 if wildcard else 1, len(asset.value))
            top = max(rank(asset) for asset in matches)
            selected = [asset for asset in matches if rank(asset) == top]
            if len(selected) != 1:
                return None
            asset = selected[0]
            kind = "wildcard_subdomain" if asset.value.startswith("*.") else "exact_host"
            # The SAME canonical identity digest every other scope consumer
            # uses.  An inline sha256 over the full payload made THIS site
            # drift from the snapshot's digest, which is what refused the
            # observed-link records' pin in the 2026-11-09 repair.  The import
            # is deliberate INLINE: a module-level one creates a cycle
            # (scope_validator -> phase64 -> ... -> ingestion.transport),
            # which is what made the first two attempts at this fix look like
            # they broke hundreds of tests.
            from agent.phase64_campaign_integrity import scope_fingerprint
            snapshot = scope_fingerprint(scope)
            return ScopeMatch(program_id, snapshot, scope.semantics_version, asset.value,
                              asset.asset_type.value, kind, target.hostname, target.target_url,
                              target.scheme, target.path, target.port)
        # Preserve v1's first-match behavior; it has no new wildcard provenance.
        asset = matches[0]
        return ScopeMatch(program_id, "", scope.semantics_version, asset.value,
                          asset.asset_type.value, "legacy", target.hostname,
                          target.target_url, target.scheme, target.path, target.port)

    def clear(self) -> None:
        self._scopes.clear()


def _is_valid_wildcard(value: str) -> bool:
    if not isinstance(value, str) or not value.startswith("*."):
        return False
    try:
        from models.scope import canonicalize_scope_target
        suffix = canonicalize_scope_target(value[2:]).hostname
    except Exception:
        return False
    return value == "*." + suffix


def _wildcard_suffix(value: str) -> str:
    """The bare domain a ``*.`` prefixed path asset covers."""
    text = value.strip()
    if not text.endswith("/*"):
        return ""
    host = text[:-2].split("/", 1)[0].lower()
    return host[2:] if host.startswith("*.") else ""


def _canonical_hostname_strict(hostname: str) -> Optional[str]:
    """A canonical hostname, or None when it is not a usable one.

    Reuses the scope model's own grammar so a path asset's host cannot be
    accepted in a shape the host contract would refuse.
    """
    try:
        from models.scope import _canonical_hostname
        return _canonical_hostname(hostname)
    except Exception:
        return None


def _path_prefix_base(asset: Any) -> Optional[tuple]:
    """Recognise a path-scoped asset, in either of the two ways one is declared.

    The scope model has four shapes, and an asset says which one it is in TWO
    places, so both are honoured:

    1. **The asset_type.**  ``AssetType.PATH`` and ``AssetType.API_ENDPOINT``
       are the model's own vocabulary for this and have existed unused.  A
       record typed ``path`` with the value ``example.com/account`` is a path
       asset because it says so.
    2. **The value's shape.**  A program publishes a path with a trailing
       wildcard -- ``example.com/account/*``.  Booking.com records its own
       booking-management surface exactly that way, typed ``other``, and the
       value's shape is unambiguous: ``github.com/coinbase/cb-mpc`` is a
       reference, ``N/A - Not Coinbase owned or operated`` is a sentence, and
       neither carries the declaration form.

    Both routes must agree on the SHAPE, so recognising a path never widens
    what a host asset authorises: the value must carry a non-empty path.

    Returns ``(hostname, scheme, port, path_prefix)``, with hostname ``None``
    when the host is itself a wildcard pattern.  ``None`` means "not a path
    asset" and the caller's existing host contract applies unchanged.
    """
    if asset is None:
        return None
    value = getattr(asset, "value", None)
    asset_type = getattr(asset, "asset_type", None)
    is_url_base = bool(getattr(asset, "is_url_base", False))
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None

    declared_path_type = asset_type in (AssetType.PATH, AssetType.API_ENDPOINT)
    has_wildcard_path = text.endswith("/*")
    if not (declared_path_type or has_wildcard_path):
        return None
    if asset_type is AssetType.URL and not (is_url_base or has_wildcard_path):
        # A URL asset with no marker and no wildcard path keeps its existing
        # inert exact-match contract.
        return None

    body = text[:-2].rstrip("/") if has_wildcard_path else text.rstrip("/")
    if not body:
        return None
    had_scheme = body.startswith(("http://", "https://"))
    if had_scheme:
        base = _url_base_prefix(body + "/")
        if base is None:
            return None
        hostname, scheme, port, prefix = base
    else:
        if "://" in body or body.startswith("."):
            return None
        if any(char in body for char in "\\\r\n \"'<>"):
            return None
        try:
            parts = urlsplit("//" + body)
        except ValueError:
            return None
        if (not parts.hostname or parts.username or parts.password
                or parts.query or parts.fragment):
            return None
        hostname = parts.hostname.lower()
        if not hostname:
            return None
        prefix = parts.path or ""
        # A path-scoped asset declares a path; a bare root is not a path.
        if not prefix:
            return None
        # A scheme-less declaration is an absolute https base by construction:
        # the live transport is https-only, so refusing http here is
        # fail-closed rather than a convenience.
        # A scheme-less declaration is an absolute https base by construction:
        # the live transport is https-only, so refusing http here is
        # fail-closed rather than a convenience.  The port stays unset: the
        # canonicalizer leaves an implicit port as None, and pinning 443 here
        # would refuse every authorised URL on the default port.
        scheme, port = "https", None
    wildcard_host = hostname.startswith("*.")
    if wildcard_host:
        # Only the single-leading-label grammar the existing wildcard contract
        # supports; anything else is not a wildcard we understand.
        suffix = hostname[2:]
        if hostname != "*." + suffix or not suffix or "*" in suffix:
            return None
        hostname = None  # the caller matches the host by the wildcard grammar
    elif "*" in hostname or hostname.startswith(".") or ".." in hostname:
        return None
    return hostname, scheme, port, prefix


def _url_base_prefix(value: str) -> Optional[tuple]:
    """Recognise a declared API base URL, e.g. "http://api.example.com/v3.1/".

    Returns (hostname, allowed_schemes, port, path_prefix) when *value* is a
    clean absolute http(s) URL carrying a non-empty path, else None.  A value
    with a wildcard, userinfo, query, fragment or no path is not a base and is
    left to the caller's existing exact-match contract.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text.startswith(("http://", "https://")):
        return None
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    if (not parts.hostname or parts.username or parts.password
            or parts.query or parts.fragment or "*" in text):
        return None
    path = parts.path or ""
    # A base must actually declare a path; a bare root is the existing
    # authoritative-root case and is not handled here.
    if path in ("", "/"):
        return None
    hostname = parts.hostname.lower()
    schemes = ("http", "https") if parts.scheme in ("http", "https") else None
    if schemes is None:
        return None
    port = parts.port
    return hostname, schemes, port, path.rstrip("/") or "/"


def _path_under(candidate_path: Optional[str], prefix: str) -> bool:
    """True when candidate_path is prefix itself or lies beneath it."""
    if not candidate_path:
        return False
    # A path containing traversal or a backslash separator is never accepted
    # under a declared base, even literally: the live gate refuses it too, and
    # authorising it here would only invite a mismatch between the two.
    if ".." in candidate_path or "\\" in candidate_path:
        return False
    if candidate_path == prefix:
        return True
    boundary = prefix if prefix.endswith("/") else prefix + "/"
    return candidate_path.startswith(boundary)

