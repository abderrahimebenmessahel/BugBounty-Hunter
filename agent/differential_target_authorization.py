"""Phase 20 (B2/B3/B7): Scope-Derived Target Authorization — the narrow,
fail-closed bridge from AUTHORIZED PROGRAM SCOPE to CONTROLLED DIFFERENTIAL
DISPATCH.

Phase 18.8 proved the differential dispatch chain against an OWNED-LOOPBACK
fixture only. The dispatcher's allowlist is an explicit per-instance input;
widening it to a real target is a future-phase decision requiring its own
authorization. THIS module is that decision's mechanism — and nothing more:

- It derives the dispatch target FROM the validated differential spec's
  provenance-backed resource (ResourceRef requires observed evidence /
  discovered parameter / human declaration — an AI-invented resource is not
  constructible) and re-validates the derived host through the EXISTING
  ScopeValidator (the unchanged authorization root).
- It is DISABLED BY DEFAULT: every authorization refuses unless the operator
  constructs this bridge with ``enable_real_targets=True`` AND a non-empty
  human ``authorization_reference``. There is no global switch, no
  configuration file, no ambient state.
- It performs NO DNS resolution, NO network activity, NO provenance minting:
  it never creates a ProvenanceToken, never claims EXECUTION_AUTHORIZED, and
  never registers a transport. It CONSUMES already-validated objects and
  returns a frozen target descriptor.
- The assembled dispatcher keeps every existing gate: AuthorizationGate /
  ScopeValidator / ControlledExecutionGate semantics are untouched; the
  dispatcher still re-validates scope per side at execution time (credential
  possession never expands scope) and still refuses non-allowlisted hosts —
  the allowlist is DERIVED ({authorized_host}) from this bridge's output,
  never from caller-supplied arbitrary hosts.

Host validation is deliberately STRICT (charset whitelist, no userinfo, no
percent/backslash ambiguity, no trailing dots, default ports only, IP
literals must be exact scope members). Every ambiguous shape FAILS CLOSED.
DNS behavior is documented honestly: hostname→IP resolution happens in the
transport at connect time and is NOT pinned by this layer (see the Phase 20
report, B4) — readiness remains CONDITIONAL on that limitation.

Request-count guarantee (B7): the assembled dispatcher uses the Phase 18.4
SingleSessionPairBudget — ONE registered pair = EXACTLY TWO request slots, no
retries, no replacement, no re-entry; ``max_pairs`` defaults to 1.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import FrozenSet, Optional
from urllib.parse import urlparse

from agent.auth_differential import AuthorizationDifferentialSpec
from agent.credential_boundary import (
    CredentialCapabilityStore,
    CredentialStatus,
)
from agent.live_differential_dispatch import ControlledDifferentialDispatcher
from scope_validator import AuthorizationResult, ScopeValidator


class TargetAuthorizationError(ValueError):
    """Fail-closed target-authorization refusal (never carries secret material)."""


# Documentary constant: the real-target switch has NO global override. The
# only enablement path is the per-instance constructor argument, and every
# Phase 20 test leaves it enabled ONLY against mocked transports.
REAL_TARGETS_DISABLED_BY_DEFAULT = True

_SCHEME_DEFAULT_PORTS = {"http": 80, "https": 443}

# Strict hostname charset: dot-separated labels of [a-z0-9-], no leading or
# trailing hyphen, no empty labels (rejects trailing dots and any percent /
# backslash / underscore / unicode ambiguity at the shape level).
_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)


@dataclass(frozen=True)
class AuthorizedDispatchTarget:
    """Frozen descriptor of ONE scope-authorized dispatch target."""

    program_id: str
    url: str
    scheme: str
    host: str
    port: Optional[int]
    authorization_reference: str
    scope_result: str  # always AuthorizationResult.AUTHORIZED.value
    bridge_id: str = ""  # instance-unique issuer identity (substitution guard)

    def to_safe_dict(self) -> dict:
        return {
            "program_id": self.program_id,
            "url": self.url,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "authorization_reference": self.authorization_reference,
            "scope_result": self.scope_result,
        }


class ScopeDerivedTargetAuthorization:
    """Scope→dispatch authorization bridge (DISABLED unless explicitly enabled)."""

    def __init__(
        self,
        scope_validator: ScopeValidator,
        *,
        enable_real_targets: bool = False,
        authorization_reference: str = "",
    ):
        import uuid as _uuid
        if not isinstance(scope_validator, ScopeValidator):
            raise TargetAuthorizationError(
                "a ScopeValidator instance is required (the existing "
                "authorization root is never replaced)")
        self._scope = scope_validator
        self._enabled = bool(enable_real_targets)
        self._authorization_reference = authorization_reference
        # Instance-unique authorization identity: a target authorized by one
        # bridge instance can never be consumed by another (substitution
        # guard). The human reference is carried alongside for auditability.
        self._bridge_id = _uuid.uuid4().hex
        self._authorizations = 0

    @property
    def enabled(self) -> bool:
        return self._enabled

    def authorize_spec_target(
        self,
        spec: AuthorizationDifferentialSpec,
    ) -> AuthorizedDispatchTarget:
        """Authorize the dispatch target DERIVED from a validated differential
        spec (the spec's provenance-backed resource URL). The target cannot be
        substituted after authorization: the frozen descriptor pins the exact
        URL, and the assembled dispatcher refuses any other host."""
        return self._authorize(
            program_id=spec.dimensions.program_id,
            resource_url=spec.dimensions.resource_ref.url,
        )

    # -- core fail-closed pipeline ----------------------------------------------

    def _authorize(self, *, program_id: str, resource_url: str) -> AuthorizedDispatchTarget:
        # 1. explicit human enablement (never ambient, never default)
        if not self._enabled:
            raise TargetAuthorizationError(
                "real-target dispatch authorization is DISABLED by default; "
                "enablement requires an explicit human decision on this "
                "bridge instance")
        if not isinstance(self._authorization_reference, str) or \
                not self._authorization_reference.strip():
            raise TargetAuthorizationError(
                "a non-empty human authorization_reference is required")
        if not isinstance(program_id, str) or not program_id.strip():
            raise TargetAuthorizationError("program_id must be a non-empty string")
        if not isinstance(resource_url, str) or not resource_url.strip():
            raise TargetAuthorizationError("resource_url must be a non-empty string")

        # 2. strict URL shape validation (fail closed on every ambiguity)
        parsed = urlparse(resource_url)
        scheme = parsed.scheme
        if scheme not in _SCHEME_DEFAULT_PORTS:
            raise TargetAuthorizationError(
                "URL scheme must be exactly http or https")
        netloc = parsed.netloc
        if "@" in netloc:
            raise TargetAuthorizationError(
                "userinfo in URL netloc rejected (fail-closed)")
        if "\\" in netloc or "%" in netloc:
            raise TargetAuthorizationError(
                "encoded/backslash host material rejected (fail-closed)")
        host = parsed.hostname
        if not host:
            raise TargetAuthorizationError("URL has no resolvable host component")
        host = host.lower()  # urlparse already lowercases; explicit for determinism
        port = parsed.port
        if port is not None and port != _SCHEME_DEFAULT_PORTS[scheme]:
            raise TargetAuthorizationError(
                "non-default port rejected (scope does not authorize ports)")
        if ":" in host:
            # IPv6 (or malformed) literal — must parse exactly; zone ids were
            # already rejected with the '%' rule.
            try:
                addr = ipaddress.ip_address(host)
            except ValueError:
                raise TargetAuthorizationError(
                    "malformed IP literal rejected (fail-closed)")
            if addr.version != 6:
                raise TargetAuthorizationError(
                    "bracketed non-IPv6 literal rejected (fail-closed)")
        else:
            if not _HOSTNAME_RE.match(host):
                raise TargetAuthorizationError(
                    "hostname shape rejected (strict charset whitelist; "
                    "trailing dots and ambiguous encodings fail closed)")

        # 3. EXISTING scope validator (unchanged root): the host must be
        #    positively established as in-scope for THIS program.
        result = self._scope.validate(program_id, host)
        if result is not AuthorizationResult.AUTHORIZED:
            raise TargetAuthorizationError(
                f"target host is not authorized for program scope "
                f"({result.value}) — fail closed")

        self._authorizations += 1
        return AuthorizedDispatchTarget(
            program_id=program_id,
            url=resource_url,
            scheme=scheme,
            host=host,
            port=port,
            authorization_reference=self._authorization_reference,
            scope_result=result.value,
            bridge_id=self._bridge_id,
        )

    # -- dispatcher assembly (B3) -------------------------------------------------

    def build_scoped_dispatcher(
        self,
        target: AuthorizedDispatchTarget,
        credential_store: CredentialCapabilityStore,
        *,
        scope_validator: Optional[ScopeValidator] = None,
        transport=None,
        max_pairs: int = 1,
    ) -> ControlledDifferentialDispatcher:
        """Assemble the controlled dispatcher for EXACTLY this authorized target.

        The dispatcher's per-instance allowlist is DERIVED ({target.host}) —
        an arbitrary caller-supplied host can never enter through here. Every
        existing gate is preserved; the dispatcher still re-validates program
        scope per side at execution time and consumes already-authorized
        execution contexts (it never mints provenance).
        """
        if not isinstance(target, AuthorizedDispatchTarget):
            raise TargetAuthorizationError(
                "target must come from authorize_spec_target (no hand-built targets)")
        if target.bridge_id != self._bridge_id or \
                target.authorization_reference != self._authorization_reference or \
                not self._enabled:
            raise TargetAuthorizationError(
                "target was not authorized by THIS bridge instance")
        host_validator = scope_validator or self._scope
        return ControlledDifferentialDispatcher(
            credential_store=credential_store,
            scope_validator=host_validator,
            max_pairs=max_pairs,
            dispatch_allowed_hosts=frozenset({target.host}),
            transport=transport,
        )


# =============================================================================
# B1 post-execution lifecycle: deterministic disposal of used credentials
# =============================================================================

def dispose_credential_records(
    store: CredentialCapabilityStore,
    credential_refs,
) -> None:
    """Deterministically revoke + destroy the used credential records.

    The 18.7 resolver is resolve-only (it never consumes), so post-evidence
    disposal is the caller's lifecycle step. This helper makes it explicit and
    deterministic: ACTIVE records are revoked (terminal), then every record is
    destroyed (removed from the process-local store). Unknown/already-destroyed
    refs are skipped (idempotent). No values exist anywhere in this path.
    """
    if not isinstance(credential_refs, (list, tuple, set, frozenset)):
        raise TargetAuthorizationError(
            "credential_refs must be an iterable of opaque references")
    for ref in credential_refs:
        if not isinstance(ref, str) or not ref.strip():
            raise TargetAuthorizationError(
                "credential_refs must contain non-empty opaque references")
    for ref in credential_refs:
        status = store.status_of(ref)
        if status is None:
            continue
        if status is CredentialStatus.ACTIVE:
            store.revoke(ref)
        store.destroy(ref)
