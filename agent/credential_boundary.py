"""Phase 18.2C: Credential/Session Security Boundary — OFFLINE capability layer.

Architecture decision (Phase 18.2B): OPTION D — combination of
  (A) process-local ephemeral capability store,
  (B) capability/reference-based binding, and
  (C) one-shot execution credential context,
implemented OFFLINE with ZERO secret values and ZERO network.

Design invariants (Phase 18.2 §5–§8, §26–§30, §36–§39):

- credential_ref != credential_value. The reference is opaque, immutable,
  safe to log/serialize; the VALUE never enters this module at all in 18.2
  (there is no resolution-to-secret API — resolution belongs to a future
  execution phase with an injectable, non-serializable resolver).
- Triple binding: every capability is bound to (program_id, test_case_id,
  principal_ref). Resolution attempts with any mismatched binding FAIL CLOSED.
- Credential possession is NOT execution authorization: this boundary neither
  mints ProvenanceTokens nor imports the transport/execution trust root.
- Lifecycle: BIND -> USE (consume) -> REVOKE/EXPIRE/DESTROY. One-shot
  consumption semantics: a capability is consumable exactly once; status is
  immutable audit metadata (frozen records, status transitions only forward).
- No ambient/current credential, no fallback (default/anonymous/last-used/
  environment), no wildcard bindings, no silent rebinding or cloning.
- No persistence, no filesystem, no network, no threads/async support: the
  store is deliberately single-threaded process-local; concurrent use is
  rejected (fail-closed) rather than pretended safe (Phase 18.2 §22).
- Python cannot guarantee physical memory erasure; we make NO such claim.
  The boundary minimizes exposure by never holding values at all in 18.2.
"""

from __future__ import annotations

import hashlib
import re
import threading
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, FrozenSet, Optional, Tuple


class CredentialBoundaryError(ValueError):
    """Fail-closed credential boundary violation (never carries secret values)."""


class SecretMaterialRejectedError(CredentialBoundaryError):
    """Raised when secret-shaped material reaches the boundary.

    The message is ALWAYS the fixed constant; the offending value is never
    echoed (Phase 18.2 §21/§34).
    """

    def __init__(self, channel: str = "unspecified"):
        super().__init__("SECRET_MATERIAL_REJECTED")
        self.channel = channel


class CredentialStatus(str, Enum):
    """Immutable lifecycle status (forward-only transitions)."""

    ACTIVE = "active"
    CONSUMED = "consumed"
    REVOKED = "revoked"
    EXPIRED = "expired"
    INVALID = "invalid"


class CredentialType(str, Enum):
    """Metadata-only credential type discriminator (no values stored)."""

    BEARER_TOKEN = "bearer_token"
    COOKIE_SESSION = "cookie_session"
    API_KEY = "api_key"
    BASIC_AUTH = "basic_auth"
    OTHER_SESSION_CAPABILITY = "other_session_capability"


# Opaque reference shape: must look like an opaque capability reference and
# must never be secret-shaped. "credential-ref-A" style fixtures are valid;
# "Bearer ...", "Cookie: ...", "token=..." material is not.
_SECRET_SHAPED = (
    re.compile(r"(?i)authorization\s*:"),
    re.compile(r"(?i)cookie\s*:"),
    re.compile(r"(?i)bearer\s+"),
    re.compile(r"(?i)basic\s+[a-z0-9+/=]{8,}"),
    re.compile(r"(?i)\b(?:api_key|apikey|session|token|password|secret|credential)\s*=\s*\S"),
)


def _reject_secret_shaped_ref(value: str) -> None:
    if any(p.search(value) for p in _SECRET_SHAPED):
        raise SecretMaterialRejectedError("credential_ref")


def validate_opaque_credential_reference(value: str) -> str:
    """Validate metadata-only references at every sanctioned boundary.

    This is deliberately about the reference's *shape*, never its value as a
    credential.  It gives live authorization and in-process sources one
    shared refusal rule for accidental secret-bearing references.
    """
    # Phase 31 references are identifiers, not free-form labels.  The small
    # grammar prevents a value-shaped token from being relabelled as metadata:
    # ``credential-ref-X``, ``opaque-ref-X``, the existing Phase 20
    # ``phase20-credential-ref-X``, and the Phase 21.3
    # ``p213-cred-ref-X`` namespaces are accepted.
    if (not isinstance(value, str)
            or not re.fullmatch(r"(?:credential|opaque|phase20-credential|p213-cred)-ref-[A-Za-z0-9][A-Za-z0-9-]{0,47}", value)):
        raise CredentialBoundaryError(
            "credential_ref must use the sanctioned opaque identifier grammar")
    _reject_secret_shaped_ref(value)
    return value


# Principal identity references must never contain credential-key material
# even compounded into longer strings ('password123', 'token-a', 'api_key-2').
_SECRET_REF_COMPOUND = re.compile(
    r"(?i)(?:api[_-]?key|apikey|password|passwd|secret|bearer|authorization|"
    r"cookie|session[_-]?id|credential|auth[_-]?token)")


@dataclass(frozen=True)
class CredentialCapability:
    """Immutable, non-secret capability record (safe to serialize/repr).

    Contains ONLY references and metadata — never a secret value. Safe to
    appear in logs, fingerprints, and serialized artifacts.
    """

    credential_ref: str
    program_id: str
    test_case_id: str
    principal_ref: str
    credential_type: CredentialType
    one_shot: bool = True

    def __post_init__(self):
        if not isinstance(self.credential_ref, str) or not self.credential_ref.strip():
            raise CredentialBoundaryError("credential_ref must be a non-empty opaque string")
        for f in ("program_id", "test_case_id", "principal_ref"):
            if not isinstance(getattr(self, f), str) or not getattr(self, f).strip():
                raise CredentialBoundaryError(f"{f} must be a non-empty binding field")
        if self.principal_ref.strip() == "unauthenticated":
            raise CredentialBoundaryError(
                "credential capability cannot bind to an unauthenticated principal")
        _reject_secret_shaped_ref(self.credential_ref)
        # Principal identity references must never be credential-key material
        # (exact keys or key-compounds such as 'password123'/'token-a').
        if _SECRET_REF_COMPOUND.search(self.principal_ref):
            raise SecretMaterialRejectedError("principal_ref")

    @property
    def binding(self) -> Tuple[str, str, str]:
        return (self.program_id, self.test_case_id, self.principal_ref)

    def to_safe_dict(self) -> dict:
        """Serialization-safe representation (no value field exists at all)."""
        return {
            "credential_ref": self.credential_ref,
            "program_id": self.program_id,
            "test_case_id": self.test_case_id,
            "principal_ref": self.principal_ref,
            "credential_type": self.credential_type.value,
            "one_shot": self.one_shot,
        }

    def __repr__(self) -> str:  # extra guarantee: never include any secret channel
        return (f"CredentialCapability(ref={self.credential_ref!r}, "
                f"program={self.program_id!r}, test_case={self.test_case_id!r}, "
                f"principal={self.principal_ref!r}, type={self.credential_type.value!r}, "
                f"one_shot={self.one_shot})")

    __str__ = __repr__


@dataclass(frozen=True)
class _StoreEntry:
    capability: CredentialCapability
    status: CredentialStatus


class CredentialCapabilityStore:
    """Process-local store of NON-SECRET capability records.

    - Bindings are immutable; only forward status transitions occur.
    - No secret value is ever accepted or stored (18.2 has no value resolution).
    - Single-threaded by design: concurrent access is detected and rejected
      (fail-closed) rather than pretended safe (Phase 18.2 §22).
    - No persistence, no network, no filesystem.
    """

    def __init__(self):
        self._entries: Dict[str, _StoreEntry] = {}
        # Concurrency guard: a second live caller => reject (fail-closed).
        self._in_use = False

    # -- concurrency guard ---------------------------------------------------

    class _Session:
        def __init__(self, store: "CredentialCapabilityStore"):
            self._store = store

        def __enter__(self):
            return self._store

        def __exit__(self, exc_type, exc, tb):
            self._store._in_use = False
            return False

    def session(self) -> "CredentialCapabilityStore._Session":
        """Open the single execution session. A second concurrent session is
        rejected (fail-closed): 18.2 does not support concurrency."""
        if self._in_use:
            raise CredentialBoundaryError(
                "concurrent credential-boundary session detected; 18.2 is "
                "single-session by design (fail-closed, no ambient credential)")
        self._in_use = True
        return CredentialCapabilityStore._Session(self)

    # -- lifecycle: BIND ------------------------------------------------------

    def bind(self, capability: CredentialCapability) -> CredentialCapability:
        """BIND a capability. Duplicate refs are rejected (no silent rebinding)."""
        if capability.credential_ref in self._entries:
            raise CredentialBoundaryError(
                f"credential_ref {capability.credential_ref!r} already bound "
                "(no silent rebinding, no cloning)")
        self._entries[capability.credential_ref] = _StoreEntry(
            capability=capability, status=CredentialStatus.ACTIVE)
        return capability

    # -- lookup ----------------------------------------------------------------

    def status_of(self, credential_ref: str) -> Optional[CredentialStatus]:
        entry = self._entries.get(credential_ref)
        return entry.status if entry else None

    def capability_of(self, credential_ref: str) -> Optional[CredentialCapability]:
        entry = self._entries.get(credential_ref)
        return entry.capability if entry else None

    # -- lifecycle: USE (authorized resolution) --------------------------------

    def resolve_for_execution(
        self,
        credential_ref: str,
        program_id: str,
        test_case_id: str,
        principal_ref: str,
    ) -> CredentialCapability:
        """Authorized resolution: verify the FULL triple binding and lifecycle,
        then (for one-shot capabilities) consume. Returns the capability record
        (never any secret value — 18.2 stores none).

        Order (Phase 18.2 §37): binding validation happens here ONLY; callers
        must have already completed scope/authorization/differential validation
        BEFORE calling. This method never performs or implies authorization.
        """
        entry = self._entries.get(credential_ref)
        if entry is None:
            raise CredentialBoundaryError(
                f"unknown credential_ref {credential_ref!r} "
                "(no fallback credential exists)")
        cap = entry.capability
        # Triple binding — exact match required (fail-closed on any mismatch)
        if cap.program_id != program_id:
            raise CredentialBoundaryError(
                f"credential_ref {credential_ref!r} bound to program "
                f"{cap.program_id!r}, not {program_id!r} (cross-program use rejected)")
        if cap.test_case_id != test_case_id:
            raise CredentialBoundaryError(
                f"credential_ref {credential_ref!r} bound to test_case "
                f"{cap.test_case_id!r}, not {test_case_id!r} (cross-test-case use rejected)")
        if cap.principal_ref != principal_ref:
            raise CredentialBoundaryError(
                f"credential_ref {credential_ref!r} bound to principal "
                f"{cap.principal_ref!r}, not {principal_ref!r} "
                "(cross-principal confusion rejected)")
        # Lifecycle (forward-only)
        if entry.status == CredentialStatus.REVOKED:
            raise CredentialBoundaryError(
                f"credential_ref {credential_ref!r} is REVOKED (never resolves)")
        if entry.status == CredentialStatus.EXPIRED:
            raise CredentialBoundaryError(
                f"credential_ref {credential_ref!r} is EXPIRED (never resolves)")
        if entry.status == CredentialStatus.INVALID:
            raise CredentialBoundaryError(
                f"credential_ref {credential_ref!r} is INVALID (never resolves)")
        if entry.status == CredentialStatus.CONSUMED:
            raise CredentialBoundaryError(
                f"credential_ref {credential_ref!r} already CONSUMED "
                "(one-shot capability; reuse rejected)")
        # Consume one-shot capabilities (forward-only status transition)
        if cap.one_shot:
            self._entries[credential_ref] = _StoreEntry(
                capability=cap, status=CredentialStatus.CONSUMED)
        return cap

    # -- lifecycle: REVOKE / EXPIRE / DESTROY ---------------------------------

    def revoke(self, credential_ref: str) -> None:
        self._transition(credential_ref, CredentialStatus.REVOKED)

    def expire(self, credential_ref: str) -> None:
        self._transition(credential_ref, CredentialStatus.EXPIRED)

    def mark_invalid(self, credential_ref: str) -> None:
        self._transition(credential_ref, CredentialStatus.INVALID)

    def destroy(self, credential_ref: str) -> None:
        """DESTROY: remove the record entirely (process-local; nothing persists)."""
        if credential_ref not in self._entries:
            raise CredentialBoundaryError(
                f"unknown credential_ref {credential_ref!r}")
        del self._entries[credential_ref]

    def destroy_all(self) -> None:
        """DESTROY everything (process teardown / end-of-validation disposal)."""
        self._entries.clear()

    def _transition(self, credential_ref: str, new_status: CredentialStatus) -> None:
        entry = self._entries.get(credential_ref)
        if entry is None:
            raise CredentialBoundaryError(f"unknown credential_ref {credential_ref!r}")
        # Forward-only, no silent transitions: re-declaring the same status is
        # also rejected (transitions must be explicit and meaningful).
        if entry.status == new_status:
            raise CredentialBoundaryError(
                f"credential_ref {credential_ref!r} is already {new_status.value} "
                "(no silent repeated transitions)")
        if entry.status == CredentialStatus.CONSUMED:
            raise CredentialBoundaryError(
                "cannot transition a CONSUMED capability (one-shot terminal state)")
        if entry.status == CredentialStatus.REVOKED:
            raise CredentialBoundaryError(
                "cannot transition a REVOKED capability (revocation is terminal)")
        self._entries[credential_ref] = _StoreEntry(
            capability=entry.capability, status=new_status)

    # -- audit -----------------------------------------------------------------

    def audit_snapshot(self) -> Tuple[Tuple[str, str], ...]:
        """Safe audit view: (credential_ref, status) pairs only. No values exist."""
        return tuple(sorted(
            (ref, entry.status.value) for ref, entry in self._entries.items()))


def validate_execution_credential_context(
    store: CredentialCapabilityStore,
    credential_ref: str,
    program_id: str,
    test_case_id: str,
    principal_ref: str,
) -> CredentialCapability:
    """Validated execution context assembly (Phase 18.2 §28 triad).

    Enforces the Principal/Resource/Credential triad precondition BEFORE any
    future network execution: the credential must be bound to exactly this
    (program, test_case, principal). No fallback. No ambient credential.
    """
    return store.resolve_for_execution(
        credential_ref=credential_ref, program_id=program_id,
        test_case_id=test_case_id, principal_ref=principal_ref)
