"""Ephemeral, one-request Bearer capability for the canonical Phase 31 path.

This module intentionally owns no persistent state and never serializes a
credential value.  It binds an operator-supplied opaque reference to one
already-authorized mission/request, resolves that value only after the live
runner has completed its normal gates, and hands the canonical adapter the
existing typed ``CredentialTransportMaterial``.
"""

from __future__ import annotations

import hashlib
import time
from threading import Lock

from agent.credential_resolution import (
    CredentialMaterialHandle,
    CredentialResolutionError,
    CredentialTransportMaterial,
    CredentialTransportType,
    build_transport_material,
)
from agent.credential_source_production import HumanSuppliedCredentialSource

__all__ = ["AuthenticatedExecutionContext", "AuthenticatedExecutionError"]

_PERMIT_SEAL = object()
_LIVE_VALIDATION_SEAL = object()


class AuthenticatedExecutionError(ValueError):
    """Fixed-format, secret-free authenticated execution refusal."""


class _SourceBinding:
    """The only source-facing object; it contains an opaque reference only."""

    def __init__(self, credential_ref: str):
        self.credential_ref = credential_ref


class _AuthenticatedTransportPermit:
    """Unserializable one-take bridge from the sanctioned lease to adapter."""

    def __init__(self, material: CredentialTransportMaterial, seal):
        if seal is not _PERMIT_SEAL or not isinstance(material, CredentialTransportMaterial):
            raise AuthenticatedExecutionError("authenticated transport permit is unavailable")
        self._material = material

    def take_for_adapter(self) -> tuple[str, str]:
        return self._material.take()

    def dispose(self) -> None:
        self._material.dispose()

    def __repr__(self) -> str:
        return "AuthenticatedTransportPermit(material=[CREDENTIAL_MATERIAL_REDACTED])"

    __str__ = __repr__

    def to_dict(self):
        raise AuthenticatedExecutionError("authenticated transport permit is non-serializable")

    to_json = to_dict


class AuthenticatedExecutionContext:
    """Process-local, one-mission/one-request bearer lease.

    The context is deliberately non-serializable and contains no material.
    A process restart loses the lease and therefore fails closed.
    """

    def __init__(self, *, program_id: str, mission_id: str,
                 authorization_id: str, request_id: str, method: str,
                 canonical_url_digest: str, credential_reference: str,
                 expires_epoch: int, source: HumanSuppliedCredentialSource,
                 basic_password_credential_reference: str | None = None,
                 basic_username_only: bool = False,
                 basic_payload: bool = False,
                 cookie_session: bool = False):
        fields = (program_id, mission_id, authorization_id, request_id,
                  method, canonical_url_digest, credential_reference)
        if any(not isinstance(v, str) or not v.strip() for v in fields):
            raise AuthenticatedExecutionError("authenticated lease binding is incomplete")
        if method.upper() != "GET":
            raise AuthenticatedExecutionError("authenticated lease permits GET only")
        if not isinstance(expires_epoch, int) or isinstance(expires_epoch, bool):
            raise AuthenticatedExecutionError("authenticated lease expiry is invalid")
        if not isinstance(source, HumanSuppliedCredentialSource):
            raise AuthenticatedExecutionError("authenticated lease requires HumanSuppliedCredentialSource")
        if not isinstance(basic_username_only, bool):
            raise AuthenticatedExecutionError("basic_username_only must be a boolean")
        if not isinstance(basic_payload, bool):
            raise AuthenticatedExecutionError("basic_payload must be a boolean")
        if basic_username_only and basic_password_credential_reference is not None:
            raise AuthenticatedExecutionError(
                "basic_username_only and basic_password_credential_reference are "
                "mutually exclusive: the key-as-username scheme carries no password")
        if basic_payload and (basic_username_only
                              or basic_password_credential_reference is not None
                              or cookie_session):
            # The single-reference Basic payload (the operator's credential
            # reference store carries username and password under ONE opaque
            # name) resolves one reference to the whole ``username:password``
            # value.  Mixing it with a two-reference scheme would resolve the
            # same secret twice, so the combination is refused rather than
            # silently picking one.
            raise AuthenticatedExecutionError(
                "basic_payload is mutually exclusive with basic_username_only "
                "and basic_password_credential_reference")
        from agent.credential_boundary import validate_opaque_credential_reference
        try:
            validate_opaque_credential_reference(credential_reference)
        except Exception:
            raise AuthenticatedExecutionError("authenticated lease credential reference is invalid")
        # Server-to-server APIs whose documented scheme is HTTP Basic carry a
        # second secret (the app secret) alongside the caller identity.  It is
        # resolved through the SAME one-take source as the primary material,
        # never through a caller-supplied string, and is absent for the plain
        # Bearer lease so existing behaviour is unchanged.
        if basic_password_credential_reference is not None:
            if not isinstance(basic_password_credential_reference, str) or not basic_password_credential_reference.strip():
                raise AuthenticatedExecutionError("basic password credential reference is empty")
            try:
                validate_opaque_credential_reference(basic_password_credential_reference)
            except Exception:
                raise AuthenticatedExecutionError("basic password credential reference is invalid")
        self.program_id = program_id
        self.mission_id = mission_id
        self.authorization_id = authorization_id
        self.request_id = request_id
        self.method = method.upper()
        self.canonical_url_digest = canonical_url_digest
        self.credential_reference = credential_reference
        self.basic_password_credential_reference = basic_password_credential_reference
        self.basic_username_only = basic_username_only
        self.basic_payload = basic_payload
        self.cookie_session = cookie_session
        self.expires_epoch = expires_epoch
        self._source = source
        self._state = "active"
        self._lock = Lock()

    @staticmethod
    def url_digest(url: str) -> str:
        return hashlib.sha256(url.encode("utf-8", errors="strict")).hexdigest()

    def revoke(self) -> None:
        with self._lock:
            if self._state != "active":
                raise AuthenticatedExecutionError("authenticated lease is not revocable")
            self._state = "revoked"

    def _claim_from_live_validation(self, *, program_id: str, mission_id: str, authorization_id: str,
              request_id: str, method: str, url: str,
              authorization_credential_reference: str,
              live_validation_seal,
              current_epoch: int | None = None) -> CredentialTransportMaterial:
        """Resolve once after gate validation and return typed fixed-Bearer material."""
        if live_validation_seal is not _LIVE_VALIDATION_SEAL:
            raise AuthenticatedExecutionError("authenticated lease requires canonical live validation")
        now = int(time.time()) if current_epoch is None else current_epoch
        if not isinstance(now, int) or isinstance(now, bool):
            raise AuthenticatedExecutionError("authenticated lease clock is invalid")
        with self._lock:
            if self._state != "active":
                raise AuthenticatedExecutionError("authenticated lease is unavailable")
            if now >= self.expires_epoch:
                self._state = "expired"
                raise AuthenticatedExecutionError("authenticated lease is expired")
            if (authorization_credential_reference != self.credential_reference
                    or program_id != self.program_id or mission_id != self.mission_id
                    or authorization_id != self.authorization_id
                    or request_id != self.request_id or method.upper() != self.method
                    or self.url_digest(url) != self.canonical_url_digest):
                raise AuthenticatedExecutionError("authenticated lease binding mismatch")
            # Mark before calling the source: concurrent callers and a failed
            # source resolution cannot create a retry or a second exposure.
            self._state = "in_flight"
        try:
            secret = self._source(_SourceBinding(self.credential_reference))
            if self.cookie_session:
                # A session cookie IS the secret: the whole value is sent
                # verbatim as ``Cookie: <value>``, exactly as the browser
                # would.  It resolves through the same one-take source and is
                # burned after this single resolution.
                handle = CredentialMaterialHandle(
                    value=secret,
                    source_kind=self._source.source_kind,
                    transport_type=CredentialTransportType.COOKIE_SESSION,
                )
            elif self.basic_payload:
                # HTTP Basic where ONE reference carries the whole
                # ``username:password`` payload -- the shape the operator's
                # credential reference store holds.  It resolves through the
                # SAME one-take source as every other scheme, so the value is
                # still burned after this single resolution.
                handle = CredentialMaterialHandle(
                    value=secret,
                    source_kind=self._source.source_kind,
                    transport_type=CredentialTransportType.BASIC_AUTH,
                )
            elif self.basic_username_only:
                # HTTP Basic where the program documents the key as the
                # Base64-encoded USERNAME with the password blank (Insightly:
                # "The API key needs to be included as the Base64-encoded
                # username, leaving the password blank").  Only the primary
                # reference resolves, through the same one-take source, so the
                # value is still burned after this single resolution.
                handle = CredentialMaterialHandle(
                    value=f"{secret}:",
                    source_kind=self._source.source_kind,
                    transport_type=CredentialTransportType.BASIC_AUTH,
                )
            elif self.basic_password_credential_reference is not None:
                # HTTP Basic: the primary reference resolves the username
                # (Privy: the app id already declared on its fixed header) and
                # the second reference resolves the password (the app secret).
                # Both come from the same one-take source, so neither value can
                # be re-read or leaked after this single resolution.
                password = self._source(
                    _SourceBinding(self.basic_password_credential_reference))
                handle = CredentialMaterialHandle(
                    value=f"{secret}:{password}",
                    source_kind=self._source.source_kind,
                    transport_type=CredentialTransportType.BASIC_AUTH,
                )
            else:
                handle = CredentialMaterialHandle(
                    value=secret,
                    source_kind=self._source.source_kind,
                    transport_type=CredentialTransportType.BEARER_TOKEN,
                )
            return _AuthenticatedTransportPermit(
                build_transport_material(handle), _PERMIT_SEAL)
        except Exception as exc:
            with self._lock:
                self._state = "consumed"
            if isinstance(exc, (AuthenticatedExecutionError, CredentialResolutionError)):
                raise AuthenticatedExecutionError("authenticated credential resolution refused")
            raise AuthenticatedExecutionError("authenticated credential resolution failed")

    def finalize(self, material) -> None:
        """Dispose material on every runner exit and terminally consume lease."""
        try:
            if isinstance(material, _AuthenticatedTransportPermit):
                material.dispose()
        finally:
            with self._lock:
                self._state = "consumed"

    @property
    def state(self) -> str:
        return self._state

    def __repr__(self) -> str:
        return ("AuthenticatedExecutionContext("
                f"program={self.program_id!r}, mission={self.mission_id!r}, "
                f"authorization={self.authorization_id!r}, request={self.request_id!r}, "
                f"credential_reference={self.credential_reference!r}, state={self._state!r}, "
                "material=[CREDENTIAL_MATERIAL_REDACTED])")

    __str__ = __repr__

    def to_dict(self):
        raise AuthenticatedExecutionError("authenticated execution context is non-serializable")

    to_json = to_dict
