"""Two-tier evidence: sanitized public projection + restricted vault (W2).

The public semantic layer (``agent.semantic_contracts``) carries references and
attestations, never content.  Some proofs genuinely need more than a digest --
a dispute review, a false-positive audit, a bounded raw comparison.  Those
artifacts belong in a **restricted second tier**, not in the public record.

This module is that second tier.  Its rules are all fail-closed:

* **No custom cryptography.**  Sealing is delegated to an injected
  ``SealProvider``.  The default provider is ``NullSealProvider``: every
  operation raises ``VaultUnavailable`` and nothing is written.  A production
  deployment must supply an approved provider (OS keystore, DPAPI, KMS...).
  This module never invents a cipher and never claims the default is secure.
* **Field-level attestations first.**  The vault is an exception path; callers
  should prefer a redacted attestation.  A stored payload is bounded, sealed,
  short-lived and never returned to a model by default.
* **Program/principal isolation.**  An entry is namespaced by program and
  principal; a read with a different program or principal is refused.
* **Short retention.**  Every entry expires; expired entries are refused and
  can be purged.
* **Access is logged.**  Store, grant and denial are appended to an
  append-only audit log that carries references, never content.
* **No model access by default.**  ``AccessorKind.MODEL`` is refused unless an
  explicit, recorded operator authorization is configured.

No network, no DNS, no sockets, no credentials, no AI providers, no target
execution.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Protocol, Tuple

from agent.secret_redaction import redact_secrets

__all__ = [
    "VAULT_SCHEMA_VERSION", "VaultError", "VaultUnavailable",
    "VaultAccessDenied", "VaultExpired", "VaultIntegrityError",
    "VaultRedactionClass", "VaultPurpose", "AccessorKind", "SealProvider",
    "NullSealProvider", "VaultPolicy", "VaultEntry", "VaultReference",
    "VaultAccessRecord", "FileVaultBackend", "EvidenceVault",
]

VAULT_SCHEMA_VERSION = "bbh-evidence-vault-v1"
_ENTRY_ID_RE = re.compile(r"^vault-[0-9a-f]{16}$")
_OPAQUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")

_REPO_ROOT = Path(__file__).resolve().parent.parent


class VaultError(RuntimeError):
    """Base failure for the restricted evidence tier."""


class VaultUnavailable(VaultError):
    """The approved secure storage is not available; fail closed."""


class VaultAccessDenied(VaultError):
    """The accessor is not isolated to this entry."""


class VaultExpired(VaultError):
    """The entry's short retention window has elapsed."""


class VaultIntegrityError(VaultError):
    """The stored entry does not verify against its reference."""


class VaultRedactionClass(str, Enum):
    FIELD_LEVEL = "field_level"
    SUPPRESSED = "suppressed"
    UNAUTHENTICATED = "unauthenticated"


class VaultPurpose(str, Enum):
    SEMANTIC_PROOF = "semantic_proof"
    DISPUTE_REVIEW = "dispute_review"
    FALSE_POSITIVE_AUDIT = "false_positive_audit"


class AccessorKind(str, Enum):
    OPERATOR = "operator"
    DETERMINISTIC_PIPELINE = "deterministic_pipeline"
    MODEL = "model"


class SealProvider(Protocol):
    """An approved sealing backend.  This module supplies no cipher."""

    @property
    def backend_id(self) -> str:
        ...

    def is_available(self) -> bool:
        ...

    def seal(self, *, program_id: str, principal_ref: str,
             plaintext: bytes) -> bytes:
        ...

    def open(self, *, program_id: str, principal_ref: str,
             sealed: bytes) -> bytes:
        ...


class NullSealProvider:
    """The default: no approved provider is configured, so nothing works."""

    backend_id = "unavailable"

    def is_available(self) -> bool:
        return False

    def seal(self, *, program_id: str, principal_ref: str,
             plaintext: bytes) -> bytes:
        raise VaultUnavailable(
            "no approved seal provider is configured; the vault is closed")

    def open(self, *, program_id: str, principal_ref: str,
             sealed: bytes) -> bytes:
        raise VaultUnavailable(
            "no approved seal provider is configured; the vault is closed")


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _digest(value: Any) -> str:
    if isinstance(value, bytes):
        return hashlib.sha256(value).hexdigest()
    return hashlib.sha256(_canonical(value)).hexdigest()


def _fingerprint(domain: str, material: Mapping[str, Any]) -> str:
    return hashlib.sha256(
        domain.encode() + b"|" + _canonical(dict(material))).hexdigest()


def _require(condition: bool, message: str,
             error: type = VaultIntegrityError) -> None:
    if not condition:
        raise error(message)


def _opaque(value: Any, name: str, *, allow_empty: bool = False) -> str:
    _require(isinstance(value, str), name + " must be a string")
    text = value.strip()
    if not allow_empty:
        _require(bool(text), name + " is required")
    _require(len(text) <= 128 and (not text or bool(_OPAQUE_RE.match(text))),
             name + " is not an opaque reference")
    return text


class VaultPolicy:
    """Bounds for the restricted tier.  Immutable by convention."""

    __slots__ = ("max_retention_seconds", "max_payload_bytes",
                 "allow_model_access", "model_access_reference",
                 "require_outside_repository")

    def __init__(self, *, max_retention_seconds: int = 3600,
                 max_payload_bytes: int = 256 * 1024,
                 allow_model_access: bool = False,
                 model_access_reference: str = "",
                 require_outside_repository: bool = True) -> None:
        _require(type(max_retention_seconds) is int and
                 max_retention_seconds > 0,
                 "max_retention_seconds must be positive", VaultError)
        _require(type(max_payload_bytes) is int and max_payload_bytes > 0,
                 "max_payload_bytes must be positive", VaultError)
        _require(type(allow_model_access) is bool,
                 "allow_model_access must be a bool", VaultError)
        reference = _opaque(model_access_reference, "model_access_reference",
                            allow_empty=True)
        if allow_model_access:
            _require(bool(reference),
                     "model access requires an explicit recorded "
                     "authorization", VaultError)
        self.max_retention_seconds = max_retention_seconds
        self.max_payload_bytes = max_payload_bytes
        self.allow_model_access = allow_model_access
        self.model_access_reference = reference
        self.require_outside_repository = bool(require_outside_repository)


@dataclass(frozen=True)
class VaultEntry:
    entry_id: str
    program_id: str
    principal_ref: str
    tenant_handle: str
    redaction_class: VaultRedactionClass
    purpose: VaultPurpose
    payload_digest: str
    byte_size: int
    stored_epoch: int
    expires_epoch: int
    schema_version: str = VAULT_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(self.schema_version == VAULT_SCHEMA_VERSION,
                 "vault entry schema version mismatch")
        _require(bool(_ENTRY_ID_RE.match(str(self.entry_id or ""))),
                 "vault entry identity is not canonical")
        _opaque(self.program_id, "program_id")
        _opaque(self.principal_ref, "principal_ref")
        _opaque(self.tenant_handle, "tenant_handle", allow_empty=True)
        _require(isinstance(self.redaction_class, VaultRedactionClass),
                 "redaction class is invalid")
        _require(isinstance(self.purpose, VaultPurpose),
                 "vault purpose is invalid")
        _require(bool(_DIGEST_RE.match(str(self.payload_digest or ""))),
                 "payload digest is not a sha256")
        _require(type(self.byte_size) is int and self.byte_size > 0,
                 "byte_size must be positive")
        _require(type(self.stored_epoch) is int and self.stored_epoch > 0,
                 "stored_epoch must be positive")
        _require(type(self.expires_epoch) is int and
                 self.expires_epoch > self.stored_epoch,
                 "the entry must expire after storage")
        if self.redaction_class is VaultRedactionClass.UNAUTHENTICATED:
            _require(self.principal_ref == "unauthenticated",
                     "unauthenticated redaction requires the unauthenticated "
                     "principal")
        material = self.material()
        computed = _fingerprint(VAULT_SCHEMA_VERSION, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise VaultIntegrityError(
                "vault entry fingerprint mismatch (tampered entry)")

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "entry_id": self.entry_id,
            "program_id": self.program_id,
            "principal_ref": self.principal_ref,
            "tenant_handle": self.tenant_handle,
            "redaction_class": self.redaction_class.value,
            "purpose": self.purpose.value,
            "payload_digest": self.payload_digest,
            "byte_size": self.byte_size,
            "stored_epoch": self.stored_epoch,
            "expires_epoch": self.expires_epoch,
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "VaultEntry":
        return cls(
            entry_id=data.get("entry_id", ""),
            program_id=data.get("program_id", ""),
            principal_ref=data.get("principal_ref", ""),
            tenant_handle=data.get("tenant_handle", ""),
            redaction_class=VaultRedactionClass(
                data.get("redaction_class", "")),
            purpose=VaultPurpose(data.get("purpose", "")),
            payload_digest=data.get("payload_digest", ""),
            byte_size=data.get("byte_size", 0),
            stored_epoch=data.get("stored_epoch", 0),
            expires_epoch=data.get("expires_epoch", 0),
            schema_version=data.get("schema_version", ""),
            fingerprint=data.get("fingerprint", ""))


@dataclass(frozen=True)
class VaultReference:
    """The only handle a public record may carry.  No content, no path."""

    entry_id: str
    program_id: str
    principal_ref: str
    tenant_handle: str
    redaction_class: VaultRedactionClass
    purpose: VaultPurpose
    payload_digest: str
    byte_size: int
    expires_epoch: int
    seal_backend_id: str
    schema_version: str = VAULT_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(self.schema_version == VAULT_SCHEMA_VERSION,
                 "vault reference schema version mismatch")
        _require(bool(_ENTRY_ID_RE.match(str(self.entry_id or ""))),
                 "vault reference identity is not canonical")
        _opaque(self.program_id, "program_id")
        _opaque(self.principal_ref, "principal_ref")
        _opaque(self.tenant_handle, "tenant_handle", allow_empty=True)
        _require(isinstance(self.redaction_class, VaultRedactionClass),
                 "redaction class is invalid")
        _require(isinstance(self.purpose, VaultPurpose),
                 "vault purpose is invalid")
        _require(bool(_DIGEST_RE.match(str(self.payload_digest or ""))),
                 "payload digest is not a sha256")
        _require(type(self.byte_size) is int and self.byte_size > 0,
                 "byte_size must be positive")
        _require(type(self.expires_epoch) is int and self.expires_epoch > 0,
                 "expires_epoch must be positive")
        _opaque(self.seal_backend_id, "seal_backend_id")
        material = self.material()
        computed = _fingerprint(VAULT_SCHEMA_VERSION, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise VaultIntegrityError(
                "vault reference fingerprint mismatch (tampered reference)")

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "entry_id": self.entry_id,
            "program_id": self.program_id,
            "principal_ref": self.principal_ref,
            "tenant_handle": self.tenant_handle,
            "redaction_class": self.redaction_class.value,
            "purpose": self.purpose.value,
            "payload_digest": self.payload_digest,
            "byte_size": self.byte_size,
            "expires_epoch": self.expires_epoch,
            "seal_backend_id": self.seal_backend_id,
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    def to_public_dict(self) -> Dict[str, Any]:
        """No payload digest and no backend id: neither is public metadata.

        The digest is an equality-bearing commitment; the backend id names the
        sealing deployment.  A restricted holder has them in ``to_dict``; a
        report or a model context does not need either.
        """
        data = self.to_dict()
        data.pop("payload_digest", None)
        data.pop("seal_backend_id", None)
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "VaultReference":
        return cls(
            entry_id=data.get("entry_id", ""),
            program_id=data.get("program_id", ""),
            principal_ref=data.get("principal_ref", ""),
            tenant_handle=data.get("tenant_handle", ""),
            redaction_class=VaultRedactionClass(
                data.get("redaction_class", "")),
            purpose=VaultPurpose(data.get("purpose", "")),
            payload_digest=data.get("payload_digest", ""),
            byte_size=data.get("byte_size", 0),
            expires_epoch=data.get("expires_epoch", 0),
            seal_backend_id=data.get("seal_backend_id", ""),
            schema_version=data.get("schema_version", ""),
            fingerprint=data.get("fingerprint", ""))


@dataclass(frozen=True)
class VaultAccessRecord:
    recorded_epoch: int
    entry_id: str
    accessor_kind: AccessorKind
    accessor_id: str
    program_id: str
    principal_ref: str
    purpose: str
    decision: str
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "recorded_epoch": self.recorded_epoch,
            "entry_id": self.entry_id,
            "accessor_kind": self.accessor_kind.value,
            "accessor_id": self.accessor_id,
            "program_id": self.program_id,
            "principal_ref": self.principal_ref,
            "purpose": self.purpose,
            "decision": self.decision,
            "reason": self.reason,
        }


class FileVaultBackend:
    """A filesystem namespace over an injected seal provider.

    The filesystem gives isolation and durability, not confidentiality.  The
    provider is the confidentiality boundary; without one the backend refuses
    every operation.  The repository directory is refused as a root so a test
    or an operator cannot accidentally write restricted material next to the
    public artifacts.
    """

    def __init__(self, root: Path, *, seal: Optional[SealProvider] = None,
                 policy: Optional[VaultPolicy] = None) -> None:
        self.seal = seal if seal is not None else NullSealProvider()
        self.policy = policy if policy is not None else VaultPolicy()
        path = Path(root)
        _require(path.is_absolute(), "vault root must be an absolute path",
                 VaultUnavailable)
        resolved = path.resolve()
        if self.policy.require_outside_repository:
            try:
                resolved.relative_to(_REPO_ROOT)
            except ValueError:
                pass
            else:
                raise VaultUnavailable(
                    "the repository directory is not an approved vault root")
        try:
            resolved.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                os.chmod(resolved, 0o700)
        except OSError as exc:
            raise VaultUnavailable(
                "the approved vault root is not available") from exc
        self.root = resolved
        self._audit_path = resolved / "access.jsonl"

    # -- availability ---------------------------------------------------

    @property
    def backend_id(self) -> str:
        return str(getattr(self.seal, "backend_id", "unavailable"))

    def available(self) -> bool:
        try:
            if not self.root.is_dir() or not os.access(self.root, os.W_OK):
                return False
        except OSError:
            return False
        try:
            return bool(self.seal.is_available())
        except Exception:
            return False

    def _require_available(self) -> None:
        _require(self.available(),
                 "the approved secure storage is unavailable; the vault is "
                 "closed", VaultUnavailable)

    # -- paths ----------------------------------------------------------

    @staticmethod
    def _namespace(program_id: str, principal_ref: str) -> Tuple[str, str]:
        program = hashlib.sha256(program_id.encode()).hexdigest()[:16]
        principal = hashlib.sha256(principal_ref.encode()).hexdigest()[:16]
        return program, principal

    def _directory(self, program_id: str, principal_ref: str) -> Path:
        program, principal = self._namespace(program_id, principal_ref)
        return self.root / "entries" / program / principal

    def _paths(self, entry: VaultEntry) -> Tuple[Path, Path]:
        return self.meta_path_for(entry.entry_id, entry.program_id,
                                  entry.principal_ref)

    def meta_path_for(self, entry_id: str, program_id: str,
                      principal_ref: str) -> Tuple[Path, Path]:
        """The two storage paths for one canonical entry identity."""
        _require(bool(_ENTRY_ID_RE.match(str(entry_id or ""))),
                 "vault entry identity is not canonical")
        directory = self._directory(program_id, principal_ref)
        return (directory / (entry_id + ".meta.json"),
                directory / (entry_id + ".blob"))

    # -- storage --------------------------------------------------------

    def write(self, entry: VaultEntry, payload: bytes) -> VaultReference:
        self._require_available()
        _require(isinstance(payload, bytes) and bool(payload),
                 "vault payload must be non-empty bytes", VaultError)
        _require(len(payload) <= self.policy.max_payload_bytes,
                 "vault payload exceeds the policy bound", VaultError)
        _require(len(payload) == entry.byte_size,
                 "vault payload size does not match its entry", VaultError)
        _require(_digest(payload) == entry.payload_digest,
                 "vault payload digest does not match its entry", VaultError)
        try:
            sealed = self.seal.seal(program_id=entry.program_id,
                                    principal_ref=entry.principal_ref,
                                    plaintext=payload)
        except VaultUnavailable:
            raise
        except Exception as exc:
            raise VaultUnavailable(
                "the approved seal provider failed; the vault is closed"
            ) from exc
        _require(isinstance(sealed, bytes) and bool(sealed),
                 "the seal provider returned no sealed bytes", VaultUnavailable)
        meta_path, blob_path = self._paths(entry)
        meta = entry.to_dict()
        meta["seal_backend_id"] = self.backend_id
        meta["sealed_digest"] = _digest(sealed)
        try:
            meta_path.parent.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                os.chmod(meta_path.parent, 0o700)
            _atomic_write(blob_path, sealed)
            try:
                _atomic_write(meta_path, _canonical(meta))
            except BaseException:
                blob_path.unlink(missing_ok=True)
                raise
        except OSError as exc:
            raise VaultUnavailable(
                "the approved secure storage refused the write") from exc
        return VaultReference(
            entry_id=entry.entry_id, program_id=entry.program_id,
            principal_ref=entry.principal_ref,
            tenant_handle=entry.tenant_handle,
            redaction_class=entry.redaction_class, purpose=entry.purpose,
            payload_digest=entry.payload_digest, byte_size=entry.byte_size,
            expires_epoch=entry.expires_epoch,
            seal_backend_id=self.backend_id)

    def read(self, entry: VaultEntry) -> bytes:
        self._require_available()
        meta_path, blob_path = self._paths(entry)
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            sealed = blob_path.read_bytes()
        except (OSError, ValueError) as exc:
            raise VaultIntegrityError("the vault entry is unreadable") from exc
        _require(isinstance(meta, Mapping), "vault metadata is malformed")
        _require(meta.get("seal_backend_id") == self.backend_id,
                 "the approved seal provider that wrote this entry is not "
                 "available", VaultUnavailable)
        stored = VaultEntry.from_dict(meta)
        _require(stored.entry_id == entry.entry_id,
                 "vault metadata identity mismatch")
        _require(stored.program_id == entry.program_id and
                 stored.principal_ref == entry.principal_ref,
                 "vault metadata namespace mismatch")
        _require(meta.get("sealed_digest") == _digest(sealed),
                 "the sealed vault bytes do not verify")
        try:
            plaintext = self.seal.open(program_id=entry.program_id,
                                       principal_ref=entry.principal_ref,
                                       sealed=sealed)
        except VaultUnavailable:
            raise
        except Exception as exc:
            raise VaultUnavailable(
                "the approved seal provider could not open the entry"
            ) from exc
        _require(isinstance(plaintext, bytes),
                 "the seal provider returned no content", VaultUnavailable)
        _require(_digest(plaintext) == entry.payload_digest,
                 "the vault content does not match its reference")
        _require(len(plaintext) == entry.byte_size,
                 "the vault content size does not match its reference")
        return plaintext

    def delete(self, entry: VaultEntry) -> None:
        meta_path, blob_path = self._paths(entry)
        for path in (meta_path, blob_path):
            try:
                path.unlink()
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise VaultUnavailable("the vault entry could not be purged"
                                       ) from exc

    def iter_entries(self) -> Tuple[VaultEntry, ...]:
        directory = self.root / "entries"
        entries = []
        if not directory.is_dir():
            return ()
        for path in sorted(directory.glob("*/*/*.meta.json")):
            try:
                meta = json.loads(path.read_text(encoding="utf-8"))
                entries.append(VaultEntry.from_dict(meta))
            except (OSError, ValueError, VaultError):
                continue
        return tuple(entries)

    # -- audit ----------------------------------------------------------

    def audit(self, record: VaultAccessRecord) -> None:
        line = _canonical(record.to_dict()) + b"\n"
        try:
            handle = os.open(str(self._audit_path),
                             os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(handle, line)
                os.fsync(handle)
            finally:
                os.close(handle)
        except OSError as exc:
            raise VaultUnavailable(
                "the vault access log is unavailable; the vault is closed"
            ) from exc

    def read_audit(self) -> Tuple[VaultAccessRecord, ...]:
        try:
            text = self._audit_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return ()
        except OSError as exc:
            raise VaultUnavailable("the vault access log is unreadable") from exc
        records = []
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                data = json.loads(line)
                records.append(VaultAccessRecord(
                    recorded_epoch=int(data["recorded_epoch"]),
                    entry_id=str(data["entry_id"]),
                    accessor_kind=AccessorKind(data["accessor_kind"]),
                    accessor_id=str(data["accessor_id"]),
                    program_id=str(data["program_id"]),
                    principal_ref=str(data["principal_ref"]),
                    purpose=str(data["purpose"]),
                    decision=str(data["decision"]),
                    reason=str(data.get("reason", ""))))
            except (ValueError, KeyError, TypeError):
                continue
        return tuple(records)


def _atomic_write(path: Path, data: bytes) -> None:
    handle, tmp_name = tempfile.mkstemp(dir=str(path.parent),
                                        prefix=".vault-")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


class EvidenceVault:
    """The restricted-tier facade.  Every path fails closed."""

    def __init__(self, backend: FileVaultBackend) -> None:
        _require(isinstance(backend, FileVaultBackend),
                 "an EvidenceVault requires a FileVaultBackend", VaultError)
        self.backend = backend
        self.policy = backend.policy

    # -- public projection ---------------------------------------------

    def store(self, *, program_id: str, principal_ref: str,
              tenant_handle: str, payload: bytes,
              redaction_class: VaultRedactionClass,
              purpose: VaultPurpose, now: int,
              retention_seconds: int = 900) -> VaultReference:
        """Seal and store one restricted artifact; return its public handle."""
        _opaque(program_id, "program_id")
        _opaque(principal_ref, "principal_ref")
        _opaque(tenant_handle, "tenant_handle", allow_empty=True)
        _require(isinstance(redaction_class, VaultRedactionClass),
                 "redaction class is invalid", VaultError)
        _require(isinstance(purpose, VaultPurpose),
                 "vault purpose is invalid", VaultError)
        _require(type(now) is int and now > 0,
                 "now must be a positive epoch", VaultError)
        _require(type(retention_seconds) is int and retention_seconds > 0,
                 "retention must be positive", VaultError)
        _require(retention_seconds <= self.policy.max_retention_seconds,
                 "retention exceeds the policy maximum", VaultError)
        _require(isinstance(payload, bytes) and bool(payload),
                 "vault payload must be non-empty bytes", VaultError)
        _require(len(payload) <= self.policy.max_payload_bytes,
                 "vault payload exceeds the policy maximum", VaultError)
        if redaction_class is VaultRedactionClass.UNAUTHENTICATED:
            _require(principal_ref == "unauthenticated",
                     "unauthenticated redaction requires the unauthenticated "
                     "principal", VaultError)
        self.backend._require_available()
        payload_digest = _digest(payload)
        stored = now
        expires = now + retention_seconds
        material = {
            "schema_version": VAULT_SCHEMA_VERSION,
            "program_id": program_id,
            "principal_ref": principal_ref,
            "tenant_handle": tenant_handle,
            "redaction_class": redaction_class.value,
            "purpose": purpose.value,
            "payload_digest": payload_digest,
            "byte_size": len(payload),
            "stored_epoch": stored,
            "expires_epoch": expires,
        }
        entry_id = "vault-" + _fingerprint(VAULT_SCHEMA_VERSION,
                                           material)[:16]
        entry = VaultEntry(
            entry_id=entry_id, program_id=program_id,
            principal_ref=principal_ref, tenant_handle=tenant_handle,
            redaction_class=redaction_class, purpose=purpose,
            payload_digest=payload_digest, byte_size=len(payload),
            stored_epoch=stored, expires_epoch=expires)
        reference = self.backend.write(entry, payload)
        try:
            self.backend.audit(VaultAccessRecord(
                recorded_epoch=now, entry_id=entry.entry_id,
                accessor_kind=AccessorKind.DETERMINISTIC_PIPELINE,
                accessor_id="evidence-vault:store", program_id=program_id,
                principal_ref=principal_ref, purpose=purpose.value,
                decision="stored"))
        except VaultUnavailable:
            # The audit trail is part of the storage guarantee: an unlogged
            # entry is not retained.
            self.backend.delete(entry)
            raise
        return reference

    def read(self, reference: VaultReference, *,
             program_id: str, principal_ref: str, tenant_handle: str,
             accessor_kind: AccessorKind, accessor_id: str,
             purpose: VaultPurpose, now: int) -> bytes:
        """Read one restricted artifact under program/principal/tenant isolation."""
        _require(isinstance(reference, VaultReference),
                 "a vault reference is required", VaultError)
        _require(isinstance(accessor_kind, AccessorKind),
                 "accessor kind is invalid", VaultError)
        _opaque(program_id, "program_id")
        _opaque(principal_ref, "principal_ref")
        _opaque(tenant_handle, "tenant_handle", allow_empty=True)
        _opaque(accessor_id, "accessor_id")
        _require(isinstance(purpose, VaultPurpose),
                 "vault purpose is invalid", VaultError)
        _require(type(now) is int and now > 0,
                 "now must be a positive epoch", VaultError)
        self.backend._require_available()

        def deny(reason: str) -> None:
            self.backend.audit(VaultAccessRecord(
                recorded_epoch=now, entry_id=reference.entry_id,
                accessor_kind=accessor_kind, accessor_id=accessor_id,
                program_id=program_id, principal_ref=principal_ref,
                purpose=purpose.value, decision="denied", reason=reason))
            raise VaultAccessDenied(reason)

        if reference.program_id != program_id:
            deny("cross-program vault access is refused")
        if reference.principal_ref != principal_ref:
            deny("cross-principal vault access is refused")
        if reference.tenant_handle != tenant_handle:
            deny("cross-tenant vault access is refused")
        if accessor_kind is AccessorKind.MODEL and \
                not self.policy.allow_model_access:
            deny("model access to vault content is refused by policy")
        if now >= reference.expires_epoch:
            self.backend.audit(VaultAccessRecord(
                recorded_epoch=now, entry_id=reference.entry_id,
                accessor_kind=accessor_kind, accessor_id=accessor_id,
                program_id=program_id, principal_ref=principal_ref,
                purpose=purpose.value, decision="denied",
                reason="the vault entry has expired"))
            raise VaultExpired("the vault entry has expired")
        meta_path, _blob_path = self.backend.meta_path_for(
            reference.entry_id, program_id, principal_ref)
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            entry = VaultEntry.from_dict(meta)
        except (OSError, ValueError, VaultError) as exc:
            raise VaultIntegrityError(
                "the vault entry metadata is unavailable") from exc
        if entry.entry_id != reference.entry_id or \
                entry.program_id != reference.program_id or \
                entry.principal_ref != reference.principal_ref or \
                entry.tenant_handle != reference.tenant_handle or \
                entry.payload_digest != reference.payload_digest or \
                entry.expires_epoch != reference.expires_epoch:
            deny("the vault reference does not match the stored entry")
        payload = self.backend.read(entry)
        self.backend.audit(VaultAccessRecord(
            recorded_epoch=now, entry_id=entry.entry_id,
            accessor_kind=accessor_kind, accessor_id=accessor_id,
            program_id=program_id, principal_ref=principal_ref,
            purpose=purpose.value, decision="granted"))
        return payload

    def metadata(self, reference: VaultReference, *, now: int
                 ) -> Dict[str, Any]:
        """Public metadata; never content, never a storage path."""
        _require(isinstance(reference, VaultReference),
                 "a vault reference is required", VaultError)
        _require(type(now) is int and now > 0,
                 "now must be a positive epoch", VaultError)
        data = reference.to_public_dict()
        data["expired"] = now >= reference.expires_epoch
        data["available"] = self.backend.available()
        self.backend.audit(VaultAccessRecord(
            recorded_epoch=now, entry_id=reference.entry_id,
            accessor_kind=AccessorKind.DETERMINISTIC_PIPELINE,
            accessor_id="evidence-vault:metadata",
            program_id=reference.program_id,
            principal_ref=reference.principal_ref,
            purpose=reference.purpose.value, decision="metadata"))
        return data

    def purge_expired(self, *, now: int) -> int:
        _require(type(now) is int and now > 0,
                 "now must be a positive epoch", VaultError)
        self.backend._require_available()
        purged = 0
        for entry in self.backend.iter_entries():
            if now >= entry.expires_epoch:
                self.backend.delete(entry)
                self.backend.audit(VaultAccessRecord(
                    recorded_epoch=now, entry_id=entry.entry_id,
                    accessor_kind=AccessorKind.DETERMINISTIC_PIPELINE,
                    accessor_id="evidence-vault:purge",
                    program_id=entry.program_id,
                    principal_ref=entry.principal_ref,
                    purpose=entry.purpose.value, decision="purged",
                    reason="retention elapsed"))
                purged += 1
        return purged

    def access_log(self, *, accessor_kind: AccessorKind) -> Tuple[VaultAccessRecord, ...]:
        """Read the audit log; model access is refused by default."""
        _require(isinstance(accessor_kind, AccessorKind),
                 "accessor kind is invalid", VaultError)
        if accessor_kind is AccessorKind.MODEL and \
                not self.policy.allow_model_access:
            raise VaultAccessDenied(
                "model access to the vault access log is refused by policy")
        return self.backend.read_audit()


def now_epoch() -> int:
    """Convenience only; every contract function takes an explicit epoch."""
    return int(time.time())
