"""Focused tests for the restricted evidence vault (W2 / Model 2).

The vault is the second tier behind the sanitized public projection.  These
tests prove the required properties without any network access:

* fail-closed when no approved seal provider is available;
* no plaintext (and no secret canary) at rest or in the audit log;
* program / principal / tenant isolation;
* short retention and purge;
* model access refused by default;
* tampered references refused;
* every access is logged.

The ``SealDouble`` below is a test double, not a security claim: it
exists so the storage/isolation behaviour can be exercised offline.  The
production default is ``NullSealProvider``, which refuses everything.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent.evidence_vault import (
    AccessorKind, EvidenceVault, FileVaultBackend, NullSealProvider,
    VaultAccessDenied, VaultError, VaultExpired, VaultIntegrityError,
    VaultPolicy, VaultPurpose, VaultRedactionClass, VaultReference,
    VaultUnavailable,
)

PROGRAM = "1078"
OTHER_PROGRAM = "4410"
PRINCIPAL = "principal-a"
OTHER_PRINCIPAL = "principal-b"
TENANT = "tenant-1"
OTHER_TENANT = "tenant-2"
NOW = 1_700_000_000
CANARY = b"sk-live-CANARY0123456789abcdef"


class SealDouble:
    """Deterministic test double.  Not cryptography; not a security claim."""

    def __init__(self, backend_id="test-seal-double-not-secure"):
        self._backend_id = backend_id

    @property
    def backend_id(self):
        return self._backend_id

    def is_available(self):
        return True

    def seal(self, *, program_id, principal_ref, plaintext):
        return b"TESTSEAL:" + bytes(byte ^ 0x5A for byte in plaintext)

    def open(self, *, program_id, principal_ref, sealed):
        assert sealed.startswith(b"TESTSEAL:")
        return bytes(byte ^ 0x5A for byte in sealed[len(b"TESTSEAL:"):])


def _vault(tmp_path, *, policy=None, seal=None):
    backend = FileVaultBackend(
        tmp_path / "vault",
        seal=seal if seal is not None else SealDouble(),
        policy=policy)
    return EvidenceVault(backend)


def _store(vault, *, payload=CANARY, program=PROGRAM, principal=PRINCIPAL,
           tenant=TENANT, retention=60, now=NOW):
    return vault.store(
        program_id=program, principal_ref=principal, tenant_handle=tenant,
        payload=payload, redaction_class=VaultRedactionClass.FIELD_LEVEL,
        purpose=VaultPurpose.SEMANTIC_PROOF, now=now,
        retention_seconds=retention)


def _read(vault, reference, *, program=PROGRAM, principal=PRINCIPAL,
          tenant=TENANT, accessor=AccessorKind.OPERATOR, now=NOW):
    return vault.read(
        reference, program_id=program, principal_ref=principal,
        tenant_handle=tenant, accessor_kind=accessor,
        accessor_id="operator-1", purpose=VaultPurpose.SEMANTIC_PROOF,
        now=now)


class TestFailClosed:
    def test_unconfigured_seal_provider_refuses_everything(self, tmp_path):
        vault = EvidenceVault(FileVaultBackend(tmp_path / "vault"))
        assert isinstance(vault.backend.seal, NullSealProvider)
        assert vault.backend.available() is False
        with pytest.raises(VaultUnavailable):
            _store(vault)
        assert list((tmp_path / "vault").rglob("*.meta.json")) == []

    def test_repository_root_is_refused(self):
        repo_root = Path(__file__).resolve().parent.parent
        with pytest.raises(VaultUnavailable):
            FileVaultBackend(repo_root / "vault-inside-repository",
                             seal=SealDouble())

    def test_provider_loss_after_store_fails_closed(self, tmp_path):
        vault = _vault(tmp_path)
        reference = _store(vault)
        vault.backend.seal = SealDouble(backend_id="different-provider")
        with pytest.raises(VaultUnavailable):
            _read(vault, reference)

    def test_policy_bounds_are_enforced(self, tmp_path):
        vault = _vault(tmp_path, policy=VaultPolicy(max_payload_bytes=16))
        with pytest.raises(VaultError):
            _store(vault, payload=b"x" * 17)
        with pytest.raises(VaultError):
            _store(vault, payload=b"")
        with pytest.raises(VaultError):
            _store(vault, retention=10_000)
        with pytest.raises(VaultError):
            VaultPolicy(allow_model_access=True)


class TestRoundTripAndIsolation:
    def test_round_trip_and_no_plaintext_at_rest(self, tmp_path):
        vault = _vault(tmp_path)
        reference = _store(vault)
        assert _read(vault, reference) == CANARY
        for path in (tmp_path / "vault").rglob("*"):
            if path.is_file():
                assert CANARY not in path.read_bytes()
        metadata = vault.metadata(reference, now=NOW)
        serialized = json.dumps(metadata)
        assert CANARY.decode() not in serialized
        assert metadata["program_id"] == PROGRAM
        assert metadata["principal_ref"] == PRINCIPAL
        assert "payload_digest" not in metadata
        assert "seal_backend_id" not in metadata
        assert metadata["entry_id"] == reference.entry_id
        assert reference.payload_digest  # the restricted handle still binds it

    def test_program_principal_tenant_isolation(self, tmp_path):
        vault = _vault(tmp_path)
        reference = _store(vault)
        for kwargs in (
                {"program": OTHER_PROGRAM},
                {"principal": OTHER_PRINCIPAL},
                {"tenant": OTHER_TENANT}):
            with pytest.raises(VaultAccessDenied):
                _read(vault, reference, **kwargs)
        assert _read(vault, reference) == CANARY
        log = vault.access_log(accessor_kind=AccessorKind.OPERATOR)
        decisions = [record.decision for record in log]
        assert decisions.count("denied") == 3
        assert decisions.count("granted") == 1

    def test_model_access_is_refused_by_default(self, tmp_path):
        vault = _vault(tmp_path)
        reference = _store(vault)
        with pytest.raises(VaultAccessDenied):
            _read(vault, reference, accessor=AccessorKind.MODEL)
        with pytest.raises(VaultAccessDenied):
            vault.access_log(accessor_kind=AccessorKind.MODEL)
        log = vault.access_log(accessor_kind=AccessorKind.OPERATOR)
        assert any(record.decision == "denied" and
                   record.accessor_kind is AccessorKind.MODEL for record in log)

    def test_access_log_holds_references_not_content(self, tmp_path):
        vault = _vault(tmp_path)
        reference = _store(vault)
        _read(vault, reference)
        log = vault.access_log(accessor_kind=AccessorKind.OPERATOR)
        assert {record.decision for record in log} >= {"stored", "granted"}
        log_path = tmp_path / "vault" / "access.jsonl"
        assert log_path.is_file()
        assert CANARY not in log_path.read_bytes()
        for record in log:
            assert record.entry_id == reference.entry_id
            assert CANARY.decode() not in json.dumps(record.to_dict())


class TestRetentionAndIntegrity:
    def test_expiry_refuses_and_purge_removes(self, tmp_path):
        vault = _vault(tmp_path)
        reference = _store(vault, retention=10)
        with pytest.raises(VaultExpired):
            _read(vault, reference, now=NOW + 10)
        assert vault.purge_expired(now=NOW + 10) == 1
        assert vault.backend.iter_entries() == ()
        log = vault.access_log(accessor_kind=AccessorKind.OPERATOR)
        assert any(record.decision == "purged" for record in log)

    def test_tampered_reference_is_refused(self):
        with pytest.raises(VaultIntegrityError):
            VaultReference.from_dict({
                "schema_version": "bbh-evidence-vault-v1",
                "entry_id": "vault-0123456789abcdef",
                "program_id": PROGRAM,
                "principal_ref": PRINCIPAL,
                "tenant_handle": TENANT,
                "redaction_class": "field_level",
                "purpose": "semantic_proof",
                "payload_digest": "a" * 64,
                "byte_size": 8,
                "expires_epoch": NOW + 60,
                "seal_backend_id": "test",
                "fingerprint": "0" * 64,
            })

    def test_entry_identity_is_content_derived(self, tmp_path):
        vault = _vault(tmp_path)
        first = _store(vault)
        second = _store(vault, now=NOW + 1)
        assert first.entry_id != second.entry_id
        assert first.payload_digest == second.payload_digest
        repeated = _store(vault)
        assert repeated.entry_id == first.entry_id
