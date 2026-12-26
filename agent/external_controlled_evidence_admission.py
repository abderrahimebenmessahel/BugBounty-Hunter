"""Phase 47: admission boundary for evidence produced by Phase 31.

This module is deliberately post-execution only.  It has no transport,
authorization, credential, DNS, or execution surface.  It validates a
complete, already-produced Phase 31 result and stores a bounded immutable
record in the existing research-state journal.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Mapping
from urllib.parse import urlparse

from agent.controlled_evidence import EvidenceResultStatus
from agent.live_authorization import LiveAuthorization
from agent.live_validation import LiveEvidenceRecord, LiveValidationStatus
from agent.mission_control import MissionState, MissionStateEnum, MissionProvenance
from agent.research_state_kernel import ResearchEventType, ResearchStateRepository, ResearchStateSnapshot
from ingestion.transport import PROVENANCE_TOKEN_FACTORY, ProvenanceClassification, ProvenanceToken, TRUSTED_TRANSPORT_REGISTRY
from models.scope import Scope
from scope_validator import AuthorizationResult, ScopeValidator

SCHEMA_VERSION = "bbh-external-controlled-evidence-v1"


def _digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]


def _live_fingerprint(value: LiveEvidenceRecord) -> str:
    return _digest(value.to_dict())


def _scope_fingerprint(scope: Scope) -> str:
    """The admission form of the scope digest, 16 hex characters.

    It MUST agree with the canonical form in
    ``agent/phase64_campaign_integrity.py`` -- that is what
    ``tools/prepare_pending_operator_declaration.py`` asserts on every run.
    The canonical form hashes only the scope's identity-bearing fields, so
    this one used to disagree the moment the scope was re-read: the payload
    carries ``last_validated``, and a digest that moves without the scope
    changing cannot bind an external record to the scope it was admitted
    against.  Both forms now share one exclusion.
    """
    from agent.phase64_campaign_integrity import (
        _NON_IDENTITY_SCOPE_FIELDS, _binding_digest)
    payload = scope.to_dict()
    identity = {key: value for key, value in payload.items()
                if key not in _NON_IDENTITY_SCOPE_FIELDS}
    return _binding_digest(identity)[:16]


def _evidence_fingerprint(value: object) -> str:
    """Fingerprint only the existing, bounded evidence representation."""
    serializer = getattr(value, "to_dict", None)
    if callable(serializer):
        return _digest(serializer())
    return _digest({name: getattr(value, name, None) for name in (
        "result_id", "controlled_request_id", "program_id", "status",
        "evidence_collected")})


class ExternalAdmissionStatus(str, Enum):
    ADMITTED = "admitted"
    REJECTED = "rejected"


class ExternalRejectionReason(str, Enum):
    MALFORMED = "malformed"
    PROVENANCE_INVALID = "provenance_invalid"
    IDENTITY_MISMATCH = "identity_mismatch"
    SCOPE_MISMATCH = "scope_mismatch"
    TARGET_MISMATCH = "target_mismatch"
    AUTHORIZATION_INVALID = "authorization_invalid"
    APPROVAL_INVALID = "approval_invalid"
    EXECUTION_INVALID = "execution_invalid"
    EVIDENCE_INVALID = "evidence_invalid"
    INTEGRITY_INVALID = "integrity_invalid"
    TEMPORALLY_INVALID = "temporally_invalid"
    DUPLICATE = "duplicate"


@dataclass(frozen=True)
class ExternalControlledEvidenceRecord:
    """Bounded, secret-free representation of one already-completed GET.

    The record intentionally contains only references, safe response metadata,
    and digests.  It is not a request and cannot be used to invoke Phase 31.
    """
    record_id: str
    program_id: str
    scope_fingerprint: str
    asset_value: str
    target_url: str
    method: str
    path: str
    port: int
    test_case_id: str
    controlled_request_id: str
    mission_id: str
    live_authorization_reference: str
    approval_reference: str
    execution_epoch: int
    transport_type: str
    provenance_classification: str
    provenance_timestamp: str
    provenance_request_id: str | None
    evidence_result_id: str
    live_evidence_fingerprint: str
    evidence_fingerprint: str
    response_status: str
    safe_response_metadata: tuple[tuple[str, str], ...]
    bounded_preview_digest: str
    valid_until_epoch: int
    fingerprint: str

    @classmethod
    def create(cls, *, program_id: str, scope: Scope, asset_value: str,
               target_url: str, method: str, test_case_id: str,
               controlled_request_id: str, mission_id: str,
               authorization: LiveAuthorization, approval_reference: str,
               execution_epoch: int, provenance: ProvenanceToken,
               evidence_result_id: str, live_evidence: LiveEvidenceRecord,
               evidence_fingerprint: str, response_status: str,
               safe_response_metadata: Mapping[str, str] = {},
               bounded_preview: str = "", valid_until_epoch: int | None = None):
        parsed = urlparse(target_url)
        port = parsed.port or (443 if parsed.scheme == "https" else 0)
        safe = tuple(sorted((str(k), str(v)) for k, v in safe_response_metadata.items()))
        until = authorization.expiration_epoch if valid_until_epoch is None else valid_until_epoch
        material = (SCHEMA_VERSION, program_id, _scope_fingerprint(scope), asset_value,
                    target_url, method, parsed.path or "/", str(port), test_case_id,
                    controlled_request_id, mission_id, authorization.authorization_reference,
                    approval_reference, str(execution_epoch), provenance.transport_type,
                    provenance.classification.value, provenance.timestamp,
                    provenance.request_id or "", evidence_result_id,
                    _live_fingerprint(live_evidence), evidence_fingerprint, response_status,
                    safe, _digest(bounded_preview), str(until))
        fp = _digest(material)
        return cls("external-evidence-" + fp, program_id, _scope_fingerprint(scope), asset_value,
                   target_url, method, parsed.path or "/", port, test_case_id,
                   controlled_request_id, mission_id, authorization.authorization_reference,
                   approval_reference, execution_epoch, provenance.transport_type,
                   provenance.classification.value, provenance.timestamp, provenance.request_id,
                   evidence_result_id, _live_fingerprint(live_evidence), evidence_fingerprint,
                   response_status, safe, _digest(bounded_preview), until, fp)

    def to_record(self, status: ExternalAdmissionStatus, reason: str) -> dict:
        data = {"record_id": self.record_id, "program_id": self.program_id,
                "schema_version": SCHEMA_VERSION, "status": status.value, "reason": reason,
                "external_fingerprint": self.fingerprint, "scope_fingerprint": self.scope_fingerprint,
                "asset_value": self.asset_value, "target_url": self.target_url, "method": self.method,
                "path": self.path, "port": self.port, "test_case_id": self.test_case_id,
                "controlled_request_id": self.controlled_request_id, "mission_id": self.mission_id,
                "live_authorization_reference": self.live_authorization_reference,
                "approval_reference": self.approval_reference, "execution_epoch": self.execution_epoch,
                "transport_type": self.transport_type,
                "provenance_classification": self.provenance_classification,
                "provenance_timestamp": self.provenance_timestamp,
                "provenance_request_id": self.provenance_request_id,
                "evidence_result_id": self.evidence_result_id,
                "live_evidence_fingerprint": self.live_evidence_fingerprint,
                "evidence_fingerprint": self.evidence_fingerprint,
                "response_status": self.response_status,
                "safe_response_metadata": list(self.safe_response_metadata),
                "bounded_preview_digest": self.bounded_preview_digest,
                "valid_until_epoch": self.valid_until_epoch}
        data["fingerprint"] = _digest(data)
        return data


@dataclass(frozen=True)
class ExternalAdmissionDecision:
    status: ExternalAdmissionStatus
    record_id: str
    reason: str
    snapshot: ResearchStateSnapshot
    execution_authorized: bool = False


def replay_admitted_external_evidence(repository: ResearchStateRepository, program_id: str):
    """Return only fingerprint-verified, durably admitted external evidence.

    This is the evidence representation consumed by Phase 45.  A transient
    caller object never qualifies merely by resembling an external record.
    """
    if repository.program_id != program_id:
        raise ValueError("external evidence replay program mismatch")
    result = []
    for item in repository.load_records():
        if item.get("schema_version") != SCHEMA_VERSION or item.get("status") != ExternalAdmissionStatus.ADMITTED.value:
            continue
        material = dict(item); supplied = material.pop("fingerprint", None)
        if supplied != _digest(material):
            raise ValueError("forged external evidence record")
        if (item.get("provenance_classification") != ProvenanceClassification.EXECUTION_AUTHORIZED.value
                or not str(item.get("record_id", "")).startswith("external-evidence-")):
            raise ValueError("untrusted external evidence source")
        result.append(MappingProxyType(dict(item)))
    return tuple(sorted(result, key=lambda item: item["record_id"]))


def _empty_snapshot(repository: ResearchStateRepository) -> ResearchStateSnapshot:
    from agent.research_state_kernel import replay
    return repository.load_snapshot() if repository.path.exists() else replay(repository.program_id, ())


def _reject(repository: ResearchStateRepository, record: ExternalControlledEvidenceRecord,
            reason: ExternalRejectionReason) -> ExternalAdmissionDecision:
    saved = record.to_record(ExternalAdmissionStatus.REJECTED, reason.value)
    saved["record_id"] = "rejection-" + record.record_id + "-" + reason.value
    material = dict(saved); material.pop("fingerprint", None); saved["fingerprint"] = _digest(material)
    snapshot = repository.append_batch(((ResearchEventType.EXTERNAL_EVIDENCE_REJECTED,
                                         record.record_id, (reason.value,)),), (saved,))
    return ExternalAdmissionDecision(ExternalAdmissionStatus.REJECTED, record.record_id, reason.value, snapshot)


def _expected_fingerprint(record: ExternalControlledEvidenceRecord) -> str:
    material = (SCHEMA_VERSION, record.program_id, record.scope_fingerprint, record.asset_value,
                record.target_url, record.method, record.path, str(record.port), record.test_case_id,
                record.controlled_request_id, record.mission_id, record.live_authorization_reference,
                record.approval_reference, str(record.execution_epoch), record.transport_type,
                record.provenance_classification, record.provenance_timestamp,
                record.provenance_request_id or "", record.evidence_result_id,
                record.live_evidence_fingerprint, record.evidence_fingerprint, record.response_status,
                record.safe_response_metadata, record.bounded_preview_digest, str(record.valid_until_epoch))
    return _digest(material)


def admit_external_controlled_evidence(*, repository: ResearchStateRepository,
                                       record: ExternalControlledEvidenceRecord, scope: Scope,
                                       authorization: LiveAuthorization, mission: MissionState,
                                       controlled_request, evidence_result, live_evidence: LiveEvidenceRecord,
                                       current_epoch: int) -> ExternalAdmissionDecision:
    """Admit exactly one verified Phase 31 result; never contact a target."""
    if not isinstance(record, ExternalControlledEvidenceRecord):
        raise ValueError("external controlled evidence record is required")
    if repository.program_id != record.program_id:
        return ExternalAdmissionDecision(ExternalAdmissionStatus.REJECTED, record.record_id,
                                         ExternalRejectionReason.IDENTITY_MISMATCH.value,
                                         _empty_snapshot(repository))
    if any(item.get("record_id") == record.record_id for item in repository.load_records()):
        return _reject(repository, record, ExternalRejectionReason.DUPLICATE)
    if record.fingerprint != _expected_fingerprint(record) or record.record_id != "external-evidence-" + record.fingerprint:
        return _reject(repository, record, ExternalRejectionReason.INTEGRITY_INVALID)
    if (not TRUSTED_TRANSPORT_REGISTRY.is_registered(record.transport_type)
            or record.provenance_classification != ProvenanceClassification.EXECUTION_AUTHORIZED.value):
        return _reject(repository, record, ExternalRejectionReason.PROVENANCE_INVALID)
    reconstructed = PROVENANCE_TOKEN_FACTORY.reconstruct(record.transport_type,
        ProvenanceClassification(record.provenance_classification), record.provenance_timestamp,
        record.provenance_request_id)
    if reconstructed.classification is not ProvenanceClassification.EXECUTION_AUTHORIZED:
        return _reject(repository, record, ExternalRejectionReason.PROVENANCE_INVALID)
    if scope.program_id != record.program_id or record.scope_fingerprint != _scope_fingerprint(scope):
        return _reject(repository, record, ExternalRejectionReason.SCOPE_MISMATCH)
    parsed = urlparse(record.target_url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or (parsed.path or "/") != record.path or (parsed.port or 443) != record.port):
        return _reject(repository, record, ExternalRejectionReason.TARGET_MISMATCH)
    validator = ScopeValidator(); validator.load_scope(scope)
    if (record.asset_value not in {asset.value for asset in scope.in_scope}
            or validator.validate(record.program_id, parsed.hostname) is not AuthorizationResult.AUTHORIZED):
        return _reject(repository, record, ExternalRejectionReason.SCOPE_MISMATCH)
    if (not isinstance(authorization, LiveAuthorization) or authorization.program_id != record.program_id
            or authorization.auth_id != live_evidence.auth_id
            or authorization.authorization_reference != record.live_authorization_reference
            or authorization.test_case_id != record.test_case_id or authorization.hostname != parsed.hostname
            or record.method not in authorization.permitted_methods or record.path not in authorization.allowed_paths
            or record.execution_epoch > authorization.expiration_epoch):
        return _reject(repository, record, ExternalRejectionReason.AUTHORIZATION_INVALID)
    if not record.approval_reference or not authorization.human_approval_recorded:
        return _reject(repository, record, ExternalRejectionReason.APPROVAL_INVALID)
    if (not isinstance(mission, MissionState) or mission.plan.program_id != record.program_id
            or mission.plan.provenance is not MissionProvenance.LIVE_REAL
            or mission.state is not MissionStateEnum.EXECUTABLE or mission.plan.mission_id != record.mission_id
            or mission.plan.target_reference != record.target_url):
        return _reject(repository, record, ExternalRejectionReason.EXECUTION_INVALID)
    if (getattr(controlled_request, "request_id", None) != record.controlled_request_id
            or getattr(controlled_request, "program_id", None) != record.program_id
            or getattr(controlled_request, "test_parameters", {}).get("test_case_id") != record.test_case_id
            or getattr(controlled_request, "provenance_token", None) is None
            or controlled_request.provenance_token.classification is not ProvenanceClassification.EXECUTION_AUTHORIZED):
        return _reject(repository, record, ExternalRejectionReason.EXECUTION_INVALID)
    if (getattr(evidence_result, "result_id", None) != record.evidence_result_id
            or getattr(evidence_result, "program_id", None) != record.program_id
            or getattr(evidence_result, "controlled_request_id", None) != record.controlled_request_id
            or getattr(evidence_result, "status", None) is not EvidenceResultStatus.COMPLETED
            or _evidence_fingerprint(evidence_result) != record.evidence_fingerprint):
        return _reject(repository, record, ExternalRejectionReason.EVIDENCE_INVALID)
    # ``LiveEvidenceRecord.target`` is the query-stripped shadow produced by the
    # frozen ``_safe_target`` sanitizer; the exact identity the frozen scope gate
    # validated is preserved verbatim inside ``scope_decision``.  A query-bearing
    # ``target_url`` cannot match both the mission reference (whose ``sanitize_url``
    # retains parameter names) and the sanitized shadow, so compare against the
    # authoritative decision form and fall back to the shadow only when the
    # decision carries no target.  The decision is covered by the live evidence
    # fingerprint below, so this binds the query-bearing identity, not just it.
    authoritative_target = live_evidence.target
    scope_decision = live_evidence.scope_decision
    if isinstance(scope_decision, dict) and scope_decision.get("target"):
        authoritative_target = scope_decision["target"]
    if (live_evidence.program_id != record.program_id or live_evidence.test_case_id != record.test_case_id
            or authoritative_target != record.target_url or live_evidence.method != record.method
            or live_evidence.status != LiveValidationStatus.VERIFIED_LIVE.value
            or _live_fingerprint(live_evidence) != record.live_evidence_fingerprint):
        return _reject(repository, record, ExternalRejectionReason.EVIDENCE_INVALID)
    if current_epoch > record.valid_until_epoch or record.execution_epoch > current_epoch:
        return _reject(repository, record, ExternalRejectionReason.TEMPORALLY_INVALID)
    saved = record.to_record(ExternalAdmissionStatus.ADMITTED, "verified Phase 31 controlled external evidence")
    snapshot = repository.append_batch(((ResearchEventType.EXTERNAL_EVIDENCE_ADMITTED, record.record_id,
                                         (record.evidence_result_id, record.test_case_id, record.mission_id)),), (saved,))
    return ExternalAdmissionDecision(ExternalAdmissionStatus.ADMITTED, record.record_id,
                                     "admitted Phase 31 controlled external evidence", snapshot)
