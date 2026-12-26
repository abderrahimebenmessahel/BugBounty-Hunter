"""Offline-only integrity primitives for the bounded Phase 64 driver."""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path


class AuthenticationState(str, Enum):
    NONE_CONFIRMED = "none_confirmed"
    BEARER_COMPATIBLE = "bearer_compatible"
    OTHER_SUPPORTED_CAPABILITY = "other_supported_capability"
    UNKNOWN = "unknown"
    INCOMPATIBLE = "incompatible"


def authentication_permits_none(state: AuthenticationState) -> bool:
    """Phase 64's no-credential GET may use only an explicit NONE proof."""
    return state is AuthenticationState.NONE_CONFIRMED


class CampaignStateError(ValueError):
    pass


class ApplicationProvenanceError(ValueError):
    """The Phase64 application-level chain is incomplete or inconsistent."""


@dataclass(frozen=True)
class Phase64ApplicationProvenance:
    """A canonical, self-verifying binding for one Phase64 GET.

    This supplements, and never replaces, the existing Phase20/21 transport
    token.  It exists because that token proves the HackerOne scope acquisition
    but does not itself bind the later workflow, approved task, controlled
    request, target, or Phase64 parsing schema into one application record.
    """

    schema_version: int
    campaign_id: str
    program_id: str
    scope_fingerprint: str
    acquisition_request_id: str
    acquisition_transport_type: str
    acquisition_classification: str
    workflow_id: str
    task_id: str
    request_id: str
    target_url: str
    method: str
    authentication_state: str
    binding_digest: str

    def to_dict(self) -> dict:
        return asdict(self)


def _binding_digest(fields: dict) -> str:
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


#: The scope payload's NON-IDENTITY fields, excluded from the fingerprint.
#: ``last_validated`` is a read timestamp, and ``notes`` is operator prose:
#: neither is part of what the scope DECLARES.  Hashing them made the digest
#: change on every re-validation while the scope was byte-for-byte identical,
#: which broke every campaign that binds to it (the campaign id is derived
#: from this value) and every test that pins it -- 23 failures on 2026-11-08
#: from one re-read.  A fingerprint that moves without the thing it names
#: moving cannot detect the change it exists to detect.
_NON_IDENTITY_SCOPE_FIELDS = ("last_validated", "notes")


def _identity_scope_json(scope: object) -> bytes:
    """The canonical, identity-only serialization of a scope.

    Every digest of a scope -- the snapshot capture's, the admission record's,
    the campaign manager's -- hashes THIS, so they cannot drift apart.  Before
    2026-11-08 each site wrote its own ``sha256(json.dumps(scope.to_dict()))``
    over the full payload, which meant a single re-read changed all of them
    while the scope itself did not change.
    """
    to_dict = getattr(scope, "to_dict", None)
    if not callable(to_dict):
        raise ApplicationProvenanceError("scope_not_serializable")
    payload = to_dict()
    identity = {key: value for key, value in payload.items()
                if key not in _NON_IDENTITY_SCOPE_FIELDS}
    return json.dumps(identity, sort_keys=True,
                      separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def scope_fingerprint(scope: object) -> str:
    """Return a deterministic fingerprint of the exact normalized scope.

    Identity-bearing fields only: the program, its in-scope and out-of-scope
    entries, the allowed asset types, the restrictions and testing
    limitations, the source platform and the semantics version.  Re-reading
    the same scope therefore yields the same digest, and a real scope change
    yields a different one -- which is the whole contract of a fingerprint.
    """
    to_dict = getattr(scope, "to_dict", None)
    if not callable(to_dict):
        raise ApplicationProvenanceError("scope_not_serializable")
    payload = to_dict()
    if not isinstance(payload, dict):
        raise ApplicationProvenanceError("scope_not_serializable")
    identity = {key: value for key, value in payload.items()
                if key not in _NON_IDENTITY_SCOPE_FIELDS}
    return _binding_digest(identity)


def issue_application_provenance(*, campaign_id: str, program_id: str,
                                 scope_fingerprint_value: str,
                                 acquisition_token: object, workflow_id: str,
                                 task_id: str, request_id: str,
                                 target_url: str, method: str,
                                 authentication_state: AuthenticationState
                                 ) -> Phase64ApplicationProvenance:
    """Bind only an explicit NONE-confirmed Phase64 GET to trusted acquisition."""
    from ingestion.transport import ProvenanceClassification, ProvenanceToken

    if not authentication_permits_none(authentication_state):
        raise ApplicationProvenanceError("authentication_not_none_confirmed")
    if (not isinstance(acquisition_token, ProvenanceToken)
            or acquisition_token.classification is not ProvenanceClassification.EXECUTION_AUTHORIZED
            or not isinstance(acquisition_token.request_id, str)
            or not acquisition_token.request_id):
        raise ApplicationProvenanceError("acquisition_provenance_invalid")
    fields = {
        "schema_version": 1,
        "campaign_id": campaign_id,
        "program_id": program_id,
        "scope_fingerprint": scope_fingerprint_value,
        "acquisition_request_id": acquisition_token.request_id,
        "acquisition_transport_type": acquisition_token.transport_type,
        "acquisition_classification": acquisition_token.classification.value,
        "workflow_id": workflow_id,
        "task_id": task_id,
        "request_id": request_id,
        "target_url": target_url,
        "method": method,
        "authentication_state": authentication_state.value,
    }
    if (any(not isinstance(value, str) or not value for key, value in fields.items()
            if key != "schema_version") or method != "GET"):
        raise ApplicationProvenanceError("application_binding_invalid")
    return Phase64ApplicationProvenance(**fields, binding_digest=_binding_digest(fields))


def validate_application_provenance(provenance: object, *, campaign_id: str,
                                    program_id: str, scope_fingerprint_value: str,
                                    workflow_id: str, task_id: str,
                                    request_id: str, target_url: str,
                                    method: str,
                                    authentication_state: AuthenticationState) -> bool:
    """Fail closed unless every Phase64 application identity is exactly bound."""
    if not isinstance(provenance, Phase64ApplicationProvenance):
        return False
    fields = provenance.to_dict()
    digest = fields.pop("binding_digest", None)
    expected = {
        "schema_version": 1, "campaign_id": campaign_id, "program_id": program_id,
        "scope_fingerprint": scope_fingerprint_value, "workflow_id": workflow_id,
        "task_id": task_id, "request_id": request_id, "target_url": target_url,
        "method": method, "authentication_state": authentication_state.value,
    }
    return (digest == _binding_digest(fields) and all(fields.get(key) == value for key, value in expected.items())
            and authentication_permits_none(authentication_state)
            and fields.get("acquisition_classification") == "execution_authorized"
            and bool(fields.get("acquisition_request_id"))
            and bool(fields.get("acquisition_transport_type")))


class CampaignState:
    """Durable, fail-closed pre-transport reservations for one campaign.

    This is campaign accounting, not an execution authority or replacement for
    MissionExecutionLedger. A reservation is intentionally never released.
    """
    def __init__(self, path: str | Path, campaign_id: str, max_programs: int = 10,
                 max_requests: int = 10):
        self.path, self.campaign_id = Path(path), campaign_id
        self.max_programs, self.max_requests = max_programs, max_requests
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.data = self._load()

    def _load(self) -> dict:
        if not self.path.exists():
            return {"campaign_id": self.campaign_id, "programs": [], "reservations": {}, "rejections": {}, "provenance": {}}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CampaignStateError("campaign_state_corrupt") from exc
        if (not isinstance(data, dict) or data.get("campaign_id") != self.campaign_id
                or not isinstance(data.get("programs"), list)
                or not isinstance(data.get("reservations"), dict)):
            raise CampaignStateError("campaign_state_invalid")
        data.setdefault("rejections", {})
        data.setdefault("provenance", {})
        if not isinstance(data["rejections"], dict) or not isinstance(data["provenance"], dict):
            raise CampaignStateError("campaign_state_invalid")
        for target_url, serialized in data["provenance"].items():
            reservation = data["reservations"].get(target_url)
            try:
                provenance = Phase64ApplicationProvenance(**serialized)
                authentication_state = AuthenticationState(provenance.authentication_state)
                valid = validate_application_provenance(
                    provenance, campaign_id=self.campaign_id, program_id=provenance.program_id,
                    scope_fingerprint_value=provenance.scope_fingerprint,
                    workflow_id=provenance.workflow_id, task_id=provenance.task_id,
                    request_id=provenance.request_id, target_url=target_url,
                    method="GET", authentication_state=authentication_state)
            except (TypeError, ValueError):
                valid = False
            if (not valid or not isinstance(reservation, dict)
                    or reservation.get("program_id") != provenance.program_id):
                raise CampaignStateError("campaign_provenance_corrupt")
        return data

    def _persist(self) -> None:
        temporary = self.path.with_suffix(self.path.suffix + ".tmp")
        payload = json.dumps(self.data, sort_keys=True, separators=(",", ":"))
        try:
            with temporary.open("x", encoding="utf-8") as target:
                target.write(payload); target.flush(); os.fsync(target.fileno())
            os.replace(temporary, self.path)
        except OSError as exc:
            temporary.unlink(missing_ok=True)
            raise CampaignStateError("campaign_state_unavailable") from exc

    def reserve(self, program_id: str, target_url: str,
                provenance: Phase64ApplicationProvenance | None = None) -> None:
        if not isinstance(program_id, str) or not program_id or not isinstance(target_url, str) or not target_url:
            raise CampaignStateError("campaign_identity_invalid")
        if target_url in self.data["reservations"] or target_url in self.data["rejections"]:
            raise CampaignStateError("campaign_target_already_consumed")
        programs = set(self.data["programs"])
        if program_id not in programs and len(programs) >= self.max_programs:
            raise CampaignStateError("campaign_program_budget_exhausted")
        if len(self.data["reservations"]) >= self.max_requests:
            raise CampaignStateError("campaign_request_budget_exhausted")
        if provenance is not None:
            if not isinstance(provenance, Phase64ApplicationProvenance):
                raise CampaignStateError("campaign_provenance_invalid")
            if provenance.program_id != program_id or provenance.target_url != target_url:
                raise CampaignStateError("campaign_provenance_mismatch")
        self.data["programs"] = sorted(programs | {program_id})
        self.data["reservations"][target_url] = {"program_id": program_id, "state": "reserved"}
        if provenance is not None:
            self.data["provenance"][target_url] = provenance.to_dict()
        self._persist()

    def reject(self, program_id: str, target_url: str, reason: str) -> None:
        if not program_id or not target_url or not reason:
            raise CampaignStateError("campaign_identity_invalid")
        if target_url in self.data["reservations"] or target_url in self.data["rejections"]:
            raise CampaignStateError("campaign_target_already_consumed")
        self.data["rejections"][target_url] = {"program_id": program_id, "reason": reason}
        self._persist()

    def complete(self, program_id: str, target_url: str) -> None:
        entry = self.data["reservations"].get(target_url)
        if not isinstance(entry, dict) or entry.get("program_id") != program_id:
            raise CampaignStateError("campaign_reservation_mismatch")
        entry["state"] = "completed"
        self._persist()
