"""Durable, fail-closed one-shot claims for canonical live requests.

The ledger is intentionally outside Phase 31: it admits no request by itself.
It only records that an already-approved request identity has been claimed for
one persisted mission before the canonical Phase 31 runner is invoked.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path

from agent.controlled_execution import ControlledResearchRequest
from agent.live_authorization import LiveAuthorization
from agent.mission_control import MissionState
from agent.research_planning import EvidenceType


LEDGER_SCHEMA_VERSION = "bbh-mission-execution-ledger-v1"


class MissionExecutionLedgerError(ValueError):
    """Fail-closed ledger error with a safe, deterministic reason code."""
    def __init__(self, reason_code: str):
        self.reason_code = reason_code
        super().__init__(reason_code)


@dataclass(frozen=True)
class MissionExecutionClaim:
    identity_digest: str
    mission_id: str
    program_id: str
    request_id: str
    bounded_plan_id: str
    operation_category: str
    source_url_digest: str
    scope_digest: str
    authorization_id: str

    def to_dict(self) -> dict:
        return {
            "schema_version": LEDGER_SCHEMA_VERSION,
            "identity_digest": self.identity_digest,
            "mission_id": self.mission_id,
            "program_id": self.program_id,
            "request_id": self.request_id,
            "bounded_plan_id": self.bounded_plan_id,
            "operation_category": self.operation_category,
            "source_url_digest": self.source_url_digest,
            "scope_digest": self.scope_digest,
            "authorization_id": self.authorization_id,
            "reason_code": "execution_claimed",
        }


class MissionExecutionLedger:
    """File-per-identity ledger using exclusive creation for one-shot claims."""
    def __init__(self, missions_dir: str | Path):
        root = Path(missions_dir)
        if not root.is_dir():
            raise MissionExecutionLedgerError("ledger_root_missing")
        self._directory = root / "execution_ledger"
        self._directory.mkdir(exist_ok=True)
        self._rejections_directory = root / "execution_ledger_rejections"
        self._rejections_directory.mkdir(exist_ok=True)
        if not self._directory.is_dir() or not self._rejections_directory.is_dir():
            raise MissionExecutionLedgerError("ledger_unavailable")

    @staticmethod
    def _source_url(request: ControlledResearchRequest) -> str:
        urls = [ref.source_value for ref in request.evidence_references
                if ref.evidence_type is EvidenceType.SOURCE_FACT
                and ref.source_field in {"url", "endpoint", "asset"}]
        if len(urls) != 1 or not isinstance(urls[0], str) or not urls[0]:
            raise MissionExecutionLedgerError("request_identity_invalid")
        return urls[0]

    @classmethod
    def build_claim(cls, mission: MissionState, auth: LiveAuthorization,
                    request: ControlledResearchRequest) -> MissionExecutionClaim:
        if not isinstance(mission, MissionState) or not isinstance(auth, LiveAuthorization) \
                or not isinstance(request, ControlledResearchRequest):
            raise MissionExecutionLedgerError("request_identity_invalid")
        url = cls._source_url(request)
        source_url_digest = hashlib.sha256(url.encode("utf-8")).hexdigest()
        scope_digest = hashlib.sha256(
            request.authorized_scope_summary.encode("utf-8")).hexdigest()
        identity = {
            "mission_id": mission.plan.mission_id,
            "program_id": request.program_id,
            "request_id": request.request_id,
            "bounded_plan_id": request.bounded_plan_id,
            "operation_category": request.operation_category.value,
            "source_url_digest": source_url_digest,
            "scope_digest": scope_digest,
            "authorization_id": auth.auth_id,
        }
        digest = hashlib.sha256(json.dumps(
            {"schema_version": LEDGER_SCHEMA_VERSION, **identity},
            sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        return MissionExecutionClaim(identity_digest=digest, **identity)

    def claim(self, mission: MissionState, auth: LiveAuthorization,
              request: ControlledResearchRequest) -> MissionExecutionClaim:
        claim = self.build_claim(mission, auth, request)
        path = self._directory / f"{claim.identity_digest}.json"
        payload = json.dumps(claim.to_dict(), sort_keys=True, separators=(",", ":"))
        try:
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        except FileExistsError:
            self._validate_existing(path, claim)
            self._record_duplicate_rejection(claim)
            raise MissionExecutionLedgerError("duplicate_request_identity")
        except OSError as exc:
            raise MissionExecutionLedgerError("ledger_unavailable") from exc
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as target:
                target.write(payload)
                target.flush()
                os.fsync(target.fileno())
        except OSError as exc:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
            raise MissionExecutionLedgerError("ledger_unavailable") from exc
        return claim

    def _record_duplicate_rejection(self, claim: MissionExecutionClaim) -> None:
        """Persist one safe audit marker; concurrent repeats coalesce."""
        path = self._rejections_directory / f"{claim.identity_digest}.json"
        payload = claim.to_dict()
        payload["reason_code"] = "duplicate_request_identity"
        try:
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        except FileExistsError:
            return
        except OSError as exc:
            raise MissionExecutionLedgerError("ledger_unavailable") from exc
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as target:
                target.write(json.dumps(payload, sort_keys=True, separators=(",", ":")))
                target.flush()
                os.fsync(target.fileno())
        except OSError as exc:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
            raise MissionExecutionLedgerError("ledger_unavailable") from exc

    @staticmethod
    def _validate_existing(path: Path, expected: MissionExecutionClaim) -> None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise MissionExecutionLedgerError("ledger_corrupt") from exc
        if data != expected.to_dict():
            raise MissionExecutionLedgerError("ledger_inconsistent")
