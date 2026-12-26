"""The run supervisor's file protocol.

This module is pure stdlib and imports no network client and no subprocess,
so both the supervisor daemon and the operator GUI may import it without
weakening the GUI's static "no network import" proof.

Layout under one data tree::

    <data>/orchestration/
        run_requests/<request_id>.json      a request to start a run
        run_requests/taken/<request_id>.json a request that was taken
        launch_requests/<request_id>.json   a request to launch a campaign
        launch_requests/taken/<request_id>.json a launch that was taken
        supervisor/status.json               the supervisor's heartbeat
        supervisor/daemon.log                the supervisor's own log
        runs/<run_id>.json                   the run records
        input_requests/<request_id>.json     the operator input requests
        events/<campaign_id>.jsonl           the durable event journal

The protocol follows the conventions the Hermes bridge already established:
atomic writes, a deterministic request id, and a file that is moved rather
than deleted once it has been taken, so a crash never loses a request and
never runs one twice.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

SUPERVISOR_SCHEMA_VERSION = "bbh-run-supervisor-v1"
START_REQUEST_SCHEMA_VERSION = "bbh-run-start-request-v1"
LAUNCH_REQUEST_SCHEMA_VERSION = "bbh-run-launch-request-v1"

#: How long a heartbeat may go unrefreshed before the supervisor is
#: considered offline.  The GUI uses the same constant.
HEARTBEAT_STALE_SECONDS = 15.0

#: The name of the supervisor's status file inside its directory.
STATUS_FILE = "status.json"

#: The name of the supervisor's log file inside its directory.
DAEMON_LOG_FILE = "daemon.log"


def orchestration_dir(data_dir: str | os.PathLike) -> Path:
    """The canonical orchestration directory inside a data tree."""
    return Path(data_dir) / "orchestration"


def supervisor_dir(data_dir: str | os.PathLike) -> Path:
    """The supervisor's own directory."""
    return orchestration_dir(data_dir) / "supervisor"


def run_requests_dir(data_dir: str | os.PathLike) -> Path:
    """Where start requests are placed."""
    return orchestration_dir(data_dir) / "run_requests"


def taken_requests_dir(data_dir: str | os.PathLike) -> Path:
    """Where taken start requests are moved, so they are never run twice."""
    return run_requests_dir(data_dir) / "taken"


def status_file(data_dir: str | os.PathLike) -> Path:
    return supervisor_dir(data_dir) / STATUS_FILE


def daemon_log_file(data_dir: str | os.PathLike) -> Path:
    return supervisor_dir(data_dir) / DAEMON_LOG_FILE


def _atomic_write(path: Path, payload: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".sup-")
    try:
        with os.fdopen(handle, "wb") as tmp:
            tmp.write(payload.encode("utf-8"))
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


@dataclass(frozen=True)
class StartRequest:
    """A request to start an autonomous run."""

    request_id: str
    requested_by: str = "operator"
    program_id: str = ""
    capability_id: str = ""
    approval_reference: str = ""
    envelope: Optional[Mapping[str, Any]] = None
    created_epoch: int = 0
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": START_REQUEST_SCHEMA_VERSION,
            "request_id": self.request_id,
            "requested_by": self.requested_by,
            "program_id": self.program_id,
            "capability_id": self.capability_id,
            "approval_reference": self.approval_reference,
            "envelope": dict(self.envelope) if self.envelope else None,
            "created_epoch": self.created_epoch,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "StartRequest":
        if str(payload.get("schema_version", "")) != START_REQUEST_SCHEMA_VERSION:
            raise ValueError("start request schema mismatch")
        envelope = payload.get("envelope")
        return cls(
            request_id=str(payload["request_id"]),
            requested_by=str(payload.get("requested_by", "operator")),
            program_id=str(payload.get("program_id", "")),
            capability_id=str(payload.get("capability_id", "")),
            approval_reference=str(payload.get("approval_reference", "")),
            envelope=dict(envelope) if isinstance(envelope, Mapping) else None,
            created_epoch=int(payload.get("created_epoch", 0)),
            note=str(payload.get("note", "")),
        )


@dataclass(frozen=True)
class LaunchRequest:
    """A request to launch one autonomous campaign.

    The same durable claim protocol as a start request: the file is moved
    into ``taken/`` exactly once, so a crash between the write and the take
    never loses a launch and never runs one twice.
    """

    request_id: str
    requested_by: str = "operator"
    program_id: str = ""
    mode: str = "coverage"
    operator_policy: Optional[Mapping[str, Any]] = None
    model_assist: bool = False
    created_epoch: int = 0
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": LAUNCH_REQUEST_SCHEMA_VERSION,
            "request_id": self.request_id,
            "requested_by": self.requested_by,
            "program_id": self.program_id,
            "mode": self.mode,
            "operator_policy": (dict(self.operator_policy)
                                if self.operator_policy else None),
            "model_assist": bool(self.model_assist),
            "created_epoch": self.created_epoch,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "LaunchRequest":
        if str(payload.get("schema_version", "")) != LAUNCH_REQUEST_SCHEMA_VERSION:
            raise ValueError("launch request schema mismatch")
        policy = payload.get("operator_policy")
        return cls(
            request_id=str(payload["request_id"]),
            requested_by=str(payload.get("requested_by", "operator")),
            program_id=str(payload.get("program_id", "")),
            mode=str(payload.get("mode", "coverage")),
            operator_policy=(dict(policy)
                             if isinstance(policy, Mapping) else None),
            model_assist=bool(payload.get("model_assist", False)),
            created_epoch=int(payload.get("created_epoch", 0)),
            note=str(payload.get("note", "")))


def launch_requests_dir(data_dir: str | os.PathLike) -> Path:
    """Where campaign launch requests are placed."""
    return orchestration_dir(data_dir) / "launch_requests"


def taken_launch_requests_dir(data_dir: str | os.PathLike) -> Path:
    """Where taken launch requests are moved, so they never run twice."""
    return launch_requests_dir(data_dir) / "taken"


def write_launch_request(data_dir: str | os.PathLike, request: LaunchRequest
                         ) -> Path:
    """Write a launch request atomically."""
    path = launch_requests_dir(data_dir) / ("%s.json" % request.request_id)
    _atomic_write(path, json.dumps(request.to_dict(), sort_keys=True,
                                   ensure_ascii=False))
    return path


def list_launch_requests(data_dir: str | os.PathLike
                         ) -> Tuple[LaunchRequest, ...]:
    """Every launch request waiting to be taken, oldest first."""
    directory = launch_requests_dir(data_dir)
    if not directory.is_dir():
        return ()
    out: List[LaunchRequest] = []
    for path in sorted(directory.glob("*.json")):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
            out.append(LaunchRequest.from_dict(payload))
        except (OSError, json.JSONDecodeError, ValueError):
            # A request that cannot be read is left in place: never silently
            # dropped, and never guessed at.
            continue
    return tuple(sorted(out, key=lambda r: (r.created_epoch, r.request_id)))


def take_launch_request(data_dir: str | os.PathLike, request: LaunchRequest
                        ) -> Optional[Path]:
    """Move one launch request into the taken directory: the claim."""
    source = launch_requests_dir(data_dir) / ("%s.json" % request.request_id)
    if not source.is_file():
        return None
    target_dir = taken_launch_requests_dir(data_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / ("%s.json" % request.request_id)
    try:
        os.replace(source, target)
    except OSError:
        return None
    return target


VERIFICATION_ADVANCE_SCHEMA_VERSION = "bbh-verification-advance-request-v1"


def verification_advance_requests_dir(data_dir: str | os.PathLike) -> Path:
    """Durable verification-specific work, not a normal campaign resume."""
    return orchestration_dir(data_dir) / "verification_requests"


def taken_verification_advance_requests_dir(data_dir: str | os.PathLike) -> Path:
    return verification_advance_requests_dir(data_dir) / "taken"


@dataclass(frozen=True)
class VerificationAdvanceRequest:
    """A supervisor task for an approved independent reproduction attempt."""

    request_id: str
    campaign_id: str
    verification_request_id: str
    finding_id: str
    requested_by: str = "gui-operator"
    created_epoch: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": VERIFICATION_ADVANCE_SCHEMA_VERSION,
            "request_id": self.request_id,
            "campaign_id": self.campaign_id,
            "verification_request_id": self.verification_request_id,
            "finding_id": self.finding_id,
            "requested_by": self.requested_by,
            "created_epoch": self.created_epoch,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "VerificationAdvanceRequest":
        if payload.get("schema_version") != VERIFICATION_ADVANCE_SCHEMA_VERSION:
            raise ValueError("not a verification advance request")
        return cls(
            request_id=str(payload.get("request_id", "")),
            campaign_id=str(payload.get("campaign_id", "")),
            verification_request_id=str(payload.get(
                "verification_request_id", "")),
            finding_id=str(payload.get("finding_id", "")),
            requested_by=str(payload.get("requested_by", "gui-operator")),
            created_epoch=int(payload.get("created_epoch", 0) or 0),
        )


def write_verification_advance_request(
        data_dir: str | os.PathLike,
        request: VerificationAdvanceRequest) -> Path:
    path = verification_advance_requests_dir(data_dir) / (
        "%s.json" % request.request_id)
    _atomic_write(path, json.dumps(request.to_dict(), sort_keys=True,
                                   ensure_ascii=False))
    return path


def list_verification_advance_requests(
        data_dir: str | os.PathLike) -> Tuple[VerificationAdvanceRequest, ...]:
    directory = verification_advance_requests_dir(data_dir)
    if not directory.is_dir():
        return ()
    out: List[VerificationAdvanceRequest] = []
    for path in sorted(directory.glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            out.append(VerificationAdvanceRequest.from_dict(payload))
        except (OSError, json.JSONDecodeError, ValueError):
            continue
    return tuple(sorted(out, key=lambda r: (r.created_epoch, r.request_id)))


def take_verification_advance_request(
        data_dir: str | os.PathLike,
        request: VerificationAdvanceRequest) -> Optional[Path]:
    """Claim one verification advance exactly once, atomically."""
    source = verification_advance_requests_dir(data_dir) / (
        "%s.json" % request.request_id)
    if not source.is_file():
        return None
    target_dir = taken_verification_advance_requests_dir(data_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / source.name
    try:
        os.replace(source, target)
    except OSError:
        return None
    return target


def write_start_request(data_dir: str | os.PathLike, request: StartRequest
                        ) -> Path:
    """Write a start request atomically."""
    path = run_requests_dir(data_dir) / ("%s.json" % request.request_id)
    _atomic_write(path, json.dumps(request.to_dict(), sort_keys=True,
                                    ensure_ascii=False))
    return path


def list_start_requests(data_dir: str | os.PathLike) -> Tuple[StartRequest, ...]:
    """Every request waiting to be taken, oldest first."""
    directory = run_requests_dir(data_dir)
    if not directory.is_dir():
        return ()
    out: List[StartRequest] = []
    for path in sorted(directory.glob("*.json")):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
            out.append(StartRequest.from_dict(payload))
        except (OSError, json.JSONDecodeError, ValueError):
            # A request that cannot be read is left in place: it is never
            # silently dropped, and it is never guessed at.
            continue
    return tuple(sorted(out, key=lambda r: (r.created_epoch, r.request_id)))


def take_start_request(data_dir: str | os.PathLike, request: StartRequest
                       ) -> Optional[Path]:
    """Move one request into the taken directory.

    The move is the claim: a request that has been taken is never executed
    again, even if the supervisor crashes immediately afterwards.
    """
    source = run_requests_dir(data_dir) / ("%s.json" % request.request_id)
    if not source.is_file():
        return None
    target_dir = taken_requests_dir(data_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / ("%s.json" % request.request_id)
    try:
        os.replace(source, target)
    except OSError:
        return None
    return target


def read_supervisor_status(data_dir: str | os.PathLike) -> Dict[str, Any]:
    """The supervisor's heartbeat and last reported state.

    A missing or stale heartbeat is reported as ``offline`` rather than as
    a healthy supervisor: the GUI must never show a live view that is not
    actually live.
    """
    path = status_file(data_dir)
    payload: Dict[str, Any] = {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            loaded = json.load(handle)
        if isinstance(loaded, Mapping):
            payload = dict(loaded)
    except (OSError, json.JSONDecodeError):
        payload = {}
    heartbeat = float(payload.get("heartbeat_at") or 0.0)
    age = (time.time() - heartbeat) if heartbeat else None
    stale = age is None or age > HEARTBEAT_STALE_SECONDS
    payload["ui_status"] = "offline" if stale else "online"
    payload["heartbeat_age_seconds"] = age
    payload["stale"] = stale
    payload.setdefault("status", "offline")
    payload.setdefault("current_run_id", "")
    payload.setdefault("active", False)
    payload.setdefault("runs_completed", 0)
    payload.setdefault("last_error", "")
    return payload


def write_supervisor_status(data_dir: str | os.PathLike,
                             **fields: Any) -> Dict[str, Any]:
    """Write the supervisor's status, stamping the heartbeat."""
    payload = read_supervisor_status(data_dir)
    payload.update(fields)
    payload["schema_version"] = SUPERVISOR_SCHEMA_VERSION
    payload["heartbeat_at"] = time.time()
    payload["ui_status"] = "online"
    payload["stale"] = False
    _atomic_write(status_file(data_dir),
                  json.dumps(payload, sort_keys=True, ensure_ascii=False))
    return payload
