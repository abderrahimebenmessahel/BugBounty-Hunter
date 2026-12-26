"""The canonical run record: one identity for one autonomous run.

A run is the unit the operator sees.  It is the thread that ties together
everything that would otherwise be separate facts:

* which program candidate was selected, and why;
* which campaign and orchestrator state belong to it;
* the state of all four bots;
* the operator input requests it raised and the answers it received;
* the checkpoints it has passed;
* the evidence references it accumulated;
* and its terminal outcome.

The record is the *only* place that state lives.  The bot states are derived
from the durable event journal, the campaign state is derived from the
campaign manager, and the input requests live in their own store -- but the
run record names all of them and says which run each belongs to.  That is
what makes a page refresh, a reconnect or an application restart recover the
*same* run instead of starting a new one.

The store is pure stdlib and writes atomically, so a run survives the death
of the process that created it.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

RUN_SCHEMA_VERSION = "bbh-run-record-v1"


class RunStage(str, Enum):
    """The lifecycle stage a run is in.

    The stage is the run's own progress marker.  It is derived from what the
    run has actually done, never from a timer or an invented percentage.
    """

    QUEUED = "queued"
    SELECTING = "selecting"
    CAMPAIGN = "campaign"
    DISCOVERY = "discovery"
    CLASSIFICATION = "classification"
    APPROVAL = "approval"
    AUTHORIZATION = "authorization"
    SELECTION = "selection"
    EXECUTION = "execution"
    ASSESSMENT = "assessment"
    COMPLETE = "complete"


#: The stages, in the order the run passes through them.
RUN_STAGE_ORDER: Tuple[str, ...] = (
    RunStage.QUEUED.value,
    RunStage.SELECTING.value,
    RunStage.CAMPAIGN.value,
    RunStage.DISCOVERY.value,
    RunStage.CLASSIFICATION.value,
    RunStage.APPROVAL.value,
    RunStage.AUTHORIZATION.value,
    RunStage.SELECTION.value,
    RunStage.EXECUTION.value,
    RunStage.ASSESSMENT.value,
    RunStage.COMPLETE.value,
)


class RunStatus(str, Enum):
    """The run's status.

    ``AWAITING_INPUT`` is not a failure: the run is paused at a durable
    checkpoint because it needs something only the operator can supply.
    """

    QUEUED = "queued"
    RUNNING = "running"
    AWAITING_INPUT = "awaiting_input"
    COMPLETED = "completed"
    BLOCKED = "blocked"
    FAILED = "failed"
    STOPPED = "stopped"


#: Statuses from which no further work happens.
TERMINAL_RUN_STATUSES = frozenset({
    RunStatus.COMPLETED.value,
    RunStatus.BLOCKED.value,
    RunStatus.FAILED.value,
    RunStatus.STOPPED.value,
})


def _default_epoch() -> int:
    import time
    return int(time.time())


@dataclass(frozen=True)
class RunRecord:
    """One autonomous run."""

    run_id: str
    status: str = RunStatus.QUEUED.value
    stage: str = RunStage.QUEUED.value
    program_id: str = ""
    program_name: str = ""
    campaign_id: str = ""
    capability_id: str = ""
    selected_candidate: Mapping[str, Any] = field(default_factory=dict)
    selection_reason: str = ""
    #: The compact ranking the selection was made from: every eligible
    #: candidate with its score and, where it applies, the reason it was
    #: demoted.  A demotion that is not recorded here is not auditable.
    selection_ranking: Tuple[Mapping[str, Any], ...] = ()
    pending_input_request_id: str = ""
    completed_stages: Tuple[str, ...] = ()
    evidence_refs: Tuple[str, ...] = ()
    requests_consumed: int = 0
    gates_passed: int = 0
    gates_failed: int = 0
    terminal_outcome: str = ""
    terminal_reason: str = ""
    blocker: str = ""
    created_epoch: int = 0
    updated_epoch: int = 0
    started_epoch: int = 0
    finished_epoch: int = 0
    requested_by: str = "operator"
    history: Tuple[Mapping[str, Any], ()] = ()
    #: Retries this run has already spent, persisted: the recovery policy
    #: bounds retries, and a bound that resets on restart is not a bound.
    retry_attempts: int = 0
    #: Repairs this run has already spent, persisted for the same reason.
    repair_attempts: int = 0

    @property
    def is_terminal(self) -> bool:
        return self.status in TERMINAL_RUN_STATUSES

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": RUN_SCHEMA_VERSION,
            "run_id": self.run_id,
            "status": self.status,
            "stage": self.stage,
            "program_id": self.program_id,
            "program_name": self.program_name,
            "campaign_id": self.campaign_id,
            "capability_id": self.capability_id,
            "selected_candidate": dict(self.selected_candidate),
            "selection_reason": self.selection_reason,
            "selection_ranking": [dict(r) for r in self.selection_ranking],
            "pending_input_request_id": self.pending_input_request_id,
            "completed_stages": list(self.completed_stages),
            "evidence_refs": list(self.evidence_refs),
            "requests_consumed": self.requests_consumed,
            "gates_passed": self.gates_passed,
            "gates_failed": self.gates_failed,
            "terminal_outcome": self.terminal_outcome,
            "terminal_reason": self.terminal_reason,
            "blocker": self.blocker,
            "created_epoch": self.created_epoch,
            "updated_epoch": self.updated_epoch,
            "started_epoch": self.started_epoch,
            "finished_epoch": self.finished_epoch,
            "requested_by": self.requested_by,
            "history": [dict(h) for h in self.history],
            "retry_attempts": self.retry_attempts,
            "repair_attempts": self.repair_attempts,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "RunRecord":
        if str(payload.get("schema_version", "")) != RUN_SCHEMA_VERSION:
            raise ValueError("run record schema mismatch")
        try:
            return cls(
                run_id=str(payload["run_id"]),
                status=str(payload.get("status", RunStatus.QUEUED.value)),
                stage=str(payload.get("stage", RunStage.QUEUED.value)),
                program_id=str(payload.get("program_id", "")),
                program_name=str(payload.get("program_name", "")),
                campaign_id=str(payload.get("campaign_id", "")),
                capability_id=str(payload.get("capability_id", "")),
                selected_candidate=dict(payload.get("selected_candidate") or {}),
                selection_reason=str(payload.get("selection_reason", "")),
                selection_ranking=tuple(dict(r) for r in
                                        (payload.get("selection_ranking") or ())),
                pending_input_request_id=str(
                    payload.get("pending_input_request_id", "")),
                completed_stages=tuple(payload.get("completed_stages") or ()),
                evidence_refs=tuple(payload.get("evidence_refs") or ()),
                requests_consumed=int(payload.get("requests_consumed", 0)),
                gates_passed=int(payload.get("gates_passed", 0)),
                gates_failed=int(payload.get("gates_failed", 0)),
                terminal_outcome=str(payload.get("terminal_outcome", "")),
                terminal_reason=str(payload.get("terminal_reason", "")),
                blocker=str(payload.get("blocker", "")),
                created_epoch=int(payload.get("created_epoch", 0)),
                updated_epoch=int(payload.get("updated_epoch", 0)),
                started_epoch=int(payload.get("started_epoch", 0)),
                finished_epoch=int(payload.get("finished_epoch", 0)),
                requested_by=str(payload.get("requested_by", "operator")),
                history=tuple(dict(h) for h in (payload.get("history") or ())),
                retry_attempts=int(payload.get("retry_attempts", 0)),
                repair_attempts=int(payload.get("repair_attempts", 0)),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("malformed run record: " + str(exc)) from exc


class RunStore:
    """Atomic, durable storage for run records.

    One JSON file per run under ``<root>/<run_id>.json``.  The store is the
    recovery surface: after a restart the supervisor reads the active run
    back from here and continues *that* run rather than creating another.
    """

    def __init__(self, root_dir: str | Path,
                 current_epoch: Optional[Any] = None) -> None:
        self._root = Path(root_dir)
        self._lock = threading.RLock()
        self._now = current_epoch or _default_epoch

    @property
    def root(self) -> Path:
        return self._root

    def _path_for(self, run_id: str) -> Path:
        safe = "".join(ch for ch in str(run_id)
                       if ch.isalnum() or ch in "-_") or "run"
        return self._root / ("%s.json" % safe)

    def save(self, record: RunRecord) -> Path:
        """Persist a run record atomically."""
        with self._lock:
            self._root.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(record.to_dict(), sort_keys=True,
                                 ensure_ascii=False).encode("utf-8")
            handle, tmp_name = tempfile.mkstemp(dir=str(self._root),
                                                prefix=".run-")
            try:
                with os.fdopen(handle, "wb") as tmp:
                    tmp.write(payload)
                    tmp.flush()
                    os.fsync(tmp.fileno())
                os.replace(tmp_name, self._path_for(record.run_id))
            except BaseException:
                Path(tmp_name).unlink(missing_ok=True)
                raise
            return self._path_for(record.run_id)

    def get(self, run_id: str) -> Optional[RunRecord]:
        path = self._path_for(run_id)
        if not path.is_file():
            return None
        try:
            with open(path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError("run record %s is unreadable: %s"
                             % (run_id, exc)) from exc
        return RunRecord.from_dict(payload)

    def update(self, run_id: str, **changes: Any) -> RunRecord:
        """Apply changes to a stored run and persist it."""
        with self._lock:
            record = self.get(run_id)
            if record is None:
                raise KeyError("no run with id " + run_id)
            updated = replace(record, updated_epoch=int(self._now()), **changes)
            self.save(updated)
            return updated

    def list_all(self) -> Tuple[RunRecord, ...]:
        """Every stored run, most recently touched first.

        The order is by *updated* epoch, not created epoch: two runs
        created in the same second are then ordered by the one that was
        worked on last, which is the one the operator is looking at.  The
        run id is the final tie-break, so the order is always deterministic.
        """
        if not self._root.is_dir():
            return ()
        records: List[RunRecord] = []
        for path in sorted(self._root.glob("*.json")):
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    payload = json.load(handle)
                records.append(RunRecord.from_dict(payload))
            except (OSError, json.JSONDecodeError, ValueError):
                continue
        return tuple(sorted(records,
                            key=lambda r: (-r.updated_epoch, -r.created_epoch,
                                           r.run_id)))

    def active(self) -> Optional[RunRecord]:
        """The run that is still in flight, if there is one.

        A run is in flight when it has not reached a terminal status.  When
        several exist (a crashed run plus a newer one), the newest wins, and
        the older ones stay on disk for the audit trail.
        """
        for record in self.list_all():
            if not record.is_terminal:
                return record
        return None

    def latest(self) -> Optional[RunRecord]:
        """The most recently created run, terminal or not."""
        records = self.list_all()
        return records[0] if records else None

    def history_for(self, program_id: str) -> Tuple[Mapping[str, Any], ...]:
        """The recorded history of previous runs of one program.

        This is what keeps the selection from choosing the same blocked
        candidate over and over while other eligible candidates exist.
        """
        out: List[Mapping[str, Any]] = []
        for record in self.list_all():
            if record.program_id != program_id:
                continue
            out.append({
                "run_id": record.run_id,
                "program_id": record.program_id,
                "outcome": record.terminal_outcome or record.status,
                "status": record.status,
                "epoch": record.created_epoch,
            })
        return tuple(out)

    def selection_history(self) -> Tuple[Mapping[str, Any], ...]:
        """Every run's program and outcome, for the selection ranker."""
        out: List[Mapping[str, Any]] = []
        for record in self.list_all():
            out.append({
                "run_id": record.run_id,
                "program_id": record.program_id,
                "outcome": record.terminal_outcome or record.status,
                "status": record.status,
                "epoch": record.created_epoch,
            })
        return tuple(out)


def new_run_id(program_id: str = "", capability_id: str = "",
               nonce: str = "") -> str:
    """A run id that is unique but reproducible for a fixed nonce.

    The nonce makes two runs of the same program distinct, while a caller
    that already owns a run id (a resumed run) simply keeps it.
    """
    material = "%s|%s|%s|%s" % (RUN_SCHEMA_VERSION, program_id, capability_id,
                                nonce or os.urandom(8).hex())
    return "run-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]
