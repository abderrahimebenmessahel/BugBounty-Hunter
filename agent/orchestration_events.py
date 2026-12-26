"""Orchestration state and event contract (pure stdlib).

This module is the single, versioned schema for the four internal bots
(ReconBot, ExploitBot, SolverBot, Guardian), their lifecycle states, the
events they emit, and the durable journal that carries those events to the
Hermes Console / orchestration dashboard.

Layering: this module imports no network client, no subprocess and no
authorization engine, so BOTH the orchestrator (``agent``) and the operator
GUI (``bugbounty.gui``) may import it without weakening the GUI's static
"no network import" proof. It is the project's established file-protocol
convention (see ``bugbounty/hermes_bridge/state.py``): atomic writes, a
line-cursor for reconnects, and a deterministic event id for dedupe.

Secrets are never written here: an event carries a *reference* to evidence
(its id/digest), never the evidence body, a credential, or an authorization
token.
"""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

#: Bump on a breaking schema change.
EVENT_SCHEMA_VERSION = "bbh-orchestration-events-v1"

#: The four internal bots. They are internal Python modules, NOT registered
#: native Hermes agents (Hermes subagents are model-based instances).
BOT_IDS: Tuple[str, ...] = ("recon", "exploit", "solver", "guardian")


class BotId(str, Enum):
    """The four orchestrator bots."""

    RECON = "recon"
    EXPLOIT = "exploit"
    SOLVER = "solver"
    GUARDIAN = "guardian"


class BotState(str, Enum):
    """Explicit lifecycle state for one bot.

    Only states that accurately describe the implementation are defined. A bot
    that has not begun is ``idle``; one waiting for its turn is ``queued``
    (which is also how a bot whose stage the run never reached is recorded —
    the run ended before its turn arrived); one awaiting an operator decision
    is ``waiting_for_approval``; one paused at a durable checkpoint because
    it needs something only the operator can supply is ``input_waiting``; one
    refused by a gate is ``blocked`` (never ``failed`` — a refusal is a
    correct outcome, not a crash).
    """

    IDLE = "idle"
    QUEUED = "queued"
    RUNNING = "running"
    #: The bot is waiting for another bot's output.  A bot in this state is
    #: *parked*: it consumes no model call and spins no loop, and it is woken
    #: by the central scheduler when the dependency's result is recorded.
    WAITING_FOR_DEPENDENCY = "waiting_for_dependency"
    #: The bot is waiting out its bounded retry cooldown, which the run-level
    #: recovery policy set.  Retrying is a state, not an invisible sleep.
    RETRYING = "retrying"
    WAITING_FOR_APPROVAL = "waiting_for_approval"
    INPUT_WAITING = "input_waiting"
    PAUSED = "paused"
    BLOCKED = "blocked"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class EventType(str, Enum):
    """The kind of lifecycle event."""

    STATE_TRANSITION = "state_transition"
    BOT_ACTIVITY = "bot_activity"
    BOT_RESULT = "bot_result"
    BLOCKER = "blocker"
    EVIDENCE = "evidence"
    CAMPAIGN_OUTCOME = "campaign_outcome"
    STOP_REQUESTED = "stop_requested"
    RECOVERY = "recovery"
    RUN_STARTED = "run_started"
    RUN_RESUMED = "run_resumed"
    STAGE_CHANGED = "stage_changed"
    CANDIDATE_SELECTED = "candidate_selected"
    INPUT_REQUESTED = "input_requested"
    INPUT_ANSWERED = "input_answered"
    #: One model call, with its provider, class, latency and token counts.
    #: The operator interface reads these to show real provider health.
    MODEL_TELEMETRY = "model_telemetry"


#: Event kinds that carry a terminal outcome.
TERMINAL_EVENT_TYPES = frozenset({EventType.CAMPAIGN_OUTCOME})

#: States from which a bot may not be started (already terminal).
_TERMINAL_STATES = frozenset({BotState.COMPLETED, BotState.CANCELLED})

#: Legal bot transitions. A bot may not leave a terminal state.
_LEGAL_TRANSITIONS: Dict[BotState, frozenset] = {
    BotState.IDLE: frozenset({BotState.QUEUED, BotState.RUNNING,
                              BotState.CANCELLED}),
    BotState.QUEUED: frozenset({BotState.RUNNING, BotState.PAUSED,
                                BotState.BLOCKED, BotState.CANCELLED}),
    BotState.RUNNING: frozenset({BotState.WAITING_FOR_APPROVAL,
                                 BotState.WAITING_FOR_DEPENDENCY,
                                 BotState.RETRYING, BotState.PAUSED,
                                 BotState.BLOCKED, BotState.COMPLETED,
                                 BotState.FAILED, BotState.CANCELLED}),
    #: A parked bot resumes when its dependency is satisfied, and may still
    #: be cancelled or blocked while it waits.
    BotState.WAITING_FOR_DEPENDENCY: frozenset({
        BotState.RUNNING, BotState.PAUSED, BotState.BLOCKED,
        BotState.CANCELLED}),
    #: A retrying bot re-enters RUNNING when its cooldown elapses, and may be
    #: cancelled or escalated while it waits.
    BotState.RETRYING: frozenset({BotState.RUNNING, BotState.PAUSED,
                                  BotState.BLOCKED, BotState.CANCELLED}),
    BotState.WAITING_FOR_APPROVAL: frozenset({
        BotState.RUNNING, BotState.PAUSED, BotState.BLOCKED,
        BotState.CANCELLED}),
    BotState.INPUT_WAITING: frozenset({
        BotState.RUNNING, BotState.WAITING_FOR_APPROVAL, BotState.PAUSED,
        BotState.BLOCKED, BotState.COMPLETED, BotState.FAILED,
        BotState.CANCELLED}),
    BotState.PAUSED: frozenset({BotState.RUNNING, BotState.BLOCKED,
                                BotState.CANCELLED}),
    BotState.BLOCKED: frozenset({BotState.QUEUED, BotState.CANCELLED}),
    BotState.COMPLETED: frozenset(),
    BotState.FAILED: frozenset(),
    BotState.CANCELLED: frozenset(),
}


def transition_allowed(current: BotState, wanted: BotState) -> bool:
    """Whether ``current -> wanted`` is a legal bot transition."""
    return wanted in _LEGAL_TRANSITIONS.get(current, frozenset())


def new_event_id(campaign_id: str, bot: str, sequence: int,
                 timestamp_epoch: int, nonce: str = "") -> str:
    """A deterministic event id: unique to the emitting process.

    The id must be unique for *every* event the journal has to keep, and
    the journal drops an event whose id it already holds.  A sequence number
    alone is not enough: a process that restarts begins its sequence at one
    again, so two processes within the same second would mint the same id
    for different events — and the second process's event would be silently
    dropped as a duplicate, which is how a recovery could lose its whole
    journal.  The per-process nonce makes the id unique across restarts
    while staying deterministic within one process.
    """
    stem = "evt-%s-%s" % (bot, campaign_id)
    if nonce:
        stem = "%s-%s" % (stem, nonce)
    return "%s-%06d-%d" % (stem, sequence, timestamp_epoch)


def _now_epoch() -> int:
    return int(time.time())


@dataclass(frozen=True)
class OrchestrationEvent:
    """One lifecycle event. Immutable and self-identifying."""

    campaign_id: str
    event_id: str
    timestamp_epoch: int
    bot: str
    event_type: str
    activity: str = ""
    previous_state: str = ""
    current_state: str = ""
    progress: Optional[int] = None
    result: Mapping[str, Any] = field(default_factory=dict)
    blocker: str = ""
    evidence_refs: Tuple[str, ...] = ()
    terminal_outcome: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": EVENT_SCHEMA_VERSION,
            "campaign_id": self.campaign_id,
            "event_id": self.event_id,
            "timestamp_epoch": int(self.timestamp_epoch),
            "bot": self.bot,
            "event_type": self.event_type,
            "activity": self.activity,
            "previous_state": self.previous_state,
            "current_state": self.current_state,
            "progress": self.progress,
            "result": dict(self.result or {}),
            "blocker": self.blocker,
            "evidence_refs": list(self.evidence_refs or ()),
            "terminal_outcome": self.terminal_outcome,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "OrchestrationEvent":
        if not isinstance(payload, Mapping):
            raise ValueError("an event must be an object")
        if payload.get("schema_version") != EVENT_SCHEMA_VERSION:
            raise ValueError(
                "event schema_version %r is not %r"
                % (payload.get("schema_version"), EVENT_SCHEMA_VERSION))
        required = ("campaign_id", "event_id", "timestamp_epoch", "bot",
                    "event_type")
        missing = [name for name in required if name not in payload]
        if missing:
            raise ValueError("event is missing: %s" % ", ".join(missing))
        return cls(
            campaign_id=str(payload["campaign_id"]),
            event_id=str(payload["event_id"]),
            timestamp_epoch=int(payload["timestamp_epoch"]),
            bot=str(payload["bot"]),
            event_type=str(payload["event_type"]),
            activity=str(payload.get("activity") or ""),
            previous_state=str(payload.get("previous_state") or ""),
            current_state=str(payload.get("current_state") or ""),
            progress=(None if payload.get("progress") is None
                      else int(payload["progress"])),
            result=dict(payload.get("result") or {}),
            blocker=str(payload.get("blocker") or ""),
            evidence_refs=tuple(str(x) for x in (payload.get("evidence_refs")
                                                 or ())),
            terminal_outcome=str(payload.get("terminal_outcome") or ""),
        )

    @property
    def is_terminal(self) -> bool:
        return self.event_type == EventType.CAMPAIGN_OUTCOME.value


# --------------------------------------------------------------------------
# journal — the durable, ordered, reconnect-safe event log
# --------------------------------------------------------------------------


class OrchestrationJournal:
    """Append-only, atomic, dedupe-safe event journal on disk.

    Layout (one JSON object per line, append-only)::

        <journal_dir>/<campaign_id>.jsonl

    Writers never rewrite a line: each append is a single short ``write()``,
    so concurrent appends cannot lose each other. Readers consume by a line
    cursor (``read_events(cursor=…)`` returns ``next_cursor``), which makes a
    reconnect or a page refresh resume exactly where it left off. Duplicate
    delivery is safe because every event carries a deterministic ``event_id``
    and ``latest_state`` keeps only the newest state per bot.
    """

    def __init__(self, journal_dir: str | os.PathLike) -> None:
        self._dir = Path(journal_dir)
        self._lock = threading.RLock()

    @property
    def directory(self) -> Path:
        return self._dir

    def _path(self, campaign_id: str) -> Path:
        safe = "".join(ch for ch in str(campaign_id)
                       if ch.isalnum() or ch in "-_") or "campaign"
        return self._dir / ("%s.jsonl" % safe)

    # -- writing -------------------------------------------------------

    def append(self, event: OrchestrationEvent) -> str:
        """Append one event atomically; returns its event_id.

        Re-appending the SAME ``event_id`` is a no-op (duplicate delivery),
        which is what makes a reconnect after a crash safe.
        """
        with self._lock:
            if self.has_event(event.campaign_id, event.event_id):
                return event.event_id
            self._dir.mkdir(parents=True, exist_ok=True)
            path = self._path(event.campaign_id)
            line = json.dumps(event.to_dict(), sort_keys=True,
                              ensure_ascii=False)
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            return event.event_id

    def has_event(self, campaign_id: str, event_id: str) -> bool:
        for event in self.read_all(campaign_id):
            if event.event_id == event_id:
                return True
        return False

    # -- reading -------------------------------------------------------

    def read_all(self, campaign_id: str) -> List[OrchestrationEvent]:
        """Every event for a campaign, in file order (ordered by append)."""
        path = self._path(campaign_id)
        events: List[OrchestrationEvent] = []
        try:
            with open(path, "r", encoding="utf-8") as handle:
                for line in handle:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        payload = json.loads(stripped)
                    except ValueError:
                        continue  # a torn tail record is skipped, never fatal
                    try:
                        events.append(OrchestrationEvent.from_dict(payload))
                    except ValueError:
                        continue
        except OSError:
            return []
        return events

    def read_events(self, campaign_id: str, cursor: int = 0,
                    limit: int = 200) -> Tuple[List[Dict[str, Any]], int]:
        """Events after line ``cursor``; returns ``(rows, next_cursor)``.

        A caller whose cursor is beyond the end receives the full log from the
        start (``reset``), the honest signal rather than a silently torn
        stream — mirroring ``hermes_bridge.state.read_output_tail``.
        """
        path = self._path(campaign_id)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                lines = [line for line in handle if line.strip()]
        except OSError:
            return [], max(0, int(cursor or 0))
        requested = max(0, int(cursor or 0))
        reset = len(lines) < requested
        if reset:
            requested = 0
        rows: List[Dict[str, Any]] = []
        for line in lines[requested:requested + max(1, limit)]:
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
        return rows, requested + len(rows)

    # -- derived view --------------------------------------------------

    def latest_state(self, campaign_id: str) -> Dict[str, Dict[str, Any]]:
        """The newest event per bot (dedupe-safe derived state)."""
        latest: Dict[str, Dict[str, Any]] = {}
        for event in self.read_all(campaign_id):
            latest[event.bot] = {
                "bot": event.bot,
                "state": event.current_state or event.previous_state
                          or BotState.IDLE.value,
                "activity": event.activity,
                "event_type": event.event_type,
                "timestamp_epoch": event.timestamp_epoch,
                "blocker": event.blocker,
                "progress": event.progress,
                "evidence_refs": list(event.evidence_refs),
            }
        return latest

    def invoked_bots(self, campaign_id: str) -> Tuple[str, ...]:
        """The bots whose stage was actually invoked.

        A bot that was merely *registered* for the run is not the same as
        one that did work.  Registration and "the run ended before this
        stage arrived" both record a non-invoking state (``idle`` and
        ``queued``); a bot that ran records a state of its own.  This makes
        the distinction explicit instead of leaving a reader to infer it.
        """
        invoked: List[str] = []
        for event in self.read_all(campaign_id):
            if event.bot in invoked:
                continue
            state = event.current_state or ""
            if state and state not in (BotState.IDLE.value,
                                       BotState.QUEUED.value):
                invoked.append(event.bot)
        return tuple(invoked)

    def terminal_outcome(self, campaign_id: str) -> Optional[str]:
        """The recorded terminal outcome, if the campaign has one."""
        outcome = ""
        stamp = -1
        for event in self.read_all(campaign_id):
            if event.is_terminal and event.timestamp_epoch >= stamp:
                outcome = event.terminal_outcome
                stamp = event.timestamp_epoch
        return outcome or None

    def blockers(self, campaign_id: str) -> List[Dict[str, Any]]:
        """Every recorded blocker, oldest first."""
        out: List[Dict[str, Any]] = []
        for event in self.read_all(campaign_id):
            if event.event_type == EventType.BLOCKER.value or event.blocker:
                out.append({
                    "event_id": event.event_id,
                    "bot": event.bot,
                    "timestamp_epoch": event.timestamp_epoch,
                    "blocker": event.blocker,
                    "activity": event.activity,
                })
        return out


# --------------------------------------------------------------------------
# bot registry — the four bots' runtime state, derived from the journal
# --------------------------------------------------------------------------


class BotRegistry:
    """In-memory, journal-backed state for the four internal bots.

    This is a *view* over the journal, not a second source of truth: every
    mutation appends an event, and ``refresh()`` rebuilds the view from disk.
    That is what makes a reconnect or a page refresh lossless.
    """

    def __init__(self, journal: OrchestrationJournal) -> None:
        self._journal = journal
        self._lock = threading.RLock()
        self._states: Dict[str, Dict[str, Any]] = {}

    def refresh(self, campaign_id: str) -> Dict[str, Dict[str, Any]]:
        """Rebuild every bot's view from the journal (reconnect-safe)."""
        with self._lock:
            latest = self._journal.latest_state(campaign_id)
            for bot in BOT_IDS:
                self._states[bot] = latest.get(bot, {
                    "bot": bot,
                    "state": BotState.IDLE.value,
                    "activity": "",
                    "event_type": "",
                    "timestamp_epoch": 0,
                    "blocker": "",
                    "progress": None,
                    "evidence_refs": [],
                })
            return {k: dict(v) for k, v in self._states.items()}

    def apply(self, event: OrchestrationEvent) -> None:
        """Mirror one appended event into the view.

        The journal stays the source of truth; this keeps the in-memory view
        in step with it as events are appended, so a caller never sees a
        state that the journal has already moved past.  The projection is
        identical to the one ``OrchestrationJournal.latest_state`` makes.
        """
        with self._lock:
            self._states[event.bot] = {
                "bot": event.bot,
                "state": event.current_state or event.previous_state
                          or BotState.IDLE.value,
                "activity": event.activity,
                "event_type": event.event_type,
                "timestamp_epoch": event.timestamp_epoch,
                "blocker": event.blocker,
                "progress": event.progress,
                "evidence_refs": list(event.evidence_refs),
            }

    def get(self, bot: str) -> Dict[str, Any]:
        with self._lock:
            return dict(self._states.get(bot, {
                "bot": bot, "state": BotState.IDLE.value,
            }))

    def all_states(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {k: dict(v) for k, v in self._states.items()}


def journal_dir_for(data_dir: str | os.PathLike) -> Path:
    """The canonical journal location inside a project data tree."""
    return Path(data_dir) / "orchestration" / "events"
