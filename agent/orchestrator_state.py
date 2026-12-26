"""Orchestrator state machine for the BugBounty-Hunter master orchestrator.

This module provides the orchestrator-level state machine that wraps the
existing CampaignManager and campaign system. It does NOT create a parallel
authorization or execution engine — it orchestrates the existing one.

States: IDLE, STARTING, RUNNING, PAUSED, STOPPING, STOPPED, CIRCUIT_OPEN, RECOVERING

All transitions are guarded and persisted. Crash recovery is idempotent.
Thread-safe via a reentrant lock.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, Mapping, Optional, Tuple


ORCHESTRATOR_STATE_SCHEMA = "bbh-orchestrator-state-v1"


class OrchestratorState(str, Enum):
    """Every state the orchestrator may occupy."""

    IDLE = "idle"
    STARTING = "starting"
    RUNNING = "running"
    PAUSED = "paused"
    STOPPING = "stopping"
    STOPPED = "stopped"
    CIRCUIT_OPEN = "circuit_open"
    RECOVERING = "recovering"


#: Valid transitions table. A transition not listed here is a refusal.
_TRANSITIONS: Dict[OrchestratorState, FrozenSet[OrchestratorState]] = {  # noqa: F841
    OrchestratorState.IDLE: frozenset({
        OrchestratorState.STARTING,
        OrchestratorState.PAUSED,
    }),
    OrchestratorState.STARTING: frozenset({
        OrchestratorState.RUNNING,
        OrchestratorState.PAUSED,
        OrchestratorState.STOPPING,
        OrchestratorState.STOPPED,
        OrchestratorState.CIRCUIT_OPEN,
        OrchestratorState.RECOVERING,
    }),
    OrchestratorState.RUNNING: frozenset({
        OrchestratorState.PAUSED,
        OrchestratorState.STOPPING,
        OrchestratorState.STOPPED,
        OrchestratorState.CIRCUIT_OPEN,
        OrchestratorState.RECOVERING,
    }),
    OrchestratorState.PAUSED: frozenset({
        OrchestratorState.RUNNING,
        OrchestratorState.STOPPING,
        OrchestratorState.CIRCUIT_OPEN,
        OrchestratorState.RECOVERING,
    }),
    OrchestratorState.STOPPING: frozenset({
        OrchestratorState.STOPPED,
        OrchestratorState.CIRCUIT_OPEN,
        OrchestratorState.RECOVERING,
    }),
    OrchestratorState.STOPPED: frozenset({
        OrchestratorState.IDLE,
        OrchestratorState.RECOVERING,
    }),
    OrchestratorState.CIRCUIT_OPEN: frozenset({
        OrchestratorState.RECOVERING,
        OrchestratorState.STOPPED,
    }),
    OrchestratorState.RECOVERING: frozenset({
        OrchestratorState.IDLE,
        OrchestratorState.STARTING,
        OrchestratorState.RUNNING,
        OrchestratorState.PAUSED,
        OrchestratorState.STOPPED,
        OrchestratorState.CIRCUIT_OPEN,
    }),
}


class OrchestratorStateError(ValueError):
    """An invalid or unachievable orchestrator state transition."""

    def __init__(self, current: OrchestratorState, wanted: OrchestratorState,
                 reason: str = "") -> None:
        super().__init__(
            "orchestrator state %s may not move to %s%s"
            % (current.value, wanted.value, ": " + reason if reason else ""))
        self.current = current
        self.wanted = wanted
        self.reason = reason


def transition_allowed(current: OrchestratorState,
                       wanted: OrchestratorState) -> bool:
    """True only when the state machine permits this exact move."""
    if not isinstance(current, OrchestratorState) or not isinstance(wanted, OrchestratorState):
        return False
    return wanted in _TRANSITIONS.get(current, frozenset())


def assert_transition(current: OrchestratorState, wanted: OrchestratorState,
                      reason: str = "") -> None:
    """Fail closed when the move is not in the transition table."""
    if not transition_allowed(current, wanted):
        raise OrchestratorStateError(current, wanted, reason)


@dataclass(frozen=True)
class OrchestratorStateData:
    """The persisted orchestrator state."""

    state: str
    run_id: str
    campaign_id: str = ""
    started_epoch: int = 0
    updated_epoch: int = 0
    stop_reason: str = ""
    circuit_reason: str = ""
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "schema_version": ORCHESTRATOR_STATE_SCHEMA,
            "state": self.state,
            "run_id": self.run_id,
            "campaign_id": self.campaign_id,
            "started_epoch": self.started_epoch,
            "updated_epoch": self.updated_epoch,
            "stop_reason": self.stop_reason,
            "circuit_reason": self.circuit_reason,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "OrchestratorStateData":
        if str(payload.get("schema_version", "")) != ORCHESTRATOR_STATE_SCHEMA:
            raise ValueError("orchestrator state schema mismatch")
        return cls(
            state=str(payload["state"]),
            run_id=str(payload["run_id"]),
            campaign_id=str(payload.get("campaign_id", "")),
            started_epoch=int(payload.get("started_epoch", 0)),
            updated_epoch=int(payload.get("updated_epoch", 0)),
            stop_reason=str(payload.get("stop_reason", "")),
            circuit_reason=str(payload.get("circuit_reason", "")),
            metadata=dict(payload.get("metadata", {})),
        )


class OrchestratorStateMachine:
    """Thread-safe orchestrator state machine with persistence.

    All transitions are guarded by the valid-transitions table and persisted
    atomically. Crash recovery is idempotent: recover() from the same state
    file always yields the same result.
    """

    def __init__(self, state_file: str | Path | None = None,
                 current_epoch: Callable[[], int] | None = None) -> None:
        if state_file is None:
            # Use a unique default file name per instance to avoid
            # cross-test contamination when no explicit path is given.
            import uuid
            state_file = "orchestrator_state_%s.json" % uuid.uuid4().hex[:8]
        self._state_file = Path(state_file)
        self._lock = threading.RLock()
        self._now = current_epoch or _default_epoch
        self._state = self._load()

    def _load(self) -> OrchestratorStateData:
        """Load state from disk, or return IDLE if no file exists."""
        if not self._state_file.is_file():
            return OrchestratorStateData(
                state=OrchestratorState.IDLE.value,
                run_id="",
                started_epoch=0,
                updated_epoch=0,
            )
        try:
            with open(self._state_file, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
            return OrchestratorStateData.from_dict(payload)
        except (OSError, json.JSONDecodeError, ValueError):
            # Corrupt state is surfaced, never guessed at or repaired.
            raise ValueError(
                "orchestrator state is unreadable: " + str(self._state_file))

    def _save(self, state: OrchestratorStateData) -> None:
        """Atomic write via temp + fsync + replace."""
        self._state_file.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(state.to_dict(), sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
        handle, tmp_name = tempfile.mkstemp(
            dir=str(self._state_file.parent), prefix=".orchestrator-")
        try:
            with os.fdopen(handle, "wb") as tmp:
                tmp.write(payload)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_name, self._state_file)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    @property
    def state(self) -> OrchestratorState:
        """Current state (read-only)."""
        with self._lock:
            return OrchestratorState(self._state.state)

    @property
    def run_id(self) -> str:
        """Current run ID (read-only)."""
        with self._lock:
            return self._state.run_id

    @property
    def campaign_id(self) -> str:
        """Current campaign ID (read-only)."""
        with self._lock:
            return self._state.campaign_id

    def transition_to(self, new_state: OrchestratorState, *,
                      run_id: str = "",
                      campaign_id: str = "",
                      stop_reason: str = "",
                      circuit_reason: str = "",
                      metadata: Optional[Mapping[str, Any]] = None) -> OrchestratorStateData:
        """Attempt a guarded, persisted transition.

        Returns the new state data on success. Raises OrchestratorStateError
        on an invalid transition.
        """
        with self._lock:
            current = OrchestratorState(self._state.state)
            assert_transition(current, new_state)
            now = int(self._now())
            updated = OrchestratorStateData(
                state=new_state.value,
                run_id=run_id or self._state.run_id,
                campaign_id=campaign_id or self._state.campaign_id,
                started_epoch=self._state.started_epoch or now,
                updated_epoch=now,
                stop_reason=stop_reason or self._state.stop_reason,
                circuit_reason=circuit_reason or self._state.circuit_reason,
                metadata=dict(metadata) if metadata else dict(self._state.metadata),
            )
            self._save(updated)
            self._state = updated
            return updated

    def transition(self, new_state: OrchestratorState) -> OrchestratorStateData:
        """Alias for transition_to (convenience method)."""
        return self.transition_to(new_state)

    def recover(self) -> OrchestratorStateData:
        """Idempotent crash recovery.

        Re-loads state from disk and returns it. If the state is terminal
        (STOPPED, CIRCUIT_OPEN), transitions to RECOVERING. If already
        RECOVERING, stays there (idempotent).
        """
        with self._lock:
            self._state = self._load()
            current = OrchestratorState(self._state.state)
            if current in (OrchestratorState.STOPPED, OrchestratorState.CIRCUIT_OPEN):
                # Move to RECOVERING so the orchestrator can attempt recovery
                now = int(self._now())
                updated = OrchestratorStateData(
                    state=OrchestratorState.RECOVERING.value,
                    run_id=self._state.run_id,
                    campaign_id=self._state.campaign_id,
                    started_epoch=self._state.started_epoch,
                    updated_epoch=now,
                    stop_reason=self._state.stop_reason,
                    circuit_reason=self._state.circuit_reason,
                    metadata=dict(self._state.metadata),
                )
                self._save(updated)
                self._state = updated
            return self._state

    def reset(self) -> OrchestratorStateData:
        """Reset to IDLE. Only valid from STOPPED or IDLE."""
        with self._lock:
            current = OrchestratorState(self._state.state)
            if current not in (OrchestratorState.STOPPED, OrchestratorState.IDLE):
                raise OrchestratorStateError(
                    current, OrchestratorState.IDLE,
                    "only STOPPED or IDLE may reset")
            now = int(self._now())
            updated = OrchestratorStateData(
                state=OrchestratorState.IDLE.value,
                run_id="",
                started_epoch=0,
                updated_epoch=now,
            )
            self._save(updated)
            self._state = updated
            return updated

    def to_dict(self) -> dict:
        """Serialize current state to dict."""
        with self._lock:
            return self._state.to_dict()


def _default_epoch() -> int:
    import time
    return int(time.time())


def validate_orchestrator_state_contract() -> Tuple[str, ...]:
    """Self-check: the orchestrator state machine's invariants hold."""
    violations = []
    for state in OrchestratorState:
        targets = _TRANSITIONS.get(state, frozenset())
        if not isinstance(targets, frozenset):
            violations.append("transitions must be a frozenset for " + state.value)
    # IDLE must not transition to itself
    if OrchestratorState.IDLE in _TRANSITIONS[OrchestratorState.IDLE]:
        violations.append("IDLE must not transition to itself")
    # STOPPED must not transition to RUNNING directly
    if OrchestratorState.RUNNING in _TRANSITIONS[OrchestratorState.STOPPED]:
        violations.append("STOPPED must not transition directly to RUNNING")
    # CIRCUIT_OPEN must not transition to RUNNING directly
    if OrchestratorState.RUNNING in _TRANSITIONS[OrchestratorState.CIRCUIT_OPEN]:
        violations.append("CIRCUIT_OPEN must not transition directly to RUNNING")
    return tuple(violations)
