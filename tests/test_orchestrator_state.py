"""Tests for the orchestrator state machine.

Every test is offline and deterministic.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path

import pytest

from agent.orchestrator_state import (
    OrchestratorState, OrchestratorStateMachine, OrchestratorStateData,
    OrchestratorStateError, transition_allowed, assert_transition,
    validate_orchestrator_state_contract,
    _TRANSITIONS,
)


NOW = 1_000_000_000
LATER = 2_000_000_000


def _state_machine(tmp_path, **kwargs):
    state_file = tmp_path / "orchestrator_state.json"
    return OrchestratorStateMachine(state_file, current_epoch=lambda: NOW)


class TestOrchestratorStateContract:
    def test_contract_holds(self):
        violations = validate_orchestrator_state_contract()
        assert violations == ()

    def test_all_states_have_transitions(self):
        for state in OrchestratorState:
            assert state in _TRANSITIONS

    def test_idle_does_not_transition_to_itself(self):
        assert not transition_allowed(OrchestratorState.IDLE, OrchestratorState.IDLE)

    def test_stopped_does_not_transition_directly_to_running(self):
        assert not transition_allowed(OrchestratorState.STOPPED, OrchestratorState.RUNNING)

    def test_circuit_open_does_not_transition_directly_to_running(self):
        assert not transition_allowed(OrchestratorState.CIRCUIT_OPEN, OrchestratorState.RUNNING)


class TestOrchestratorStateMachine:
    def test_initial_state_is_idle(self, tmp_path):
        sm = _state_machine(tmp_path)
        assert sm.state == OrchestratorState.IDLE

    def test_idle_to_starting(self, tmp_path):
        sm = _state_machine(tmp_path)
        sm.transition_to(OrchestratorState.STARTING, run_id="run-1")
        assert sm.state == OrchestratorState.STARTING

    def test_starting_to_running(self, tmp_path):
        sm = _state_machine(tmp_path)
        sm.transition_to(OrchestratorState.STARTING, run_id="run-1")
        sm.transition_to(OrchestratorState.RUNNING)
        assert sm.state == OrchestratorState.RUNNING

    def test_running_to_paused(self, tmp_path):
        sm = _state_machine(tmp_path)
        sm.transition_to(OrchestratorState.STARTING, run_id="run-1")
        sm.transition_to(OrchestratorState.RUNNING)
        sm.transition_to(OrchestratorState.PAUSED)
        assert sm.state == OrchestratorState.PAUSED

    def test_paused_to_running(self, tmp_path):
        sm = _state_machine(tmp_path)
        sm.transition_to(OrchestratorState.STARTING, run_id="run-1")
        sm.transition_to(OrchestratorState.RUNNING)
        sm.transition_to(OrchestratorState.PAUSED)
        sm.transition_to(OrchestratorState.RUNNING)
        assert sm.state == OrchestratorState.RUNNING

    def test_running_to_stopping(self, tmp_path):
        sm = _state_machine(tmp_path)
        sm.transition_to(OrchestratorState.STARTING, run_id="run-1")
        sm.transition_to(OrchestratorState.RUNNING)
        sm.transition_to(OrchestratorState.STOPPING, stop_reason="test stop")
        assert sm.state == OrchestratorState.STOPPING

    def test_stopping_to_stopped(self, tmp_path):
        sm = _state_machine(tmp_path)
        sm.transition_to(OrchestratorState.STARTING, run_id="run-1")
        sm.transition_to(OrchestratorState.RUNNING)
        sm.transition_to(OrchestratorState.STOPPING)
        sm.transition_to(OrchestratorState.STOPPED)
        assert sm.state == OrchestratorState.STOPPED

    def test_running_to_circuit_open(self, tmp_path):
        sm = _state_machine(tmp_path)
        sm.transition_to(OrchestratorState.STARTING, run_id="run-1")
        sm.transition_to(OrchestratorState.RUNNING)
        sm.transition_to(OrchestratorState.CIRCUIT_OPEN, circuit_reason="test circuit")
        assert sm.state == OrchestratorState.CIRCUIT_OPEN

    def test_circuit_open_to_recovering(self, tmp_path):
        sm = _state_machine(tmp_path)
        sm.transition_to(OrchestratorState.STARTING, run_id="run-1")
        sm.transition_to(OrchestratorState.RUNNING)
        sm.transition_to(OrchestratorState.CIRCUIT_OPEN)
        sm.transition_to(OrchestratorState.RECOVERING)
        assert sm.state == OrchestratorState.RECOVERING

    def test_recovering_to_idle(self, tmp_path):
        sm = _state_machine(tmp_path)
        sm.transition_to(OrchestratorState.STARTING, run_id="run-1")
        sm.transition_to(OrchestratorState.RUNNING)
        sm.transition_to(OrchestratorState.CIRCUIT_OPEN)
        sm.transition_to(OrchestratorState.RECOVERING)
        sm.transition_to(OrchestratorState.IDLE)
        assert sm.state == OrchestratorState.IDLE

    def test_invalid_transition_raises(self, tmp_path):
        sm = _state_machine(tmp_path)
        with pytest.raises(OrchestratorStateError):
            sm.transition_to(OrchestratorState.RUNNING)

    def test_stopped_to_running_raises(self, tmp_path):
        sm = _state_machine(tmp_path)
        sm.transition_to(OrchestratorState.STARTING, run_id="run-1")
        sm.transition_to(OrchestratorState.RUNNING)
        sm.transition_to(OrchestratorState.STOPPING)
        sm.transition_to(OrchestratorState.STOPPED)
        with pytest.raises(OrchestratorStateError):
            sm.transition_to(OrchestratorState.RUNNING)

    def test_state_is_persisted(self, tmp_path):
        sm = _state_machine(tmp_path)
        sm.transition_to(OrchestratorState.STARTING, run_id="run-1")
        # Create a new state machine from the same file
        sm2 = OrchestratorStateMachine(tmp_path / "orchestrator_state.json",
                                       current_epoch=lambda: NOW)
        assert sm2.state == OrchestratorState.STARTING
        assert sm2.run_id == "run-1"

    def test_recover_from_stopped(self, tmp_path):
        sm = _state_machine(tmp_path)
        sm.transition_to(OrchestratorState.STARTING, run_id="run-1")
        sm.transition_to(OrchestratorState.RUNNING)
        sm.transition_to(OrchestratorState.STOPPING)
        sm.transition_to(OrchestratorState.STOPPED)
        # Recover should move to RECOVERING
        state = sm.recover()
        assert state.state == OrchestratorState.RECOVERING.value

    def test_recover_is_idempotent(self, tmp_path):
        sm = _state_machine(tmp_path)
        sm.transition_to(OrchestratorState.STARTING, run_id="run-1")
        sm.transition_to(OrchestratorState.RUNNING)
        sm.transition_to(OrchestratorState.STOPPING)
        sm.transition_to(OrchestratorState.STOPPED)
        # Recover twice
        state1 = sm.recover()
        state2 = sm.recover()
        assert state1.state == OrchestratorState.RECOVERING.value
        assert state2.state == OrchestratorState.RECOVERING.value

    def test_reset_from_stopped(self, tmp_path):
        sm = _state_machine(tmp_path)
        sm.transition_to(OrchestratorState.STARTING, run_id="run-1")
        sm.transition_to(OrchestratorState.RUNNING)
        sm.transition_to(OrchestratorState.STOPPING)
        sm.transition_to(OrchestratorState.STOPPED)
        sm.reset()
        assert sm.state == OrchestratorState.IDLE

    def test_reset_from_running_raises(self, tmp_path):
        sm = _state_machine(tmp_path)
        sm.transition_to(OrchestratorState.STARTING, run_id="run-1")
        sm.transition_to(OrchestratorState.RUNNING)
        with pytest.raises(OrchestratorStateError):
            sm.reset()

    def test_thread_safe_transitions(self, tmp_path):
        sm = _state_machine(tmp_path)
        errors = []
        barrier = threading.Barrier(5)

        def worker():
            try:
                barrier.wait()  # Synchronize start
                for _ in range(10):
                    # Each thread tries the full cycle; racing is expected
                    # and the state machine must remain consistent.
                    try:
                        sm.transition_to(OrchestratorState.STARTING, run_id="run-1")
                        sm.transition_to(OrchestratorState.RUNNING)
                        sm.transition_to(OrchestratorState.PAUSED)
                        sm.transition_to(OrchestratorState.RUNNING)
                        sm.transition_to(OrchestratorState.STOPPING)
                        sm.transition_to(OrchestratorState.STOPPED)
                    except OrchestratorStateError:
                        pass  # Expected when racing
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert errors == []
