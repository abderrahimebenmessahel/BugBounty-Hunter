"""The campaign no-progress guard: trip, reset, park without data loss."""

from __future__ import annotations

import sys

import pytest

PROJECT_ROOT = __file__.rsplit("tests", 1)[0]
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from agent.campaign_loop_guard import (  # noqa: E402
    CampaignLoopGuard, snapshot_from_state, validate_loop_guard_contract,
)
from agent.state_hygiene import NoProgressDetector  # noqa: E402


class State:
    def __init__(self) -> None:
        self.iterations = 0
        self.status = "running"
        self.coverage = ()
        self.observations = ()
        self.parked = ()
        self.input_requests = ()
        self.approvals = ()
        self.budgets = {"campaign_requests_spent": 1}
        self.plan = {"assets": [{"asset": "example.com", "actions": []}]}
        self.paused_by = ""
        self.terminal_reason = ""


def test_an_unchanged_campaign_trips_and_parking_is_terminal():
    guard = CampaignLoopGuard(max_identical=4)
    state = State()
    verdict = None
    for index in range(1, 5):
        state.iterations = index
        verdict = guard.observe(state)
    assert verdict is not None and verdict.stuck is True
    assert verdict.recommended_action == "stop_spin"
    summary = guard.park(state, verdict)
    assert summary["parked"] is True
    assert state.status == "blocked"
    assert state.paused_by == "no_progress"
    assert "no new evidence" in state.terminal_reason
    assert summary["authorization_implied"] is False


def test_a_new_observation_a_park_or_a_request_resets_the_guard():
    guard = CampaignLoopGuard(max_identical=3)
    state = State()
    for index in range(1, 3):
        state.iterations = index
        assert guard.observe(state).stuck is False
    state.observations = ({"observation_id": "obs-new"},)
    assert guard.observe(state).stuck is False
    state.parked = ({"waiting_on": "opfp-new"},)
    assert guard.observe(state).stuck is False
    state.budgets = {"campaign_requests_spent": 2}
    assert guard.observe(state).stuck is False
    state.approvals = ({"status": "pending"},)
    assert guard.observe(state).stuck is False


def test_a_changed_plan_or_coverage_state_resets_the_guard():
    guard = CampaignLoopGuard(max_identical=3)
    state = State()
    for index in range(1, 3):
        state.iterations = index
        guard.observe(state)
    state.coverage = ({"asset": "example.com", "state": "partially_assessed"},)
    assert guard.observe(state).stuck is False
    state.coverage = ()
    state.plan = {"assets": [{"asset": "example.com", "actions": [
        {"capability_id": "controlled_duplicate_parameter_observation"}]}]}
    assert guard.observe(state).stuck is False


def test_a_replaced_pending_approval_counts_as_progress():
    guard = CampaignLoopGuard(max_identical=3)
    state = State()
    state.approvals = ({"status": "pending", "fingerprint": "opfp-a"},)
    for index in range(1, 3):
        state.iterations = index
        guard.observe(state)
    state.approvals = ({"status": "pending", "fingerprint": "opfp-b"},)
    assert guard.observe(state).stuck is False


def test_a_changed_blocker_counts_as_progress():
    guard = CampaignLoopGuard(max_identical=3)
    state = State()
    state.coverage = ({"asset": "example.com", "state": "waiting_for_input",
                       "waiting_on": "ireq-a"},)
    for index in range(1, 3):
        state.iterations = index
        guard.observe(state)
    state.coverage = ({"asset": "example.com", "state": "waiting_for_input",
                       "waiting_on": "ireq-b"},)
    assert guard.observe(state).stuck is False


def test_a_non_stuck_verdict_never_parks():
    guard = CampaignLoopGuard(max_identical=5)
    state = State()
    verdict = guard.observe(state)
    summary = guard.park(state, verdict)
    assert summary["parked"] is False
    assert state.status == "running"


def test_pausing_instead_of_blocking_is_explicit():
    guard = CampaignLoopGuard(
        detector=NoProgressDetector(max_identical=2))
    state = State()
    verdict = None
    for index in range(1, 3):
        state.iterations = index
        verdict = guard.observe(state)
    summary = guard.park(state, verdict, terminal=False)
    assert summary["parked"] is True
    assert state.status == "paused"
    assert state.paused_by == "no_progress"


def test_the_snapshot_ignores_the_iteration_counter():
    guard = CampaignLoopGuard(max_identical=2)
    state = State()
    state.iterations = 1
    first = snapshot_from_state(state)
    state.iterations = 999
    second = snapshot_from_state(state)
    assert first.progress_key() == second.progress_key()


def test_the_loop_guard_contract_holds():
    assert validate_loop_guard_contract() == ()
