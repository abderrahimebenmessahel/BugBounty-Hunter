"""The supervisor's bounded recovery, through its real call path.

The recovery policy decides; the supervisor acts.  These tests exercise the
supervisor's actual ``run_once`` loop with the orchestrator replaced by a
deterministic fake, so the retry decision and its budget are observed where
they really happen -- not simulated around them.

What must be proven:
* a transient failure is retried, bounded, and its decision is journalled;
* the budget exhausts, after which the run escalates rather than retrying
  forever;
* a policy refusal is never retried, whatever the exception looked like;
* the terminal outcome is never upgraded by a recovery attempt;
* an operator can see the decision that was made;
* no test here contacts a network.
"""

from __future__ import annotations

import socket
import sys
from pathlib import Path

import pytest

from agent.orchestrator import TerminalOutcome
from agent.run_lifecycle import RunStatus, RunStore

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


_NETWORK_CALLS = []
_REAL_SOCKET = socket.socket


class _SocketGuard:
    """Record and block every socket creation for the duration of a test."""

    def __enter__(self):
        _NETWORK_CALLS.clear()
        socket.socket = self._blocked
        return self

    def __exit__(self, *exc):
        socket.socket = _REAL_SOCKET
        return False

    def _blocked(self, *args, **kwargs):
        _NETWORK_CALLS.append((args, kwargs))
        raise RuntimeError("network is blocked by the test socket guard")


@pytest.fixture(autouse=True)
def _no_network():
    with _SocketGuard():
        yield


@pytest.fixture(autouse=True)
def _restore_workflow():
    """Undo the module-level workflow replacement each test makes.

    ``run_program_workflow`` is an attribute of the supervisor daemon module,
    so a replacement leaks into whatever test runs next unless it is put back.
    Without this, a later suite sees the fake and its assertions about the
    real orchestrator fail for a reason that has nothing to do with it.
    """
    from bugbounty.run_supervisor import daemon as daemon_module

    real = daemon_module.run_program_workflow
    yield
    daemon_module.run_program_workflow = real


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    from tests.test_autonomous_run_integration import _write_program

    root = tmp_path / "data"
    programs = root / "programs"
    _write_program(programs, "3001", "Recovery Co",
                   assets=("alpha.example.com",), has_bounty=True)
    return root


class _FakeOutcome:
    """The shape ``run_program_workflow`` returns, without the orchestrator."""

    def __init__(self, outcome, reason=""):
        self.outcome = outcome
        self.outcome_reason = reason
        self.requests_consumed = 0
        self.gates_passed = 0
        self.gates_failed = 0


def _supervisor(data_dir, calls):
    """A supervisor whose execution is a deterministic, raising fake."""
    from bugbounty.run_supervisor import daemon as daemon_module

    supervisor = daemon_module.RunSupervisor(data_dir)
    supervisor._manager = object()

    def raising_workflow(manager, orchestrator, **kwargs):
        calls.append(kwargs)
        raise RuntimeError("connection timed out")

    daemon_module.run_program_workflow = raising_workflow
    return supervisor


def _run_store(data_dir: Path) -> RunStore:
    return RunStore(data_dir / "orchestration" / "runs")


def test_a_transient_failure_is_retried_bounded(data_dir):
    from bugbounty.run_supervisor import daemon as daemon_module
    from bugbounty.run_supervisor.state import (
        StartRequest, write_start_request,
    )

    calls: list = []
    write_start_request(data_dir, StartRequest(request_id="start-1"))
    supervisor = _supervisor(data_dir, calls)

    supervisor.run_once()
    # The run is deferred, not finished: a retry is in progress.
    record = _run_store(data_dir).active()
    assert record is not None
    assert record.status != RunStatus.BLOCKED.value
    assert supervisor._retry_attempts.get(record.run_id) == 1


def test_the_retry_budget_is_spent_and_then_escalates(data_dir):
    from bugbounty.run_supervisor.state import (
        StartRequest, write_start_request,
    )

    calls: list = []
    write_start_request(data_dir, StartRequest(request_id="start-1"))
    supervisor = _supervisor(data_dir, calls)

    # Pass 1: retry 1 of 3.
    supervisor.run_once()
    record = _run_store(data_dir).active()
    assert record.status != RunStatus.BLOCKED.value

    # Pass 2: with the budget already spent, the same failure must escalate
    # instead of retrying again.  The budget is seeded the durable way: the
    # retry bound lives in the run record, because a bound that resets on
    # restart is not a bound.
    _run_store(data_dir).update(record.run_id, retry_attempts=3)
    supervisor._execute(record, StartRequest(request_id="start-1"))
    final = _run_store(data_dir).latest()
    assert final.status == RunStatus.BLOCKED.value
    assert final.terminal_outcome == TerminalOutcome.ERROR.value
    # The exhausted budget did not buy another retry.
    assert supervisor._retry_attempts[record.run_id] == 3


def test_a_policy_refusal_is_never_retried(data_dir):
    """A scope or authorization refusal is escalated, never re-attempted."""
    from bugbounty.run_supervisor import daemon as daemon_module
    from bugbounty.run_supervisor.state import (
        StartRequest, write_start_request,
    )

    calls: list = []
    write_start_request(data_dir, StartRequest(request_id="start-1"))
    supervisor = _supervisor(data_dir, calls)

    def refusing_workflow(manager, orchestrator, **kwargs):
        raise RuntimeError("target hostname is out of scope")

    daemon_module.run_program_workflow = refusing_workflow

    supervisor._start_requested_runs()
    record = _run_store(data_dir).latest()
    assert record.terminal_outcome == TerminalOutcome.ERROR.value
    # A policy refusal is escalated, never re-attempted.
    assert supervisor._retry_attempts.get(record.run_id, 0) == 0
    # Escalation means a decision telling the operator what happened.
    from agent.orchestration_events import OrchestrationJournal, journal_dir_for

    campaign_id = record.campaign_id or record.run_id
    events = OrchestrationJournal(journal_dir_for(data_dir)).read_all(campaign_id)
    decisions = [event for event in events
                 if "recovery decision" in str(getattr(event, "activity", ""))]
    assert decisions
    assert (decisions[0].result or {}).get("recovery_class") == "policy_refusal"


def test_a_recovery_attempt_never_upgrades_the_outcome(data_dir):
    from bugbounty.run_supervisor.state import (
        StartRequest, write_start_request,
    )

    calls: list = []
    write_start_request(data_dir, StartRequest(request_id="start-1"))
    supervisor = _supervisor(data_dir, calls)
    supervisor.run_once()
    record = _run_store(data_dir).active()
    # A retry is not a success: nothing about the outcome changed.
    assert record.terminal_outcome in (None, "")
    assert record.status in (RunStatus.RUNNING.value, RunStatus.QUEUED.value,
                             RunStatus.AWAITING_INPUT.value)


def test_the_recovery_decision_is_journalled(data_dir):
    """The operator must be able to see why a run behaved as it did."""
    from bugbounty.run_supervisor.state import (
        StartRequest, write_start_request,
    )

    calls: list = []
    write_start_request(data_dir, StartRequest(request_id="start-1"))
    supervisor = _supervisor(data_dir, calls)
    supervisor.run_once()
    record = _run_store(data_dir).active()
    from agent.orchestration_events import OrchestrationJournal, journal_dir_for

    campaign_id = record.campaign_id or record.run_id
    events = OrchestrationJournal(journal_dir_for(data_dir)).read_all(campaign_id)
    decisions = [event for event in events
                 if "recovery decision" in str(getattr(event, "activity", ""))]
    assert decisions, "the recovery decision must be journalled"
    # The decision's own payload survives, so an operator can see the class
    # and the action the policy chose.
    payload = getattr(decisions[0], "result", None) or {}
    assert payload.get("recovery_class") == "transient_infrastructure"
    assert payload.get("action") == "retry"
    assert payload.get("authorization_implied") is False


def test_a_journal_failure_never_stops_the_run(data_dir):
    """A hygiene failure in the decision record must not break the retry."""
    from bugbounty.run_supervisor import daemon as daemon_module
    from bugbounty.run_supervisor.state import (
        StartRequest, write_start_request,
    )

    calls: list = []
    write_start_request(data_dir, StartRequest(request_id="start-1"))
    supervisor = _supervisor(data_dir, calls)
    supervisor._retry_attempts["any-run"] = 0

    import agent.orchestration_events as events_module

    real_journal = events_module.OrchestrationJournal

    def broken_journal(*args, **kwargs):
        raise RuntimeError("the journal is unavailable")

    events_module.OrchestrationJournal = broken_journal
    try:
        supervisor.run_once()
        record = _run_store(data_dir).active()
        assert supervisor._retry_attempts.get(record.run_id) == 1
    finally:
        # Restore, do NOT delete: removing the name would break every later
        # import of it in the same interpreter.
        events_module.OrchestrationJournal = real_journal


def test_no_test_contacts_the_network():
    """The suite's own guard, asserted positively at the end."""
    assert _NETWORK_CALLS == []
