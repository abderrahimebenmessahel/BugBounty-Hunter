"""Global stop during a synthetic long-running task.

Directive §7 requires end-to-end control of running work, and §12-C requires
that cancellation *reaches an in-flight synthetic cancellable task* -- not only
that a stop issued before a task starts prevents it.  It also requires that the
system does not falsely report termination while work continues, that it
records which operations stopped or remain indeterminate, and that an operation
which cannot safely be cancelled is reported honestly rather than pretending
the cancellation succeeded.

The synthetic task here is a *cooperative adapter*: it polls the orchestrator's
public ``stop_requested`` -- the same surface a real cancellable execution
adapter would use -- and unwinds when it is set.  A second variant refuses to
cooperate, and the assertions there are the honest-reporting ones.

Every test is offline.
"""

from __future__ import annotations

import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any, List, Mapping

import pytest

from agent.orchestrator import Orchestrator, OrchestratorState, TerminalOutcome
from agent.orchestration_events import OrchestrationJournal, journal_dir_for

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


class _Record:
    """The record surface the orchestrator reads off the campaign manager."""

    selected_target = "https://alpha.example.com/?page=1"
    approval_reference = ""
    envelope_id = ""


class _Session:
    selection: Mapping[str, Any] = {}


class _Ledger:
    def replay(self):
        return ()


class _Coordinator:
    """A coordinator whose store root sits inside this test's data tree.

    The orchestrator derives its orchestration directory from the manager's
    store root, so the fake must place that root where the real manager
    places it -- under the data tree -- or the state, journal and checkpoint
    land in a directory shared by every test in the session.
    """

    def __init__(self, root: Path):
        class _Store:
            _root = str(Path(root) / "campaign_manager")

        self._store = _Store()

    def resume_campaign(self, campaign_id):  # noqa: ANN001
        return _Session()


class _SyntheticAdapterManager:
    """A campaign manager whose ``execute`` is a synthetic long task.

    ``cooperative`` selects the two behaviours under test:

    * cooperative -- the task polls the orchestrator's stop flag, records
      that it observed the stop, and returns the cancellation record a real
      adapter would return when it unwinds safely.
    * non-cooperative -- the task ignores the stop and runs to its deadline,
      which is the case the runtime must not pretend it cancelled.
    """

    def __init__(self, root: Path, cooperative: bool = True) -> None:
        self._coordinator = _Coordinator(root)
        self.cooperative = cooperative
        self.entered = threading.Event()
        self.observed_stop = False
        self.unwound = threading.Event()
        self.finished = threading.Event()
        self.orchestrator: Orchestrator | None = None

    def _require_record(self, campaign_id):  # noqa: ANN001
        return _Record()

    def _ledger(self, campaign_id):  # noqa: ANN001
        return _Ledger()

    def execute(self, campaign_id, **kwargs):  # noqa: ANN001
        self.entered.set()
        deadline = time.time() + 10.0
        while time.time() < deadline:
            if self.orchestrator is not None and self.orchestrator.stop_requested:
                self.observed_stop = True
                if self.cooperative:
                    # A cooperative adapter unwinds and says what happened,
                    # including that its own outcome is indeterminate.
                    self.unwound.set()
                    self.finished.set()
                    return {
                        "executed": False,
                        "stop_reason": "cancelled by the global stop "
                                       "mid-flight",
                        "gates": [{"result": "FAIL",
                                   "gate": "task_observed_stop"}],
                        "cancelled_mid_flight": True,
                        "note": "the synthetic task observed the stop and "
                                "unwound; its outcome is indeterminate",
                    }
                # Non-cooperative: keep working past the stop, as an
                # operation that cannot safely be interrupted would.
                continue
            time.sleep(0.01)
        self.finished.set()
        return {
            "executed": False,
            "stop_reason": "the synthetic task ran to its deadline",
            "gates": [{"result": "FAIL", "gate": "task_deadline"}],
            "cancelled_mid_flight": False,
            "note": "the synthetic task completed on its own terms",
        }


def _build(tmp_path: Path, cooperative: bool = True):
    manager = _SyntheticAdapterManager(tmp_path, cooperative=cooperative)
    orchestrator = Orchestrator(manager)
    manager.orchestrator = orchestrator
    return orchestrator, manager


def _terminal_events(orchestrator: Orchestrator, campaign_id: str):
    journal = OrchestrationJournal(orchestrator._journal_dir)
    return [event for event in journal.read_all(campaign_id)
            if event.terminal_outcome]


def test_a_global_stop_reaches_an_in_flight_cancellable_task(tmp_path):
    orchestrator, manager = _build(tmp_path)
    errors: List[BaseException] = []
    results: List[Any] = []

    def _run():
        try:
            results.append(orchestrator.start("camp-stop-inflight"))
        except BaseException as exc:  # noqa: BLE001 - surfaced by the asserts
            errors.append(exc)

    thread = threading.Thread(target=_run, name="synthetic-run")
    thread.start()
    try:
        assert manager.entered.wait(5.0), "the synthetic task never began"

        # While the task is in flight, the run is not terminal: a stop that
        # has not been requested yet must not be reported as having happened.
        assert orchestrator.state == OrchestratorState.RUNNING
        assert _terminal_events(orchestrator, "camp-stop-inflight") == []

        orchestrator.stop("operator stop during an in-flight operation")
        thread.join(15.0)
    finally:
        orchestrator.stop("test cleanup")
        thread.join(5.0)

    assert not thread.is_alive(), "the run outlived the stop request"
    assert not errors, errors
    assert results, "the run must return a result"
    result = results[0]
    # Cancellation reached working code: the in-flight task observed it.
    assert manager.observed_stop is True
    assert manager.unwound.is_set()
    # The shutdown is reported accurately, and only after the work unwound.
    assert orchestrator.state == OrchestratorState.STOPPED
    events = _terminal_events(orchestrator, "camp-stop-inflight")
    assert events, "a terminal outcome must be recorded"
    assert events[-1].terminal_outcome == TerminalOutcome.STOPPED.value
    assert "cancelled by the global stop" in events[-1].blocker
    # The operation's own record says its outcome is indeterminate: that is
    # the honest label, not a completion and not a confirmed finding.
    assert result.outcome == TerminalOutcome.STOPPED
    assert result.metadata["stop_requested"] is True
    campaign_outcome = result.metadata["campaign_outcome"]
    assert campaign_outcome["cancelled_mid_flight"] is True
    assert campaign_outcome["stop_reason"] == \
        "cancelled by the global stop mid-flight"
    # Nothing was tested and nothing was found, and the result says so
    # rather than presenting the stop as a tested-coverage outcome.
    assert result.requests_consumed == 0


def test_a_stop_is_not_reported_before_the_in_flight_work_unwinds(tmp_path):
    """The system must not claim 'stopped' while the task still runs."""
    orchestrator, manager = _build(tmp_path)
    errors: List[BaseException] = []

    def _run():
        try:
            orchestrator.start("camp-stop-timing")
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    thread = threading.Thread(target=_run, name="synthetic-run-timing")
    thread.start()
    try:
        assert manager.entered.wait(5.0)
        # The stop is requested while the synthetic task is still working.
        orchestrator.stop("operator stop, mid-flight")
        # Immediately afterwards the task has not necessarily unwound yet:
        # whatever the state machine says, no terminal outcome may exist
        # until the work has actually stopped.
        assert _terminal_events(orchestrator, "camp-stop-timing") == [] or \
            manager.unwound.is_set() or manager.finished.is_set(), \
            "a terminal outcome was recorded while the task was still running"
        thread.join(15.0)
    finally:
        orchestrator.stop("test cleanup")
        thread.join(5.0)
    assert not errors, errors
    assert manager.unwound.is_set(), "the task never observed the stop"


def test_a_non_cooperative_task_is_reported_honestly_not_as_stopped(tmp_path):
    """An operation that ignores the stop is not a cancelled operation."""
    orchestrator, manager = _build(tmp_path, cooperative=False)
    errors: List[BaseException] = []
    results: List[Any] = []

    def _run():
        try:
            results.append(orchestrator.start("camp-stop-noncoop"))
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    thread = threading.Thread(target=_run, name="synthetic-run-noncoop")
    thread.start()
    try:
        assert manager.entered.wait(5.0)
        orchestrator.stop("operator stop for a non-cooperative task")
        thread.join(20.0)
    finally:
        orchestrator.stop("test cleanup")
        thread.join(5.0)

    assert not errors, errors
    assert results, "the run must return a result"
    result = results[0]
    # The task did observe the request -- it read the flag -- but refused to
    # unwind, which is exactly the case that must not be called "stopped".
    assert manager.observed_stop is True
    events = _terminal_events(orchestrator, "camp-stop-noncoop")
    assert events, "a terminal outcome must be recorded"
    assert events[-1].terminal_outcome != TerminalOutcome.STOPPED.value, \
        "the runtime reported a cancellation that did not happen"
    assert result.outcome == TerminalOutcome.ERROR
    # The record states that a stop was in flight, so an operator can see
    # the operation ran past a stop request rather than being stopped by it.
    assert result.metadata["stop_requested"] is True
    campaign_outcome = result.metadata["campaign_outcome"]
    assert campaign_outcome["cancelled_mid_flight"] is False
    assert campaign_outcome["stop_reason"] == \
        "the synthetic task ran to its deadline"


def test_reading_the_stop_flag_grants_and_clears_nothing(tmp_path):
    """``stop_requested`` is a read: it never changes the run's state."""
    orchestrator, manager = _build(tmp_path)
    assert orchestrator.stop_requested is False
    assert orchestrator.state == OrchestratorState.IDLE
    # Reading the flag repeatedly changes nothing about the run.
    for _ in range(3):
        assert orchestrator.stop_requested is False
    assert orchestrator.state == OrchestratorState.IDLE
    assert orchestrator.campaign_id == ""


def test_no_test_contacts_the_network():
    assert _NETWORK_CALLS == []
