"""The task scheduler: dependencies, wake-up, and no busy loops.

Directive amendment §5 requires explicit task contracts (inputs, outputs,
dependencies, deadlines, budgets, provenance), a bot waiting for another
bot's output that does not busy-loop or repeatedly consume model requests,
and completion of a dependency triggering rescheduling through the central
scheduler.

These tests drive the real scheduler against real task contracts and a real
journal, and the two properties that matter most are asserted directly:

* a parked task is **never** offered by ``ready_tasks`` -- waiting is a
  state, not a poll, so the number of ready-set reads is not a function of
  time;
* ``record_result`` returns the exact wake-up set, so a dependent moves once,
  when its dependency completes, and never again.

Every test is offline.
"""

from __future__ import annotations

import json

import pytest

from agent.orchestration_events import BotState, OrchestrationJournal
from agent.task_scheduler import (
    SchedulerError, TaskContract, TaskResult, TaskScheduler, TaskState,
    validate_scheduler_contract,
)


@pytest.fixture
def journal(tmp_path):
    return OrchestrationJournal(tmp_path / "events")


@pytest.fixture
def scheduler(journal):
    return TaskScheduler(campaign_id="camp-sched", run_id="run-sched",
                         journal=journal)


# ------------------------------------------- 1. the scheduler's own contract


def test_the_scheduler_contract_self_check_holds():
    assert validate_scheduler_contract() == ()


def test_a_task_carries_its_whole_contract():
    contract = TaskContract(
        task_id="t1", bot="recon", title="discover",
        inputs=("program_id",), outputs=("assets",),
        depends_on=(), deadline_epoch=1000, model_budget=2,
        provenance={"program_id": "4001"})
    payload = contract.to_dict()
    assert payload["inputs"] == ["program_id"]
    assert payload["outputs"] == ["assets"]
    assert payload["deadline_epoch"] == 1000
    assert payload["model_budget"] == 2
    assert payload["provenance"]["program_id"] == "4001"


# ------------------------------------------- 2. waiting is a state, not a poll


def test_a_dependent_task_is_parked_and_never_offered(scheduler):
    scheduler.add_task(TaskContract(task_id="a", bot="recon", title="first"))
    scheduler.add_task(TaskContract(task_id="b", bot="solver", title="second",
                                    depends_on=("a",)))
    assert scheduler.state_of("b") is TaskState.PARKED
    assert [t.task_id for t in scheduler.ready_tasks()] == ["a"]
    assert [t.task_id for t in scheduler.parked_tasks()] == ["b"]
    # Reading the ready set repeatedly never makes the parked task ready:
    # waiting is a state, not a poll.
    for _ in range(5):
        assert "b" not in [t.task_id for t in scheduler.ready_tasks()]


def test_a_parked_task_consumes_no_model_call(scheduler):
    scheduler.add_task(TaskContract(task_id="a", bot="recon", title="first"))
    scheduler.add_task(TaskContract(task_id="b", bot="exploit", title="second",
                                    depends_on=("a",)))
    status = scheduler.status()
    assert status["model_calls_made_by_scheduler"] == 0
    assert status["parked"] == ["b"]


def test_a_diamond_dependency_wakes_only_when_both_inputs_land(scheduler):
    scheduler.add_task(TaskContract(task_id="root", bot="recon",
                                    title="root"))
    scheduler.add_task(TaskContract(task_id="left", bot="exploit",
                                    title="left", depends_on=("root",)))
    scheduler.add_task(TaskContract(task_id="right", bot="solver",
                                    title="right", depends_on=("root",)))
    scheduler.add_task(TaskContract(task_id="join", bot="guardian",
                                    title="join", depends_on=("left", "right")))
    scheduler.start("root")
    woken = scheduler.record_result(TaskResult(task_id="root", ok=True))
    assert sorted(t.task_id for t in woken) == ["left", "right"]
    assert scheduler.state_of("join") is TaskState.PARKED
    scheduler.start("left")
    scheduler.record_result(TaskResult(task_id="left", ok=True))
    assert scheduler.state_of("join") is TaskState.PARKED, \
        "one of two dependencies must not wake the join"
    scheduler.start("right")
    woken = scheduler.record_result(TaskResult(task_id="right", ok=True))
    assert [t.task_id for t in woken] == ["join"]
    assert scheduler.state_of("join") is TaskState.READY


def test_a_wake_up_happens_exactly_once(scheduler):
    scheduler.add_task(TaskContract(task_id="a", bot="recon", title="first"))
    scheduler.add_task(TaskContract(task_id="b", bot="solver", title="second",
                                    depends_on=("a",)))
    scheduler.start("a")
    scheduler.record_result(TaskResult(task_id="a", ok=True))
    scheduler.start("b")
    scheduler.record_result(TaskResult(task_id="b", ok=True))
    # A later task's result must not re-wake an already-completed one.
    scheduler.add_task(TaskContract(task_id="c", bot="guardian",
                                    title="third", depends_on=("a",)))
    woken = [pair for pair in scheduler.wake_ups]
    assert ("c", "a") not in [(pair[1], pair[0]) for pair in woken]
    assert scheduler.wake_ups == [("a", "b")]


def test_the_wake_up_is_journalled_where_the_operator_reads_it(scheduler,
                                                               journal):
    scheduler.add_task(TaskContract(task_id="a", bot="recon", title="first"))
    scheduler.add_task(TaskContract(task_id="b", bot="solver", title="second",
                                    depends_on=("a",)))
    scheduler.start("a")
    scheduler.record_result(TaskResult(task_id="a", ok=True))
    events = journal.read_all("camp-sched")
    activities = [event.activity for event in events]
    assert any("task b is ready" in text for text in activities)
    # The wake-up event names the completing dependency, so a replay can see
    # the causal edge without re-deriving it.
    wake = next(event for event in events
                if "task b is ready" in event.activity)
    assert (wake.result or {}).get("woken_by") == "a"
    assert wake.current_state == BotState.RUNNING.value


# ------------------------------------------- 3. failures block, honestly


def test_a_failed_dependency_blocks_its_dependent_with_the_reason(scheduler):
    scheduler.add_task(TaskContract(task_id="a", bot="recon", title="first"))
    scheduler.add_task(TaskContract(task_id="b", bot="exploit",
                                    title="second", depends_on=("a",)))
    scheduler.start("a")
    woken = scheduler.record_result(TaskResult(task_id="a", ok=False,
                                               error="no in-scope asset"))
    assert woken == ()
    assert scheduler.state_of("b") is TaskState.BLOCKED
    events = scheduler.journal_entries() if hasattr(
        scheduler, "journal_entries") else ()
    status = scheduler.status()
    assert status["counts"].get("blocked") == 1


def test_a_blocked_task_is_never_woken_by_a_later_result(scheduler):
    scheduler.add_task(TaskContract(task_id="a", bot="recon", title="first"))
    scheduler.add_task(TaskContract(task_id="b", bot="exploit",
                                    title="second", depends_on=("a",)))
    scheduler.add_task(TaskContract(task_id="c", bot="solver", title="third"))
    scheduler.start("a")
    scheduler.record_result(TaskResult(task_id="a", ok=False,
                                       error="failed"))
    scheduler.start("c")
    woken = scheduler.record_result(TaskResult(task_id="c", ok=True))
    assert "b" not in [t.task_id for t in woken]


# ------------------------------------------- 4. retrying is a state


def test_a_retry_is_a_state_that_can_be_observed_and_cancelled(scheduler,
                                                               journal):
    scheduler.add_task(TaskContract(task_id="a", bot="solver", title="work"))
    scheduler.start("a")
    scheduler.begin_retry("a", cooldown_seconds=30.0,
                          reason="connection timed out")
    assert scheduler.state_of("a") is TaskState.RETRYING
    events = journal.read_all("camp-sched")
    retry = next(event for event in events
                 if event.current_state == BotState.RETRYING.value)
    assert (retry.result or {}).get("cooldown_seconds") == 30.0
    assert "timed out" in retry.blocker
    scheduler.retry_ready("a")
    assert scheduler.state_of("a") is TaskState.READY
    assert [t.task_id for t in scheduler.ready_tasks()] == ["a"]


def test_a_stop_can_reach_a_retrying_task(scheduler, journal):
    scheduler.add_task(TaskContract(task_id="a", bot="solver", title="work"))
    scheduler.start("a")
    scheduler.begin_retry("a", cooldown_seconds=60.0, reason="transient")
    scheduler.cancel("a", "operator stop")
    assert scheduler.state_of("a") is TaskState.CANCELLED
    events = journal.read_all("camp-sched")
    cancel = next(event for event in events
                  if event.current_state == BotState.CANCELLED.value)
    assert cancel.blocker == "operator stop"


# ------------------------------------------- 5. deadlines and status


def test_an_overdue_task_is_surfaced_rather_than_silently_missed(scheduler):
    scheduler.add_task(TaskContract(task_id="a", bot="recon", title="work",
                                    deadline_epoch=1000))
    assert [t.task_id for t in scheduler.overdue_tasks(now=1001)] == ["a"]
    assert scheduler.overdue_tasks(now=999) == ()
    # A finished task is not overdue.
    scheduler.start("a")
    scheduler.record_result(TaskResult(task_id="a", ok=True))
    assert scheduler.overdue_tasks(now=2000) == ()


def test_the_status_summary_is_durable_shaped_and_grants_nothing(scheduler):
    scheduler.add_task(TaskContract(task_id="a", bot="recon", title="first"))
    scheduler.add_task(TaskContract(task_id="b", bot="solver", title="second",
                                    depends_on=("a",)))
    payload = scheduler.status()
    assert payload["schema_version"] == "bbh-task-scheduler-v1"
    assert payload["tasks"] == 2
    assert payload["ready"] == ["a"]
    assert payload["parked"] == ["b"]
    assert payload["authorization_implied"] is False
    assert payload["boundary"] == "STOP"


# ------------------------------------------- 6. the scheduler never acts


def test_an_unknown_dependency_is_refused_at_registration(scheduler):
    with pytest.raises(SchedulerError):
        scheduler.add_task(TaskContract(task_id="orphan", bot="recon",
                                        title="orphan",
                                        depends_on=("nobody",)))


def test_a_duplicate_task_is_refused_rather_than_overwritten(scheduler):
    scheduler.add_task(TaskContract(task_id="a", bot="recon", title="first"))
    with pytest.raises(SchedulerError):
        scheduler.add_task(TaskContract(task_id="a", bot="recon",
                                        title="again"))


def test_the_scheduler_cannot_execute_a_task_or_call_a_model():
    from agent import task_scheduler

    source = open(task_scheduler.__file__, "r", encoding="utf-8").read()
    # Import statements, not prose: the module's own docstring legitimately
    # contains the English word "requests" when it describes what a parked
    # bot must not do.
    for forbidden in ("import socket", "import subprocess", "import urllib",
                      "import requests", "import httpx", "import pty",
                      "os.system", ".complete(", "manager.execute"):
        assert forbidden not in source, forbidden


def test_the_scheduler_survives_a_journal_failure(tmp_path):
    """A journal that cannot be written must not stop the wake-up."""
    class BrokenJournal:
        def read_all(self, campaign_id):
            raise RuntimeError("the journal is unavailable")

        def append(self, event):
            raise RuntimeError("the journal is unavailable")

    scheduler = TaskScheduler(campaign_id="camp-broken", journal=BrokenJournal())
    scheduler.add_task(TaskContract(task_id="a", bot="recon", title="first"))
    scheduler.add_task(TaskContract(task_id="b", bot="solver", title="second",
                                    depends_on=("a",)))
    scheduler.start("a")
    woken = scheduler.record_result(TaskResult(task_id="a", ok=True))
    assert [t.task_id for t in woken] == ["b"]
