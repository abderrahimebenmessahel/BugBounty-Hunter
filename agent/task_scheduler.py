"""The task scheduler: explicit dependencies, and wake-up without busy loops.

Directive amendment §5 requires tasks with explicit inputs, outputs,
dependencies, deadlines, budgets and provenance; a bot waiting for another
bot's output that "must not busy-loop or repeatedly consume model requests";
and completion of a dependency triggering rescheduling through a central
scheduler.

This module is that scheduler.  It is deliberately small and durable-shaped:

* a task is a value object with its contract (inputs, outputs, dependencies,
  deadline, model budget) and its provenance;
* a bot that cannot proceed parks in ``waiting_for_dependency`` and the task
  is recorded as parked -- no polling loop, no repeated model call;
* recording a dependency's *result* is the wake-up event: the scheduler
  transitions every parked task whose dependencies are now satisfied, and
  emits the state change so the operator interface shows the same truth;
* everything is thread-safe and in-memory per process, with the durable run
  record and journal remaining the authority -- a restart recovers the parked
  set from the journal rather than from this object.

WHAT THE SCHEDULER NEVER DOES.

It never executes a task and never calls a model: it decides *what may run
next* and records the decision.  The orchestrator and the gateway remain the
only things that act.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from agent.orchestration_events import (
    BotId, BotState, EventType, OrchestrationEvent, OrchestrationJournal,
    new_event_id, transition_allowed,
)

SCHEDULER_SCHEMA_VERSION = "bbh-task-scheduler-v1"


class TaskState(str, Enum):
    """The lifecycle of one task, independent of its bot's state."""

    QUEUED = "queued"
    READY = "ready"                      # every dependency satisfied
    PARKED = "parked"                    # waiting for a dependency's result
    RUNNING = "running"
    RETRYING = "retrying"                # waiting out a bounded cooldown
    COMPLETED = "completed"
    FAILED = "failed"
    BLOCKED = "blocked"
    CANCELLED = "cancelled"


@dataclass(frozen=True)
class TaskContract:
    """One task's explicit contract."""

    task_id: str
    bot: str
    title: str
    inputs: Tuple[str, ...] = ()
    outputs: Tuple[str, ...] = ()
    depends_on: Tuple[str, ...] = ()
    deadline_epoch: int = 0
    model_budget: int = 0
    provenance: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "task_id": self.task_id, "bot": self.bot, "title": self.title,
            "inputs": list(self.inputs), "outputs": list(self.outputs),
            "depends_on": list(self.depends_on),
            "deadline_epoch": self.deadline_epoch,
            "model_budget": self.model_budget,
            "provenance": dict(self.provenance),
        }


@dataclass(frozen=True)
class TaskResult:
    """One task's recorded result: the wake-up event's payload."""

    task_id: str
    ok: bool
    outputs: Mapping[str, Any] = field(default_factory=dict)
    error: str = ""
    epoch: int = 0

    def to_dict(self) -> dict:
        return {"task_id": self.task_id, "ok": self.ok,
                "outputs": dict(self.outputs), "error": self.error,
                "epoch": self.epoch}


class SchedulerError(ValueError):
    """A task could not be scheduled, parked or woken as asked."""


class TaskScheduler:
    """The central scheduler: what may run next, and what is parked.

    One instance per run.  It is a *decision* structure: ``ready_tasks``
    answers which tasks may start, ``record_result`` both records an outcome
    and wakes the tasks that depended on it, and nothing here executes
    anything.
    """

    def __init__(self, *, campaign_id: str = "", run_id: str = "",
                 journal: Optional[OrchestrationJournal] = None,
                 current_epoch: Optional[Callable[[], int]] = None) -> None:
        self._campaign_id = str(campaign_id or "")
        self._run_id = str(run_id or "")
        self._journal = journal
        self._now = current_epoch or (lambda: int(time.time()))
        self._lock = threading.RLock()
        self._contracts: Dict[str, TaskContract] = {}
        self._states: Dict[str, TaskState] = {}
        self._results: Dict[str, TaskResult] = {}
        self._order: List[str] = []
        #: Every wake-up the scheduler performed, so a test (and an audit)
        #: can prove no task was polled.
        self.wake_ups: List[Tuple[str, str]] = []

    # -- registration -----------------------------------------------------

    def add_task(self, contract: TaskContract) -> None:
        """Register one task.  Its initial state is ready or parked."""
        with self._lock:
            if contract.task_id in self._contracts:
                raise SchedulerError("task %s is already registered"
                                     % contract.task_id)
            for dependency in contract.depends_on:
                if dependency not in self._contracts:
                    raise SchedulerError(
                        "task %s depends on %s, which is not registered"
                        % (contract.task_id, dependency))
            self._contracts[contract.task_id] = contract
            self._order.append(contract.task_id)
            state = (TaskState.PARKED if self._unsatisfied(contract)
                     else TaskState.READY)
            self._states[contract.task_id] = state
            self._emit(contract.bot, BotState.WAITING_FOR_DEPENDENCY.value
                       if state is TaskState.PARKED else BotState.QUEUED.value,
                       activity="task %s %s" % (contract.task_id,
                                                state.value),
                       result={"task": contract.to_dict()})

    def _unsatisfied(self, contract: TaskContract) -> Tuple[str, ...]:
        """The task's dependencies that have no recorded result."""
        return tuple(dependency for dependency in contract.depends_on
                     if dependency not in self._results)

    # -- the decision -----------------------------------------------------

    def ready_tasks(self) -> Tuple[TaskContract, ...]:
        """The tasks that may start now, in registration order.

        A parked task is never returned: waiting for a dependency is a state,
        not a poll.  Only a recorded dependency *result* moves a task out of
        it, and that happens exactly once per result.
        """
        with self._lock:
            return tuple(self._contracts[task_id]
                         for task_id in self._order
                         if self._states.get(task_id) is TaskState.READY)

    def parked_tasks(self) -> Tuple[TaskContract, ...]:
        with self._lock:
            return tuple(self._contracts[task_id]
                         for task_id in self._order
                         if self._states.get(task_id) is TaskState.PARKED)

    def overdue_tasks(self, *, now: Optional[int] = None) -> Tuple[TaskContract, ...]:
        """The tasks past their deadline that have not reached a terminal state.

        A deadline is a fact the operator can act on, so it is surfaced rather
        than silently missed; the scheduler still never enforces it by killing
        anything on its own.
        """
        clock = int(now if now is not None else self._now())
        with self._lock:
            out = []
            for task_id in self._order:
                contract = self._contracts[task_id]
                if not contract.deadline_epoch:
                    continue
                if self._states.get(task_id) in (
                        TaskState.COMPLETED, TaskState.FAILED,
                        TaskState.CANCELLED, TaskState.BLOCKED):
                    continue
                if clock >= contract.deadline_epoch:
                    out.append(contract)
            return tuple(out)

    def state_of(self, task_id: str) -> TaskState:
        with self._lock:
            return self._states.get(task_id, TaskState.BLOCKED)

    def result_of(self, task_id: str) -> Optional[TaskResult]:
        with self._lock:
            return self._results.get(task_id)

    # -- transitions ------------------------------------------------------

    def start(self, task_id: str) -> None:
        """Mark a task running (the caller then does the work)."""
        with self._lock:
            contract = self._require(task_id)
            if self._states[task_id] is not TaskState.READY:
                raise SchedulerError("task %s is %s, not ready"
                                     % (task_id,
                                        self._states[task_id].value))
            self._states[task_id] = TaskState.RUNNING
            self._emit(contract.bot, BotState.RUNNING.value,
                       activity="task %s started" % task_id)

    def begin_retry(self, task_id: str, *, cooldown_seconds: float = 0.0,
                    reason: str = "") -> None:
        """Park a task in its bounded retry cooldown.

        The task's retry is a state, so an operator can see it and a stop can
        reach it; nothing sleeps inside the scheduler.
        """
        with self._lock:
            contract = self._require(task_id)
            if self._states[task_id] is not TaskState.RUNNING:
                raise SchedulerError("only a running task may retry")
            self._states[task_id] = TaskState.RETRYING
            self._emit(contract.bot, BotState.RETRYING.value,
                       activity="task %s retrying" % task_id,
                       blocker=reason,
                       result={"cooldown_seconds": cooldown_seconds})

    def retry_ready(self, task_id: str) -> None:
        """A cooldown elapsed: the task may run again."""
        with self._lock:
            contract = self._require(task_id)
            if self._states[task_id] is not TaskState.RETRYING:
                raise SchedulerError("task %s is not retrying" % task_id)
            self._states[task_id] = TaskState.READY
            self._emit(contract.bot, BotState.RUNNING.value,
                       activity="task %s retry is due" % task_id)

    def record_result(self, result: TaskResult) -> Tuple[TaskContract, ...]:
        """Record one task's result and wake every task it unblocks.

        The return value is the set of tasks that became ready *because of
        this result* -- the wake-up set.  Each of them is transitioned from
        parked to ready exactly once, and the transition is journalled, so
        no caller needs to poll for it.

        A **failed** dependency unblocks nothing.  ``depends_on`` is a hard
        dependency, so a task whose input failed is blocked with the reason
        rather than woken to fail in its own time: the honest state is "this
        cannot run because something it needed failed".
        """
        with self._lock:
            if result.task_id not in self._contracts:
                raise SchedulerError("task %s is not registered"
                                     % result.task_id)
            self._results[result.task_id] = result
            if result.ok:
                self._states[result.task_id] = TaskState.COMPLETED
            else:
                self._states[result.task_id] = TaskState.FAILED
            bot = self._contracts[result.task_id].bot
            self._emit(bot, BotState.COMPLETED.value if result.ok
                       else BotState.FAILED.value,
                       activity="task %s %s" % (result.task_id,
                                                "completed" if result.ok
                                                else "failed"),
                       blocker="" if result.ok else result.error,
                       result=result.to_dict())
            woken: List[TaskContract] = []
            for task_id in self._order:
                contract = self._contracts[task_id]
                if not result.ok and result.task_id in contract.depends_on:
                    # The dependency failed: this task cannot proceed, and it
                    # says so with the dependency's reason.
                    if self._states.get(task_id) is TaskState.PARKED:
                        self._states[task_id] = TaskState.BLOCKED
                        self._emit(contract.bot, BotState.BLOCKED.value,
                                   activity="task %s blocked: its dependency "
                                            "%s failed"
                                            % (task_id, result.task_id),
                                   blocker=result.error)
                    continue
                if self._states.get(task_id) is not TaskState.PARKED:
                    continue
                if not self._unsatisfied(contract):
                    self._states[task_id] = TaskState.READY
                    self.wake_ups.append((result.task_id, task_id))
                    self._emit(contract.bot, BotState.RUNNING.value,
                               activity="task %s is ready: %s completed"
                                        % (task_id, result.task_id),
                               result={"woken_by": result.task_id})
                    woken.append(contract)
            return tuple(woken)

    def block(self, task_id: str, reason: str) -> None:
        """Block a task: it will not run until the reason is resolved."""
        with self._lock:
            contract = self._require(task_id)
            self._states[task_id] = TaskState.BLOCKED
            self._emit(contract.bot, BotState.BLOCKED.value,
                       activity="task %s blocked" % task_id, blocker=reason)

    def cancel(self, task_id: str, reason: str = "") -> None:
        with self._lock:
            contract = self._require(task_id)
            self._states[task_id] = TaskState.CANCELLED
            self._emit(contract.bot, BotState.CANCELLED.value,
                       activity="task %s cancelled" % task_id, blocker=reason)

    # -- visibility -------------------------------------------------------

    def status(self) -> dict:
        """The durable-shaped summary the operator interface reads."""
        with self._lock:
            counts: Dict[str, int] = {}
            for state in self._states.values():
                counts[state.value] = counts.get(state.value, 0) + 1
            return {
                "schema_version": SCHEDULER_SCHEMA_VERSION,
                "campaign_id": self._campaign_id,
                "run_id": self._run_id,
                "tasks": len(self._contracts),
                "counts": counts,
                "ready": [t.task_id for t in self.ready_tasks()],
                "parked": [t.task_id for t in self.parked_tasks()],
                "wake_ups": [list(pair) for pair in self.wake_ups],
                "model_calls_made_by_scheduler": 0,
                "authorization_implied": False,
                "boundary": "STOP",
            }

    # -- internals --------------------------------------------------------

    def _require(self, task_id: str) -> TaskContract:
        contract = self._contracts.get(task_id)
        if contract is None:
            raise SchedulerError("task %s is not registered" % task_id)
        return contract

    def _emit(self, bot: str, bot_state: str, *, activity: str,
              blocker: str = "", result: Optional[Mapping[str, Any]] = None
              ) -> None:
        """Journal a task transition; a journal failure never blocks work."""
        if self._journal is None or not self._campaign_id:
            return
        try:
            prior = len(self._journal.read_all(self._campaign_id))
            self._journal.append(OrchestrationEvent(
                campaign_id=self._campaign_id,
                event_id=new_event_id(self._campaign_id, bot, prior + 1,
                                      int(self._now()), nonce="sched"),
                timestamp_epoch=int(self._now()), bot=bot,
                event_type=EventType.STAGE_CHANGED.value,
                activity=activity, current_state=bot_state,
                blocker=blocker, result=dict(result or {})))
        except Exception:  # noqa: BLE001 - journal hygiene never stops work
            return


def validate_scheduler_contract() -> Tuple[str, ...]:
    """Self-check: the scheduler's invariants hold in this interpreter."""
    violations: List[str] = []
    scheduler = TaskScheduler(campaign_id="camp-contract")
    scheduler.add_task(TaskContract(task_id="a", bot="recon", title="first"))
    scheduler.add_task(TaskContract(task_id="b", bot="solver", title="second",
                                    depends_on=("a",)))
    if scheduler.state_of("a") is not TaskState.READY:
        violations.append("a dependency-free task must be ready")
    if scheduler.state_of("b") is not TaskState.PARKED:
        violations.append("a dependent task must be parked, not polled")
    if [t.task_id for t in scheduler.ready_tasks()] != ["a"]:
        violations.append("only the dependency-free task may start")
    scheduler.start("a")
    woken = scheduler.record_result(TaskResult(task_id="a", ok=True,
                                               outputs={"x": 1}))
    if [t.task_id for t in woken] != ["b"]:
        violations.append("recording a result must wake exactly its dependents")
    if scheduler.state_of("b") is not TaskState.READY:
        violations.append("a woken task must be ready, not running")
    return tuple(violations)
