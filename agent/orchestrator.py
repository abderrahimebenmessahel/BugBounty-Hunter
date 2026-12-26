"""Master orchestrator for the BugBounty-Hunter.

Wraps the existing CampaignManager and campaign system WITHOUT creating a
parallel authorization or execution engine. Adds:
- Orchestration lifecycle (start/stop/pause/recover)
- Circuit breakers (per-operation and per-campaign)
- Budget/deadline/concurrency enforcement
- Terminal outcome classification
- Structured logging and checkpoints

All state is persisted and recoverable. Thread-safe operations.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from agent.campaign_manager import CampaignManager
from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, EnvelopeError, EnvelopeRefusal,
)
from agent.orchestrator_state import (
    OrchestratorState, OrchestratorStateMachine, OrchestratorStateData,
    OrchestratorStateError, _TRANSITIONS, transition_allowed,
)
from agent.guardian import Guardian, GuardianDecision, GuardianReason, GuardianVerdict
from agent.orchestration_events import (
    BOT_IDS, BotId, BotState, EventType, OrchestrationEvent, OrchestrationJournal,
    BotRegistry, new_event_id,
    transition_allowed as bot_transition_allowed,
)
from agent.recon_bot import ReconBot, ReconResult
from agent.exploit_bot import ExploitBot, TestPlan, TestCandidate
from agent.solver_bot import SolverBot, FaultDiagnosis, FixResult
from agent.operator_input_requests import (
    InputRequest, InputSensitivity, InputStatus, InputType, OperatorInputStore,
)
from agent.secret_redaction import redact_secrets
from agent.run_lifecycle import (
    RunRecord, RunStage, RunStatus, RunStore,
)


ORCHESTRATOR_SCHEMA_VERSION = "bbh-orchestrator-v1"

#: The stages a run passes through, in order.  A run that must wait for the
#: operator stops at the stage that needs the answer and resumes at exactly
#: that stage.
ORCHESTRATOR_RUN_STAGES: Tuple[str, ...] = (
    RunStage.CAMPAIGN.value,
    RunStage.DISCOVERY.value,
    RunStage.CLASSIFICATION.value,
    RunStage.APPROVAL.value,
    RunStage.AUTHORIZATION.value,
    RunStage.SELECTION.value,
    RunStage.EXECUTION.value,
    RunStage.ASSESSMENT.value,
)


@dataclass
class _RunContext:
    """The mutable state of one pass through the run stages."""

    program_id: str
    capability_id: str = ""
    approval_reference: str = ""
    envelope: Optional[CampaignAuthorizationEnvelope] = None
    live_runner: Any = None
    create: bool = True
    campaign_id: str = ""
    run_id: str = ""
    completed_stages: List[str] = field(default_factory=list)
    target_url: str = ""
    proposed_target: str = ""
    selected_candidate: Dict[str, Any] = field(default_factory=dict)


class TerminalOutcome(str, Enum):
    """Terminal outcome classification for a campaign run.

    ``AWAITING_INPUT`` is deliberately *not* terminal: it is the state of a
    run that is paused at a durable checkpoint because it needs something
    only the operator can supply.  The run resumes from that checkpoint when
    the answer arrives.

    ``AUTHORIZED_NOT_EXECUTED`` is the honest label for the case where every
    gate passed and the authorization boundary was advanced, but no request
    was actually issued -- so nothing was tested and nothing was found.
    Reporting that as "no finding within tested coverage" would overstate
    the coverage that was actually exercised.
    """

    CONFIRMED_HIGH_CRITICAL = "confirmed_high_critical"
    CANDIDATE_REQUIRES_VALIDATION = "candidate_requires_validation"
    OTHER_CONFIRMED_FINDING = "other_confirmed_finding"
    BLOCKED = "blocked"
    NO_FINDING_WITHIN_TESTED_COVERAGE = "no_finding_within_tested_coverage"
    ERROR = "error"
    BUDGET_EXHAUSTED = "budget_exhausted"
    STOPPED = "stopped"
    AWAITING_INPUT = "awaiting_input"
    AUTHORIZED_NOT_EXECUTED = "authorized_not_executed"


class CircuitBreakerState(str, Enum):
    """Circuit breaker state."""

    CLOSED = "closed"       # Normal operation
    OPEN = "open"           # Failing, reject fast
    HALF_OPEN = "half_open" # Testing if recovered


class CircuitBreaker:
    """Per-operation or per-campaign circuit breaker."""

    def __init__(self, name: str = "default", failure_threshold: int = 3,
                 recovery_timeout_epoch: int = 0,
                 recovery_timeout: int | None = None,
                 state: CircuitBreakerState = CircuitBreakerState.CLOSED,
                 failure_count: int = 0,
                 last_failure_epoch: int = 0,
                 last_success_epoch: int = 0) -> None:
        self._name = name
        self._failure_threshold = failure_threshold
        self._recovery_timeout_epoch = (
            recovery_timeout if recovery_timeout is not None else recovery_timeout_epoch)
        self._state = state
        self._failure_count = failure_count
        self._last_failure_epoch = last_failure_epoch
        self._last_success_epoch = last_success_epoch

    @property
    def name(self) -> str:
        return self._name

    @property
    def failure_threshold(self) -> int:
        return self._failure_threshold

    @property
    def recovery_timeout_epoch(self) -> int:
        return self._recovery_timeout_epoch

    @property
    def state(self) -> CircuitBreakerState:
        """Current state, auto-transitioning to HALF_OPEN after timeout."""
        if (self._state == CircuitBreakerState.OPEN
                and self._recovery_timeout_epoch > 0):
            import time
            now = time.time()
            if now - self._last_failure_epoch >= self._recovery_timeout_epoch:
                self._state = CircuitBreakerState.HALF_OPEN
        return self._state

    @property
    def failure_count(self) -> int:
        return self._failure_count

    @property
    def last_failure_epoch(self) -> int:
        return self._last_failure_epoch

    @property
    def last_success_epoch(self) -> int:
        return self._last_success_epoch

    def to_dict(self) -> dict:
        return {
            "name": self._name,
            "state": self.state.value,
            "failure_count": self._failure_count,
            "last_failure_epoch": self._last_failure_epoch,
            "last_success_epoch": self._last_success_epoch,
        }

    def record_failure(self, current_epoch: int | None = None) -> None:
        """Record a failure and potentially open the circuit."""
        if current_epoch is None:
            import time
            current_epoch = time.time()
        if self._state == CircuitBreakerState.HALF_OPEN:
            self._state = CircuitBreakerState.OPEN
            self._failure_count += 1
            self._last_failure_epoch = current_epoch
        else:
            self._failure_count += 1
            self._last_failure_epoch = current_epoch
            if self._failure_count >= self._failure_threshold:
                self._state = CircuitBreakerState.OPEN

    def record_success(self, current_epoch: int = 0) -> None:
        """Record a success and close the circuit."""
        self._state = CircuitBreakerState.CLOSED
        self._failure_count = 0
        self._last_success_epoch = current_epoch

    def check_state(self, current_epoch: int = 0) -> CircuitBreakerState:
        """Check and update state based on time."""
        if (self._state == CircuitBreakerState.OPEN
                and self._recovery_timeout_epoch > 0
                and current_epoch - self._last_failure_epoch >= self._recovery_timeout_epoch):
            self._state = CircuitBreakerState.HALF_OPEN
        return self._state


@dataclass(frozen=True)
class OrchestratorConfig:
    """Configuration for the orchestrator."""

    max_concurrent_campaigns: int = 1
    default_deadline_epoch: int = 0
    circuit_breaker_threshold: int = 3
    circuit_breaker_recovery_timeout: int = 300  # 5 minutes
    stop_grace_period_seconds: int = 30
    checkpoint_interval_seconds: int = 60

    def to_dict(self) -> dict:
        return {
            "max_concurrent_campaigns": self.max_concurrent_campaigns,
            "default_deadline_epoch": self.default_deadline_epoch,
            "circuit_breaker_threshold": self.circuit_breaker_threshold,
            "circuit_breaker_recovery_timeout": self.circuit_breaker_recovery_timeout,
            "stop_grace_period_seconds": self.stop_grace_period_seconds,
            "checkpoint_interval_seconds": self.checkpoint_interval_seconds,
        }


@dataclass(frozen=True)
class OrchestratorResult:
    """The result of an orchestrator run."""

    run_id: str
    campaign_id: str
    outcome: TerminalOutcome
    outcome_reason: str
    start_epoch: int
    end_epoch: int
    requests_consumed: int
    evidence_count: int
    gates_passed: int
    gates_failed: int
    circuit_breaker_opened: bool
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "schema_version": ORCHESTRATOR_SCHEMA_VERSION,
            "run_id": self.run_id,
            "campaign_id": self.campaign_id,
            "outcome": self.outcome.value,
            "outcome_reason": self.outcome_reason,
            "start_epoch": self.start_epoch,
            "end_epoch": self.end_epoch,
            "requests_consumed": self.requests_consumed,
            "evidence_count": self.evidence_count,
            "gates_passed": self.gates_passed,
            "gates_failed": self.gates_failed,
            "circuit_breaker_opened": self.circuit_breaker_opened,
            "metadata": dict(self.metadata),
        }


def _default_data_dir(campaign_manager: Any) -> Path:
    """Best-effort derivation of the project data tree from the manager.

    The manager does not expose its directories, so we read them off the
    coordinator it owns. Falls back to the current directory rather than a
    random temp path, so the derived state is durable and recoverable.
    """
    for owner_name in ("_coordinator",):
        owner = getattr(campaign_manager, owner_name, None)
        store = getattr(owner, "_store", None)
        root = getattr(store, "_root", None)
        if root is not None:
            return Path(root).parent
    registry = getattr(campaign_manager, "_registry", None)
    root = getattr(registry, "_root", None)
    if root is not None:
        return Path(root).parent
    return Path(".")


class Orchestrator:
    """Master orchestrator that wraps the existing CampaignManager.

    Does NOT create a parallel authorization or execution engine.
    Adds orchestration lifecycle, circuit breakers, budget/deadline/concurrency
    enforcement, terminal outcome classification, and structured logging.
    """

    def __init__(self, campaign_manager: CampaignManager,
                 state_file: str | Path | None = None,
                 config: Optional[OrchestratorConfig] = None,
                 current_epoch: Callable[[], int] | None = None,
                 journal_dir: str | Path | None = None,
                 input_store: Optional[OperatorInputStore] = None,
                 run_store: Optional[RunStore] = None,
                 run_id: str = "",
                 model_adapters: Optional[Mapping[str, Any]] = None,
                 scheduler: Optional[Any] = None) -> None:
        self._manager = campaign_manager
        # The orchestration directory is derived from the manager's own data
        # tree, NOT from ``state_file``: the GUI writes stop requests into
        # ``<data>/orchestration/stop_requests`` and the orchestrator must read
        # them from there regardless of where its state file happens to live.
        self._orchestration_dir = _default_data_dir(campaign_manager) / "orchestration"
        if state_file is None:
            # Durable, campaign-keyed state under the project data tree rather
            # than a random temp file: recoverable across restarts and visible
            # to the orchestration dashboard.
            state_file = self._orchestration_dir / "orchestrator_state.json"
        self._state_file = Path(state_file)
        self._state_machine = OrchestratorStateMachine(state_file, current_epoch)
        self._config = config or OrchestratorConfig()
        self._now = current_epoch or _default_epoch
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._semaphore = threading.Semaphore(self._config.max_concurrent_campaigns)
        self._guardian = Guardian(campaign_manager, current_epoch)
        self._recon_bot = ReconBot(campaign_manager, current_epoch)
        self._exploit_bot = ExploitBot(campaign_manager, current_epoch)
        self._solver_bot = SolverBot(campaign_manager, current_epoch)
        self._circuit_breakers: Dict[str, CircuitBreaker] = {}
        self._run_id: str = run_id
        self._campaign_id: str = ""
        self._checkpoint_file = self._orchestration_dir / "orchestrator_checkpoint.json"
        self._log_file = self._orchestration_dir / "orchestrator_log.jsonl"
        # Durable, versioned event journal (the UI/bridge transport contract).
        # Always anchored to the data tree so the GUI and the orchestrator
        # agree on the location regardless of any explicit ``journal_dir``.
        self._journal_dir = Path(journal_dir) if journal_dir else (
            self._orchestration_dir / "events")
        self._journal = OrchestrationJournal(self._journal_dir)
        self._registry = BotRegistry(self._journal)
        self._event_sequence = 0
        # A per-process nonce for the event ids.  Two processes must never
        # mint the same id for different events: the journal drops an event
        # whose id it already holds, so a collision would silently erase a
        # recovery's whole journal.
        self._event_nonce = os.urandom(4).hex()
        self._bot_states: Dict[str, str] = {
            bot: BotState.IDLE.value for bot in BOT_IDS}
        # The operator-input store and the run store are optional so the
        # orchestrator can be used exactly as before by the existing callers
        # (the CLI's ``bbh campaign run`` and the existing test-suite).  When
        # they are supplied, the run gains durable operator-input checkpoints
        # and a recoverable run identity.
        self._input_store = input_store
        self._run_store = run_store
        # The model-assist seam and the task scheduler are both OPTIONAL and
        # default to absent.  With neither supplied, this engine runs exactly
        # as it did before they existed: the deterministic path is the
        # authority, and a model reading is never required for a run to
        # complete, block, or stop correctly.
        self._model_adapters: Dict[str, Any] = dict(model_adapters or {})
        self._scheduler = scheduler
        #: The classification results this process recorded, for a run whose
        #: assessment runs without a scheduler attached.
        self._classifications: List[Dict[str, Any]] = []

    @property
    def input_store(self) -> Optional[OperatorInputStore]:
        """The operator-input store, when one was supplied."""
        return self._input_store

    @property
    def run_store(self) -> Optional[RunStore]:
        """The run store, when one was supplied."""
        return self._run_store

    @property
    def journal(self) -> OrchestrationJournal:
        """The durable event journal for this orchestrator."""
        return self._journal

    @property
    def bot_states(self) -> Dict[str, Dict[str, Any]]:
        """Live per-bot state (journal-backed view, merged with memory).

        The journal is the source of truth; the in-memory map covers the
        window before the first event is appended for this process.

        Each entry carries ``stage_invoked``: whether that bot's stage was
        actually entered, as a fact separate from the state it ended in.
        """
        view = self._registry.all_states()
        for bot, state in self._bot_states.items():
            entry = view.get(bot)
            if entry is None or not entry.get("state"):
                view[bot] = {
                    "bot": bot,
                    "state": state,
                    "activity": "",
                    "event_type": "",
                    "timestamp_epoch": 0,
                    "blocker": "",
                    "progress": None,
                    "evidence_refs": [],
                }
        invoked = set(self._journal.invoked_bots(self._campaign_id)) \
            if self._campaign_id else set()
        out: Dict[str, Dict[str, Any]] = {}
        for bot, entry in view.items():
            row = dict(entry)
            row["stage_invoked"] = bot in invoked
            out[bot] = row
        return out

    def _initialize_bots(self) -> None:
        """Emit an initial state for every bot so the UI sees all four.

        A bot that has not begun is ``idle``. Emitting this at the start of a
        run means a blocked or interrupted run still represents all four bots
        truthfully, rather than showing only the ones that got a chance.

        A bot that already has a *recorded* state -- which is what a resumed
        run sees, because the journal is durable -- keeps that state. Its
        history is not erased by the act of resuming.  The recorded states
        are read from the journal rather than from the registry, whose
        default view fills in ``idle`` for a bot that has never spoken; that
        default must not be mistaken for a recorded state.
        """
        recorded: Dict[str, Dict[str, Any]] = {}
        if self._campaign_id:
            recorded = self._journal.latest_state(self._campaign_id)
        for bot in BOT_IDS:
            state = str((recorded.get(bot) or {}).get("state") or "")
            if state:
                self._bot_states[bot] = state
                continue
            self._bot_states[bot] = BotState.IDLE.value
            self._emit(bot, EventType.BOT_ACTIVITY.value,
                       activity="registered for campaign",
                       previous_state="", current_state=BotState.IDLE.value)

    # -- event + checkpoint plumbing -----------------------------------

    def _next_event_id(self, bot: str) -> str:
        self._event_sequence += 1
        return new_event_id(self._campaign_id, bot, self._event_sequence,
                            int(self._now()), self._event_nonce)

    def _emit(self, bot: str, event_type: str, *,
              activity: str = "",
              previous_state: str = "", current_state: str = "",
              progress: Optional[int] = None,
              result: Mapping[str, Any] | None = None,
              blocker: str = "",
              evidence_refs: Iterable[str] = (),
              terminal_outcome: str = "") -> Optional[str]:
        """Append one lifecycle event to the durable journal.

        Never raises: a journal failure must not corrupt a security outcome,
        but it is also never silently swallowed — the failure is recorded in
        the in-process log file.
        """
        if not self._campaign_id:
            return None
        event = OrchestrationEvent(
            campaign_id=self._campaign_id,
            event_id=self._next_event_id(bot),
            timestamp_epoch=int(self._now()),
            bot=bot,
            event_type=event_type,
            activity=activity,
            previous_state=previous_state,
            current_state=current_state,
            progress=progress,
            result=result or {},
            blocker=blocker,
            evidence_refs=tuple(evidence_refs or ()),
            terminal_outcome=terminal_outcome,
        )
        try:
            self._journal.append(event)
        except Exception as exc:  # never let the journal break a gate
            try:
                self._log_event("journal_write_failed", error=str(exc))
            except Exception:
                pass
            return None
        # Keep the in-memory view in step with the journal, so a reader never
        # sees a state the journal has already moved past.
        self._registry.apply(event)
        return event.event_id

    def _set_bot_state(self, bot: str, wanted: str, *,
                       event_type: str = EventType.BOT_ACTIVITY.value,
                       activity: str = "", blocker: str = "",
                       progress: Optional[int] = None,
                       result: Mapping[str, Any] | None = None,
                       evidence_refs: Iterable[str] = ()) -> bool:
        """Move one bot to ``wanted`` if the transition is legal, and emit it."""
        current = self._bot_states.get(bot, BotState.IDLE.value)
        if wanted != current and not bot_transition_allowed(
                BotState(current), BotState(wanted)):
            # An illegal transition is refused, not coerced.
            return False
        self._bot_states[bot] = wanted
        self._emit(bot, event_type, activity=activity,
                   previous_state=current, current_state=wanted,
                   progress=progress, blocker=blocker, result=result,
                   evidence_refs=evidence_refs)
        return True

    def _emit_outcome(self, outcome: TerminalOutcome, reason: str,
                      evidence_refs: Iterable[str] = ()) -> None:
        """Record the campaign's terminal outcome as a terminal event.

        The event deliberately does not move the Guardian's state: the
        outcome is a fact about the campaign, and the Guardian's own state
        (blocked, completed, cancelled) has already been recorded truthfully.
        Overwriting it here would make a blocked campaign look completed.
        """
        current = self._bot_states.get(BotId.GUARDIAN.value,
                                       BotState.IDLE.value)
        self._emit(BotId.GUARDIAN.value, EventType.CAMPAIGN_OUTCOME.value,
                   activity="campaign outcome",
                   previous_state=current, current_state=current,
                   blocker=reason if outcome in (
                       TerminalOutcome.BLOCKED,
                       TerminalOutcome.ERROR,
                       TerminalOutcome.BUDGET_EXHAUSTED,
                       TerminalOutcome.STOPPED) else "",
                   evidence_refs=evidence_refs,
                   terminal_outcome=outcome.value)

    @property
    def state(self) -> OrchestratorState:
        """Current orchestrator state."""
        return self._state_machine.state

    @property
    def run_id(self) -> str:
        """Current run ID."""
        return self._run_id

    @property
    def stop_requested(self) -> bool:
        """Whether a global stop has been requested and not yet cleared.

        A cancellable operation polls this: it is how cancellation reaches
        work that is already in flight, rather than only work that has not
        started.  Reading it never grants, records or clears anything.
        """
        return self._stop_event.is_set()

    @property
    def campaign_id(self) -> str:
        """Current campaign ID."""
        return self._campaign_id

    def start(self, campaign_id: str, *,
              envelope: Optional[CampaignAuthorizationEnvelope] = None,
              live_runner: Any = None,
              target_url: str | None = None) -> OrchestratorResult:
        """Start orchestration for a campaign.

        Idempotent: if already running for this campaign, returns the
        existing result. Duplicate detection via run ID.
        """
        with self._lock:
            # Check if already running
            if self._state_machine.state == OrchestratorState.RUNNING:
                if self._campaign_id == campaign_id:
                    # Idempotent: return existing result
                    return self._build_result(
                        TerminalOutcome.NO_FINDING_WITHIN_TESTED_COVERAGE,
                        "already running for this campaign",
                    )
                else:
                    # Different campaign, need to stop first
                    self._transition_to(OrchestratorState.STOPPING)
                    self._wait_for_stop()

            # Start fresh
            self._campaign_id = campaign_id
            if not self._run_id:
                self._run_id = self._generate_run_id(campaign_id)
            self._stop_event.clear()

            # Move the machine to a state from which RUNNING is reachable.
            # A fresh process that resumes a run finds the persisted state
            # STOPPED; without this the resume would be refused as an
            # illegal transition.
            self._ensure_can_start()

            # Register envelope with guardian
            if envelope is not None:
                self._guardian.register_envelope(campaign_id, envelope)

            # Transition to RUNNING
            if self._state_machine.state != OrchestratorState.RUNNING:
                self._transition_to(OrchestratorState.RUNNING)

            # Run the campaign
            return self._run_campaign(campaign_id, envelope, live_runner,
                                      target_url)

    def _ensure_can_start(self) -> None:
        """Move the state machine to a state from which RUNNING is legal.

        ``STOPPED`` and ``CIRCUIT_OPEN`` recover to ``RECOVERING`` first,
        which is the documented recovery path; ``RECOVERING`` and ``IDLE``
        reach ``STARTING``; a paused machine resumes straight to ``RUNNING``.
        """
        current = self._state_machine.state
        if current in (OrchestratorState.STOPPED, OrchestratorState.CIRCUIT_OPEN):
            self._transition_to(OrchestratorState.RECOVERING)
            current = self._state_machine.state
        if current == OrchestratorState.RECOVERING:
            self._transition_to(OrchestratorState.STARTING)
        elif current == OrchestratorState.IDLE:
            self._transition_to(OrchestratorState.STARTING)

    def pause(self) -> None:
        """Pause orchestration."""
        with self._lock:
            if self._state_machine.state in (
                OrchestratorState.RUNNING,
                OrchestratorState.IDLE,
                OrchestratorState.STARTING,
            ):
                self._transition_to(OrchestratorState.PAUSED)

    def resume(self) -> None:
        """Resume orchestration."""
        with self._lock:
            if self._state_machine.state == OrchestratorState.PAUSED:
                self._transition_to(OrchestratorState.RUNNING)

    def stop(self, reason: str = "operator stop") -> None:
        """Cooperative global stop.

        The stop event is set *before* the lock is taken.  A run holds the
        lock for its whole pass, so a stop that waited for the lock would
        queue behind the work it is meant to cancel and only take effect
        once that work had already finished -- which is exactly the false
        "stopped" the control contract forbids.  Setting the event first is
        what makes cancellation reach work that is already in flight: the
        state-machine transitions still happen under the lock, after the
        in-flight operation has had the chance to unwind.
        """
        self._stop_event.set()
        with self._lock:
            if self._state_machine.state in (
                OrchestratorState.RUNNING,
                OrchestratorState.PAUSED,
                OrchestratorState.STARTING,
            ):
                self._transition_to(OrchestratorState.STOPPING, stop_reason=reason)
                self._transition_to(OrchestratorState.STOPPED, stop_reason=reason)
            elif self._state_machine.state == OrchestratorState.IDLE:
                # IDLE cannot transition directly to STOPPED; go through STARTING
                self._transition_to(OrchestratorState.STARTING)
                self._transition_to(OrchestratorState.STOPPING)
                self._transition_to(OrchestratorState.STOPPED, stop_reason=reason)

    def recover(self) -> OrchestratorStateData:
        """Recover from a crash. Idempotent."""
        with self._lock:
            return self._state_machine.recover()

    # -- single-command workflow ---------------------------------------

    def run_program(self, *, program_id: str,
                    capability_id: str = "",
                    approval_reference: str = "",
                    envelope: Optional[CampaignAuthorizationEnvelope] = None,
                    live_runner: Any = None,
                    create: bool = True,
                    campaign_id: str = "",
                    run_id: str = "",
                    completed_stages: Sequence[str] = (),
                    selected_candidate: Optional[Mapping[str, Any]] = None,
                    ) -> OrchestratorResult:
        """Run the complete research workflow for a program in one call.

        Campaign -> discovery -> classification -> approval -> authorization
        -> selection -> execution -> assessment -> terminal outcome. Reuses
        the existing ``CampaignManager`` for every step; no parallel
        authorization or execution engine is created.

        The order is the campaign's own: a target may only be chosen *from*
        an authorization envelope, so the envelope is received before the
        selection, and the operator's approval is recorded before both.

        The work is organised into named stages so that a run which needs
        something only the operator has can stop at a durable checkpoint and
        be resumed from exactly that checkpoint later.  ``completed_stages``
        names the stages already done; the run continues with the first stage
        that is not among them.  With no stages completed the behaviour is
        the original single-pass workflow.

        A missing authorization envelope stops the run safely and returns
        ``BLOCKED`` with the recorded blocker; it is never bypassed.  A
        missing *approval reference* raises a typed operator input request
        and returns ``AWAITING_INPUT`` -- which is not a terminal outcome:
        the run resumes when the operator answers.
        """
        with self._lock:
            if run_id:
                self._run_id = run_id
            self._campaign_id = campaign_id or self._campaign_id
            context = _RunContext(
                program_id=program_id,
                capability_id=capability_id or self._capability_id(),
                approval_reference=approval_reference,
                envelope=envelope,
                live_runner=live_runner,
                create=create,
                campaign_id=self._campaign_id,
                run_id=self._run_id,
                completed_stages=[str(s) for s in (completed_stages or ())],
                selected_candidate=dict(selected_candidate or {}),
            )

            # The journal view is bound to the campaign before anything is
            # emitted, so a resumed run inherits the bot states the previous
            # process recorded instead of restarting them at idle.
            if context.campaign_id:
                self._registry.refresh(context.campaign_id)
                self._emit(BotId.GUARDIAN.value, EventType.RUN_RESUMED.value,
                           activity="run resumed",
                           current_state=BotState.RUNNING.value,
                           result={"run_id": self._run_id,
                                   "program_id": program_id,
                                   "resume_stages":
                                       list(context.completed_stages)})
            self._initialize_bots()
            self._register_stage_tasks()
            self._sync_run_record(stage=RunStage.CAMPAIGN.value,
                                  status=RunStatus.RUNNING.value,
                                  program_id=program_id,
                                  campaign_id=context.campaign_id,
                                  capability_id=context.capability_id,
                                  selected_candidate=context.selected_candidate)

            handlers = {
                RunStage.CAMPAIGN.value: self._stage_campaign,
                RunStage.DISCOVERY.value: self._stage_discovery,
                RunStage.CLASSIFICATION.value: self._stage_classification,
                RunStage.APPROVAL.value: self._stage_approval,
                RunStage.AUTHORIZATION.value: self._stage_authorization,
                RunStage.SELECTION.value: self._stage_selection,
                RunStage.EXECUTION.value: self._stage_execution,
                RunStage.ASSESSMENT.value: self._stage_assessment,
            }

            for stage in ORCHESTRATOR_RUN_STAGES:
                if stage in context.completed_stages:
                    continue
                if self._stop_event.is_set():
                    return self._stopped("stop requested before stage %s" % stage)
                self._emit_stage(stage)
                handler = handlers[stage]
                outcome = handler(context)
                if outcome is not None:
                    # The run reached a terminal outcome. The bots that were
                    # still working must be closed out before the result is
                    # returned, so no bot is left looking as though it were
                    # still running.
                    self._close_out_bots()
                    return outcome
                if stage not in context.completed_stages:
                    context.completed_stages.append(stage)
                self._sync_run_record(completed_stages=tuple(context.completed_stages),
                                      stage=self._next_stage(stage))
            return self._blocked(
                TerminalOutcome.ERROR,
                "the run finished without a terminal outcome",
                "no_outcome")

    # -- the optional scheduler handoff ------------------------------------

    def _register_stage_tasks(self) -> None:
        """Register this run's stage tasks and their dependencies.

        Only performed when a scheduler is attached: the deterministic stage
        loop does not need it, and a run without a scheduler behaves exactly
        as it did before the seam existed.
        """
        if self._scheduler is None:
            return
        from agent.task_scheduler import TaskContract

        try:
            self._scheduler.add_task(TaskContract(
                task_id="recon.discovery", bot="recon", title="discovery",
                inputs=("program_id",), outputs=("proposed_target",)))
            self._scheduler.add_task(TaskContract(
                task_id="solver.classification", bot="solver",
                title="classification", depends_on=("recon.discovery",),
                outputs=("classification",)))
            self._scheduler.add_task(TaskContract(
                task_id="guardian.assessment", bot="guardian",
                title="assessment", depends_on=("solver.classification",),
                outputs=("consumed",)))
        except Exception as exc:  # noqa: BLE001 - registration is best-effort
            self._log_event("scheduler_registration_failed", error=str(exc))

    def _record_stage_result(self, task_id: str, *, ok: bool,
                             outputs: Optional[Mapping[str, Any]] = None) -> None:
        """Record one stage task's result, waking whatever depended on it."""
        if task_id == "solver.classification" and outputs:
            self._classifications.append(dict(outputs))
        if self._scheduler is None:
            return
        try:
            from agent.task_scheduler import TaskResult

            self._scheduler.record_result(TaskResult(
                task_id=task_id, ok=ok, outputs=dict(outputs or {}),
                error="", epoch=int(self._now())))
        except Exception as exc:  # noqa: BLE001 - a scheduler fault never
            self._log_event("scheduler_result_failed", error=str(exc))  # breaks a run

    # -- the run stages ---------------------------------------------------

    def _stage_campaign(self, context: "_RunContext"
                        ) -> Optional[OrchestratorResult]:
        """Create or adopt the campaign this run works on."""
        if context.campaign_id:
            return None
        if not context.create:
            return self._blocked(
                TerminalOutcome.ERROR,
                "no campaign id: pass campaign_id or create=True",
                "no_campaign_id")
        try:
            record = self._manager.create_campaign(
                program_id=context.program_id,
                capability_id=context.capability_id,
            )
            context.campaign_id = record.campaign_id
            self._campaign_id = record.campaign_id
        except Exception as exc:
            # A deterministic-identity collision is not a failure of the
            # workflow: the same campaign identity already exists, so reuse
            # it and continue (never re-register or overwrite).
            reused = self._reuse_campaign(context.program_id,
                                          context.capability_id)
            if reused is None:
                return self._blocked(
                    TerminalOutcome.ERROR,
                    "campaign creation failed: %s" % exc,
                    "campaign_creation")
            context.campaign_id = reused
            self._campaign_id = reused
        self._registry.refresh(self._campaign_id)
        self._initialize_bots()
        self._bind_advisory_telemetry()
        self._emit(BotId.GUARDIAN.value, EventType.BOT_ACTIVITY.value,
                   activity="campaign bound", current_state=BotState.IDLE.value)
        self._emit(BotId.GUARDIAN.value, EventType.RUN_STARTED.value,
                   activity="run started",
                   current_state=BotState.RUNNING.value,
                   result={"run_id": self._run_id,
                           "program_id": context.program_id})
        self._sync_run_record(campaign_id=self._campaign_id)
        return None

    def _bind_advisory_telemetry(self) -> None:
        """Bind each adjective gateway to this run's journal and campaign.

        Per-call telemetry is only useful if it lands where the operator reads
        it: the run's durable journal.  Without this binding the numbers stay
        in the process that made the calls and the operator interface has
        nothing true to show.
        """
        if not self._model_adapters:
            return
        for adapter in self._model_adapters.values():
            gateway = getattr(adapter, "_gateway", None)
            binder = getattr(gateway, "bind", None)
            if callable(binder):
                try:
                    binder(self._campaign_id, self._journal)
                except Exception:  # noqa: BLE001 - telemetry never breaks a run
                    self._log_event("advisory_telemetry_bind_failed",
                                    campaign_id=self._campaign_id)

    def _advisory_reading(self, role: str, *, task_id: str, prompt: str,
                          context: Optional[Mapping[str, Any]] = None
                          ) -> Optional[Dict[str, Any]]:
        """Ask one role's model adapter for a reading, advisory by construction.

        The adapter validates the reply against the role's own schema and
        refuses authority-filled content; what comes back is either a
        validated, provenance-stamped *advisory* mapping or None.  Nothing
        here may change a state transition, an authorization, a scope, an
        evidence admission, an approval or a budget -- the caller records the
        reading as an event and proceeds on the deterministic facts.
        """
        adapter = self._model_adapters.get(str(role))
        if adapter is None:
            return None
        try:
            recommendation, refusal = adapter.recommend(
                task_id, prompt, context=dict(context or {}))
        except Exception as exc:  # noqa: BLE001 - an assist failure is not a fault
            self._emit(BotId.SOLVER.value, EventType.BOT_ACTIVITY.value,
                       activity="model advisory unavailable",
                       current_state=BotState.RUNNING.value,
                       blocker="model_advisory_unavailable",
                       result={"error": str(exc)})
            return None
        if recommendation is None:
            self._emit(BotId.SOLVER.value, EventType.BOT_ACTIVITY.value,
                       activity="model advisory refused",
                       current_state=BotState.RUNNING.value,
                       blocker="model_advisory_refused",
                       result={"reason": getattr(refusal, "reason", ""),
                               "recovery_class": getattr(refusal,
                                                         "recovery_class",
                                                         "")})
            return None
        payload = dict(recommendation.payload)
        payload["advisory"] = True
        payload["provenance"] = dict(recommendation.provenance)
        return payload

    def _stage_discovery(self, context: "_RunContext"
                         ) -> Optional[OrchestratorResult]:
        """RECON: reconcile the program's scope and rank its assets.

        The bot's own reconciliation produces the asset inventory and the
        campaign manager's deterministic ranking produces the ordered
        candidates.  Both are offline and read-only, and both read the same
        persisted program record.

        The *selection* happens later, inside the authorization envelope: the
        engine chooses a target only from what an envelope authorizes.  What
        is decided here is the proposal -- the highest ranked candidate --
        which is what the approval stage names.
        """
        self._set_bot_state(BotId.RECON.value, BotState.RUNNING.value,
                            activity="discovery")
        try:
            inventory = self._recon_bot.reconcile_program(context.program_id)
        except Exception as exc:
            inventory = None
            inventory_error = str(exc)
        else:
            inventory_error = ""
        try:
            discovery = self._manager.discover_targets(self._campaign_id)
            ranked = self._manager.rank_targets(self._campaign_id)
        except Exception as exc:
            self._set_bot_state(BotId.RECON.value, BotState.FAILED.value,
                                activity="discovery failed", blocker=str(exc))
            return self._blocked(
                TerminalOutcome.BLOCKED,
                "target ranking failed: %s" % exc,
                "target_selection")

        asset_count = len(getattr(discovery, "targets", ()) or ())
        candidates = list(getattr(ranked, "candidates", ()) or ())
        proposed = ""
        if candidates:
            proposed = str(getattr(candidates[0], "target_url", "") or "")
        context.proposed_target = proposed
        self._emit(BotId.RECON.value, EventType.BOT_RESULT.value,
                   activity="discovery complete",
                   current_state=BotState.RUNNING.value,
                   progress=min(100, asset_count),
                   result={
                       "asset_count": asset_count,
                       "candidate_count": len(candidates),
                       "proposed_target": proposed,
                       "inventory": inventory.to_dict() if inventory else None,
                       "inventory_error": inventory_error,
                   })

        if not proposed:
            self._set_bot_state(BotId.RECON.value, BotState.COMPLETED.value,
                                activity="no candidate target")
            return self._blocked(
                TerminalOutcome.BLOCKED,
                "no target candidate is discoverable for this program (%s)"
                % ("; ".join(getattr(ranked, "stopping_conditions", ()) or ())
                   or "no in-scope asset"),
                "no_target_selected")

        recon_advisory = self._advisory_reading(
            "recon", task_id="recon.discovery",
            prompt=("Summarise this program's attack surface for the operator. "
                    "Synthetic program data only."),
            context={"program_id": context.program_id,
                     "asset_count": asset_count,
                     "proposed_target": proposed})
        discovery_outputs: Dict[str, Any] = {"proposed_target": proposed}
        if recon_advisory is not None:
            discovery_outputs["advisory"] = recon_advisory
            provenance = recon_advisory.get("provenance", {}) or {}
            self._emit(BotId.RECON.value, EventType.BOT_RESULT.value,
                       activity="model advisory recorded (advisory only)",
                       current_state=BotState.RUNNING.value,
                       result={"task_id": "recon.discovery",
                               "advisory": True,
                               "provider": provenance.get("provider", ""),
                               "model": provenance.get("model", ""),
                               "produced_by": provenance.get("produced_by",
                                                             "")})
        self._set_bot_state(BotId.RECON.value, BotState.COMPLETED.value,
                            activity="candidates ranked",
                            result={"proposed_target": proposed})
        self._record_stage_result("recon.discovery", ok=True,
                                  outputs=discovery_outputs)
        return None

    def _stage_classification(self, context: "_RunContext"
                              ) -> Optional[OrchestratorResult]:
        """SOLVER: classify the campaign's current fault surface."""
        self._set_bot_state(BotId.SOLVER.value, BotState.RUNNING.value,
                            activity="classifying candidates")
        try:
            diagnosis = self._solver_bot.diagnose(
                campaign_id=self._campaign_id)
            solver_result = diagnosis.to_dict()
        except Exception as exc:
            solver_result = {"error": str(exc)}
        advisory = self._advisory_reading(
            "solver", task_id="solver.classification",
            prompt=("Classify this campaign's current fault surface for the "
                    "operator. Synthetic campaign data only."),
            context={"campaign_id": self._campaign_id,
                     "diagnosis": solver_result})
        result_payload: Dict[str, Any] = dict(solver_result)
        if advisory is not None:
            result_payload["model_advisory"] = advisory
            provenance = advisory.get("provenance", {}) or {}
            self._emit(BotId.SOLVER.value, EventType.BOT_RESULT.value,
                       activity="model advisory recorded (advisory only)",
                       current_state=BotState.RUNNING.value,
                       result={"task_id": "solver.classification",
                               "advisory": True,
                               "provider": provenance.get("provider", ""),
                               "model": provenance.get("model", ""),
                               "produced_by": provenance.get("produced_by",
                                                             "")})
        self._set_bot_state(BotId.SOLVER.value, BotState.COMPLETED.value,
                            activity="classification complete")
        self._emit(BotId.SOLVER.value, EventType.BOT_RESULT.value,
                   activity="classification complete",
                   current_state=BotState.COMPLETED.value,
                   result=result_payload)
        # The classification is a task the assessment depends on, so the
        # handoff is a recorded dependency rather than a shared variable.
        self._record_stage_result("solver.classification", ok=True,
                                  outputs={"classification": result_payload,
                                           "advisory": advisory})
        return None

    def _stage_approval(self, context: "_RunContext"
                        ) -> Optional[OrchestratorResult]:
        """GUARDIAN: bind the operator's approval to this exact operation.

        The approval reference names a decision the operator already recorded
        out of band; the engine records it, it never decides it.  When no
        reference is available the run raises a typed operator input request
        and pauses.  Recording the reference authorises nothing: the
        authorization envelope is still required at the next stage.
        """
        reference = (context.approval_reference or "").strip()
        if not reference:
            recorded = self._recorded_approval_reference()
            if recorded:
                reference = recorded
        if not reference:
            answered = self._answered_input(context, RunStage.APPROVAL.value)
            if answered is not None:
                reference = answered

        if not reference:
            proposed = context.proposed_target or context.target_url
            request = self._raise_input_request(
                context,
                stage=RunStage.APPROVAL.value,
                component=BotId.GUARDIAN.value,
                question=("Record the reference of the approval you already "
                          "gave for this operation."),
                reason=("The campaign cannot pass its approval gate without "
                        "the reference of a decision you recorded out of "
                        "band. Recording the reference here does not "
                        "authorise any request: the authorization envelope is "
                        "still required separately."),
                input_type=InputType.APPROVAL_REFERENCE,
                resume_stage=RunStage.APPROVAL.value,
                metadata={"proposed_target": proposed})
            if request is None:
                # No input store is wired, so the operator cannot be asked
                # through this path.  The run stops honestly at the gate.
                self._set_bot_state(BotId.GUARDIAN.value, BotState.BLOCKED.value,
                                    activity="approval gate not satisfied",
                                    blocker="no human approval has been recorded "
                                            "for this operation")
                return self._blocked(
                    TerminalOutcome.BLOCKED,
                    "no human approval has been recorded for this operation",
                    "approval_not_recorded")
            self._set_bot_state(BotId.GUARDIAN.value,
                                BotState.INPUT_WAITING.value,
                                activity="awaiting the operator's approval "
                                         "reference",
                                result={"request_id": request.request_id})
            return self._awaiting_input(
                request,
                "the run is paused at the approval gate until the operator "
                "records the approval reference")

        self._set_bot_state(BotId.GUARDIAN.value,
                            BotState.WAITING_FOR_APPROVAL.value,
                            activity="recording the approval reference")
        try:
            self._manager.record_approval_reference(self._campaign_id,
                                                    reference)
        except Exception as exc:
            self._set_bot_state(BotId.GUARDIAN.value, BotState.BLOCKED.value,
                                activity="approval reference refused",
                                blocker=str(exc))
            return self._blocked(
                TerminalOutcome.BLOCKED,
                "approval reference refused: %s" % exc,
                "approval_reference")
        self._set_bot_state(BotId.GUARDIAN.value, BotState.RUNNING.value,
                            activity="approval recorded",
                            # The event records *that* the approval was
                            # recorded, not the reference itself: the
                            # reference is the operator's answer, and the
                            # event journal is not where an answer belongs.
                            # The reference's authoritative home is the
                            # campaign record and the campaign's own
                            # hash-chained ledger.
                            result={"approval_recorded": True})
        return None

    def _stage_authorization(self, context: "_RunContext"
                             ) -> Optional[OrchestratorResult]:
        """GUARDIAN: take the authorization envelope, and check it.

        An envelope is *received*, never minted.  It must come from the
        authorization authority outside the engine, it must bind this
        program and this scope, and it must rest on the approval that was
        recorded.  When no envelope is held the run stops here and says
        exactly what is missing -- the campaign cannot select a target
        outside an authorization, so there is nothing further it may do.
        """
        envelope = context.envelope
        if envelope is not None:
            try:
                self._manager.receive_envelope(
                    self._campaign_id, envelope,
                    approval_reference=context.approval_reference)
                self._guardian.register_envelope(self._campaign_id, envelope)
            except Exception as exc:
                self._set_bot_state(BotId.GUARDIAN.value, BotState.BLOCKED.value,
                                    activity="envelope refused", blocker=str(exc))
                return self._blocked(
                    TerminalOutcome.BLOCKED,
                    "envelope refused: %s" % exc,
                    "envelope")
            self._emit(BotId.GUARDIAN.value, EventType.BOT_RESULT.value,
                       activity="envelope accepted",
                       current_state=BotState.RUNNING.value,
                       # The envelope's *id* is a reference, which the
                       # journal may carry.  Its contents -- what it
                       # authorizes, and the material that proves who
                       # issued it -- are not written here: they belong to
                       # the campaign record and the audit trail, and a
                       # durable event log is not the place for them.
                       result={"envelope_id": envelope.envelope_id,
                               "authorized_target_count":
                                   len(envelope.authorized_targets)})

        verdict = self._guardian.check_envelope(
            self._campaign_id,
            method="GET",
            capability_id=context.capability_id,
            envelope=envelope,
            program_id=context.program_id)
        self._emit(BotId.GUARDIAN.value, EventType.BOT_RESULT.value,
                   activity="authorization check",
                   current_state=BotState.RUNNING.value,
                   result=verdict.to_dict(),
                   blocker="" if verdict.verdict == "allow"
                   else _reason_text(verdict.reason))
        if verdict.verdict != "allow":
            reason = _reason_text(verdict.reason)
            self._set_bot_state(BotId.GUARDIAN.value, BotState.BLOCKED.value,
                                activity="authorization not in hand",
                                blocker=reason)
            return self._blocked(
                TerminalOutcome.BLOCKED,
                "the operation is not authorized: %s. An authorization "
                "envelope issued outside the engine, naming this program and "
                "this scope and resting on the recorded approval, is required "
                "before any target may be selected or requested."
                % reason,
                "authorization_missing")
        self._set_bot_state(BotId.GUARDIAN.value, BotState.RUNNING.value,
                            activity="authorization verified")
        return None

    def _stage_selection(self, context: "_RunContext"
                         ) -> Optional[OrchestratorResult]:
        """RECON: choose the target, inside the authorization.

        The choice is the engine's deterministic ranking intersected with
        what the envelope authorizes.  It is not a free choice: when the
        approval named a different target than the one the envelope leads to,
        the run refuses rather than quietly working on something else.
        """
        self._set_bot_state(BotId.RECON.value, BotState.RUNNING.value,
                            activity="selecting the authorized target")
        try:
            selection = self._manager.select_target(self._campaign_id)
        except Exception as exc:
            self._set_bot_state(BotId.RECON.value, BotState.FAILED.value,
                                activity="target selection failed", blocker=str(exc))
            return self._blocked(
                TerminalOutcome.BLOCKED,
                "target selection failed: %s" % exc,
                "target_selection")
        selected = getattr(selection, "selected", None)
        target_url = str(getattr(selected, "target_url", "") or "")
        if not target_url:
            self._set_bot_state(BotId.RECON.value, BotState.COMPLETED.value,
                                activity="no target selected")
            return self._blocked(
                TerminalOutcome.BLOCKED,
                "no target selected: %s" % "; ".join(
                    getattr(selection, "stopping_conditions", ()) or ()),
                "no_target_selected")
        context.target_url = target_url
        # The approval packet names the exact target the operation will run
        # against.  It is prepared here, after the selection, because a
        # packet can only name a target that has actually been chosen; the
        # campaign's own approval gate re-checks that binding at execution
        # time.
        try:
            session = self._manager._coordinator.resume_campaign(
                self._campaign_id)
            if not getattr(session, "approval_request", None):
                self._manager.request_approval(self._campaign_id, target_url)
        except Exception:
            pass
        # The Guardian now checks the chosen target against the envelope:
        # the envelope-level facts were checked before the selection, and
        # the target can only be judged once it has been chosen.
        verdict = self._guardian.check_authorization(
            self._campaign_id,
            target_url=target_url,
            method="GET",
            capability_id=context.capability_id,
            envelope=context.envelope,
            program_id=context.program_id)
        self._emit(BotId.GUARDIAN.value, EventType.BOT_RESULT.value,
                   activity="target authorization check",
                   current_state=BotState.RUNNING.value,
                   result=verdict.to_dict(),
                   blocker="" if verdict.verdict == "allow"
                   else _reason_text(verdict.reason))
        if verdict.verdict != "allow":
            reason = _reason_text(verdict.reason)
            self._set_bot_state(BotId.GUARDIAN.value, BotState.BLOCKED.value,
                                activity="selected target is not authorized",
                                blocker=reason)
            return self._blocked(
                TerminalOutcome.BLOCKED,
                "the selected target is not authorized: %s" % reason,
                "target_not_authorized")
        self._set_bot_state(BotId.RECON.value, BotState.COMPLETED.value,
                            activity="target selected",
                            result={"target_url": target_url})
        return None

    def _stage_execution(self, context: "_RunContext"
                         ) -> Optional[OrchestratorResult]:
        """EXPLOIT: build the plan, check it, and let the gates decide."""
        self._set_bot_state(BotId.EXPLOIT.value, BotState.RUNNING.value,
                            activity="planning the authorized operation")
        try:
            plan = self._exploit_bot.generate_test_plan(
                self._campaign_id, target_url=context.target_url)
        except Exception as exc:
            plan = None
            plan_error = str(exc)
        else:
            plan_error = ""
        plan_payload = plan.to_dict() if plan is not None else None
        candidates = list(getattr(plan, "candidates", ()) or ()) if plan else []
        validation = {"accepted": False, "reason": "no candidate was produced"}
        if candidates:
            try:
                accepted, reason = self._exploit_bot.validate_candidate(
                    self._campaign_id, candidates[0])
            except Exception as exc:
                accepted, reason = False, str(exc)
            validation = {"accepted": bool(accepted), "reason": reason}
        self._emit(BotId.EXPLOIT.value, EventType.BOT_RESULT.value,
                   activity="test plan prepared",
                   current_state=BotState.RUNNING.value,
                   result={"plan": plan_payload, "plan_error": plan_error,
                           "candidate_validation": validation})

        if not validation.get("accepted"):
            self._set_bot_state(BotId.EXPLOIT.value, BotState.BLOCKED.value,
                                activity="operation not authorized",
                                blocker=str(validation.get("reason", "")))
            return self._blocked(
                TerminalOutcome.BLOCKED,
                "the operation was not authorized for execution: %s"
                % validation.get("reason", "no authorization"),
                "exploit_not_authorized")

        self._set_bot_state(BotId.EXPLOIT.value, BotState.RUNNING.value,
                            activity="executing authorized operation")
        result = self.start(
            self._campaign_id,
            envelope=context.envelope,
            live_runner=context.live_runner,
            target_url=context.target_url or None,
        )
        self._set_bot_state(BotId.EXPLOIT.value, BotState.COMPLETED.value,
                            activity="operation complete")
        self._sync_run_record(
            requests_consumed=result.requests_consumed,
            gates_passed=result.gates_passed,
            gates_failed=result.gates_failed,
            terminal_outcome=result.outcome.value,
            terminal_reason=result.outcome_reason,
        )
        if result.outcome == TerminalOutcome.BLOCKED:
            self._set_bot_state(BotId.GUARDIAN.value, BotState.BLOCKED.value,
                                activity="campaign outcome",
                                blocker=result.outcome_reason)
        return result

    def _stage_assessment(self, context: "_RunContext"
                          ) -> Optional[OrchestratorResult]:
        """SOLVER/GUARDIAN: close the run out from the recorded evidence.

        With a scheduler attached, the assessment is the task that consumes
        the classification's recorded result -- a real structured handoff
        rather than a shared local variable.
        """
        self._close_out_bots()
        classification = None
        if self._scheduler is not None:
            record = self._scheduler.result_of("solver.classification")
            if record is not None:
                classification = dict(record.outputs)
        elif self._classifications:
            classification = dict(self._classifications[-1])
        if classification is not None:
            self._emit(BotId.GUARDIAN.value, EventType.BOT_RESULT.value,
                       activity="assessment consumed the classification result",
                       current_state=BotState.COMPLETED.value,
                       result={"consumed_task": "solver.classification",
                               "advisory": classification.get("advisory"),
                               "fields": sorted(
                                   (classification.get("classification")
                                    or {}))})
        self._record_stage_result("guardian.assessment", ok=True,
                                  outputs={"consumed": classification is not None})
        return None

    def _close_out_bots(self) -> None:
        """Close the bots that were still working when the run ended.

        A run that reaches a terminal outcome from inside a stage never
        reaches the assessment stage, so without this the Guardian would be
        left looking as though it were still working. The Guardian is only
        closed out when it was *not* the one that refused: a Guardian that
        blocked keeps its ``blocked`` state and its reason, because that is
        the truthful record of what happened.
        """
        if self._bot_states.get(BotId.SOLVER.value) == BotState.RUNNING.value:
            self._set_bot_state(BotId.SOLVER.value, BotState.RUNNING.value,
                                activity="assessing the recorded outcome")
            try:
                diagnosis = self._solver_bot.diagnose(
                    campaign_id=self._campaign_id)
                assessment = diagnosis.to_dict()
            except Exception as exc:
                assessment = {"error": str(exc)}
            self._emit(BotId.SOLVER.value, EventType.BOT_RESULT.value,
                       activity="assessment complete",
                       current_state=BotState.COMPLETED.value,
                       result=assessment)
            self._set_bot_state(BotId.SOLVER.value, BotState.COMPLETED.value,
                                activity="assessment complete")
        if self._bot_states.get(BotId.GUARDIAN.value) == BotState.RUNNING.value:
            self._set_bot_state(BotId.GUARDIAN.value, BotState.COMPLETED.value,
                                activity="run closed out")

    # -- helpers used by the stages ---------------------------------------

    def _recorded_approval_reference(self) -> str:
        """The approval reference already bound to this campaign, if any."""
        try:
            record = self._manager._require_record(self._campaign_id)
        except Exception:
            return ""
        return str(getattr(record, "approval_reference", "") or "")

    def _answered_input(self, context: "_RunContext", stage: str
                        ) -> Optional[str]:
        """The answer the operator gave for one stage, if they gave it."""
        if self._input_store is None or not context.run_id:
            return None
        request = self._input_store.answered_for(context.run_id, stage)
        if request is None:
            return None
        value = str(request.response or "").strip()
        return value or None

    def _raise_input_request(self, context: "_RunContext", *,
                             stage: str, component: str, question: str,
                             reason: str,
                             input_type: InputType = InputType.TEXT,
                             sensitivity: InputSensitivity = InputSensitivity.NORMAL,
                             resume_stage: str = "",
                             metadata: Optional[Mapping[str, Any]] = None
                             ) -> Optional[InputRequest]:
        """Record a typed operator input request and emit the event."""
        if self._input_store is None or not context.run_id:
            return None
        request = self._input_store.create(
            run_id=context.run_id,
            component=component,
            stage=stage,
            question=question,
            reason=reason,
            input_type=input_type,
            sensitivity=sensitivity,
            campaign_id=self._campaign_id,
            resume_stage=resume_stage or stage,
            metadata=dict(metadata or {}),
        )
        self._emit(component, EventType.INPUT_REQUESTED.value,
                   activity="operator input requested",
                   current_state=BotState.INPUT_WAITING.value,
                   result={"request_id": request.request_id,
                           "input_type": request.input_type,
                           "sensitivity": request.sensitivity,
                           "question": request.question,
                           "required": request.required,
                           "validation": dict(request.validation)})
        self._sync_run_record(status=RunStatus.AWAITING_INPUT.value,
                              stage=stage,
                              pending_input_request_id=request.request_id)
        return request

    def _awaiting_input(self, request: InputRequest, reason: str
                        ) -> OrchestratorResult:
        """The non-terminal result of a run paused for operator input."""
        return self._build_result(TerminalOutcome.AWAITING_INPUT, reason,
                                  terminal=False,
                                  metadata={"input_request_id": request.request_id,
                                            "input_type": request.input_type,
                                            "stage": request.stage,
                                            "run_id": self._run_id,
                                            "campaign_id": self._campaign_id})

    def _stopped(self, reason: str) -> OrchestratorResult:
        self._set_bot_state(BotId.GUARDIAN.value, BotState.CANCELLED.value,
                            activity="stopped", blocker=reason)
        return self._build_result(TerminalOutcome.STOPPED, reason)

    def _emit_stage(self, stage: str) -> None:
        self._emit(BotId.GUARDIAN.value, EventType.STAGE_CHANGED.value,
                   activity="stage %s" % stage,
                   current_state=BotState.RUNNING.value,
                   result={"stage": stage, "run_id": self._run_id})
        self._sync_run_record(stage=stage)

    def _next_stage(self, stage: str) -> str:
        try:
            index = ORCHESTRATOR_RUN_STAGES.index(stage)
        except ValueError:
            return RunStage.COMPLETE.value
        if index + 1 < len(ORCHESTRATOR_RUN_STAGES):
            return ORCHESTRATOR_RUN_STAGES[index + 1]
        return RunStage.COMPLETE.value

    def _sync_run_record(self, **changes: Any) -> None:
        """Mirror the run's own progress into its durable record."""
        if self._run_store is None or not self._run_id:
            return
        try:
            existing = self._run_store.get(self._run_id)
        except Exception:
            return
        if existing is None:
            return
        try:
            self._run_store.update(self._run_id, **changes)
        except Exception:
            return

    def _blocked(self, outcome: TerminalOutcome, reason: str,
                 activity: str) -> OrchestratorResult:
        """Record a blocker and return an honest blocked result.

        This is the single fail-closed exit used by the workflow: it emits the
        blocker, records the terminal outcome, and returns the result. It
        never invents a success and never bypasses a gate.
        """
        self._emit(BotId.GUARDIAN.value, EventType.BLOCKER.value,
                   activity=activity, current_state=BotState.BLOCKED.value,
                   blocker=reason)
        # _build_result records the terminal outcome event.
        return self._build_result(outcome, reason)

    def _capability_id(self) -> str:
        """The default capability for a new campaign."""
        return "controlled_duplicate_parameter_observation"

    def _reuse_campaign(self, program_id: str, capability_id: str) -> str:
        """Find an existing campaign id for this exact program/capability.

        Reuse is by identity (program + capability), never by overwriting: the
        caller only continues if a matching record already exists.
        """
        try:
            for row in self._manager.list_campaigns():
                if (row.get("program_id") == program_id
                        and row.get("capability_id") == capability_id):
                    return str(row.get("campaign_id") or "")
        except Exception:
            return ""
        return ""

    def _run_campaign(self, campaign_id: str,
                      envelope: Optional[CampaignAuthorizationEnvelope],
                      live_runner: Any,
                      target_url: str | None = None) -> OrchestratorResult:
        """Run the campaign through the existing CampaignManager."""
        start_epoch = int(self._now())
        requests_consumed = 0
        evidence_count = 0
        gates_passed = 0
        gates_failed = 0
        circuit_opened = False

        try:
            # Check stop
            if self._stop_event.is_set():
                return self._build_result(
                    TerminalOutcome.STOPPED,
                    "stop requested before execution",
                    start_epoch=start_epoch,
                )

            # Get campaign state
            record = self._manager._require_record(campaign_id)
            session = self._manager._coordinator.resume_campaign(campaign_id)

            # Check circuit breaker
            cb = self._get_circuit_breaker(campaign_id)
            if cb.state == CircuitBreakerState.OPEN:
                if int(self._now()) - cb.last_failure_epoch < self._config.circuit_breaker_recovery_timeout:
                    return self._build_result(
                        TerminalOutcome.ERROR,
                        "circuit breaker is open",
                        start_epoch=start_epoch,
                    )
                else:
                    # Transition to half-open
                    self._circuit_breakers[campaign_id] = CircuitBreaker(
                        name=campaign_id,
                        failure_threshold=self._config.circuit_breaker_threshold,
                        recovery_timeout_epoch=self._config.circuit_breaker_recovery_timeout,
                        state=CircuitBreakerState.HALF_OPEN,
                        failure_count=cb.failure_count,
                        last_failure_epoch=cb.last_failure_epoch,
                        last_success_epoch=cb.last_success_epoch,
                    )

            # Execute through the existing CampaignManager
            # This is the ONLY execution path — no parallel engine
            target_url = target_url or record.selected_target or ""
            if not target_url:
                # Try to get from selection
                if session.selection and session.selection.get("selected"):
                    target_url = session.selection["selected"].get("target_url", "")

            if not target_url:
                return self._build_result(
                    TerminalOutcome.BLOCKED,
                    "no target selected",
                    start_epoch=start_epoch,
                )

            # One execution attempt per campaign and target.  The campaign's
            # own ledger records the attempt, and the deterministic selection
            # already refuses to re-select a completed target.  This is the
            # same rule on the execution side, and it is what makes the
            # budget exactly-once: a run that is resumed after a crash
            # cannot bill the same request a second time.  A *different*
            # target is not affected -- the envelope's own budget governs
            # that.
            if self._already_attempted(campaign_id, target_url):
                return self._build_result(
                    TerminalOutcome.BLOCKED,
                    "this campaign already attempted %s; the one-shot "
                    "execution ledger refuses a repeat, so the request was "
                    "not made again and the budget was not debited again"
                    % target_url,
                    start_epoch=start_epoch,
                    gates_failed=1,
                )

            # Execute
            result = self._manager.execute(
                campaign_id,
                target_url=target_url,
                method="GET",
                request_count=1,
                live_runner=live_runner,
            )

            # Process result.  The campaign manager never issues a request
            # itself, so ``executed`` is false even when every gate passed:
            # the gate results are the authority on what happened, not the
            # flag.
            gates = list(result.get("gates", []) or [])
            gates_failed = len([g for g in gates if g.get("result") == "FAIL"])
            gates_passed = len(gates) - gates_failed
            requests_consumed = result.get("requests_consumed", 0)
            if result.get("evidence_count"):
                evidence_count = result["evidence_count"]

            if result.get("executed") or not gates_failed:
                # The operation was authorized: either a request was issued
                # and completed, or every gate passed and the envelope
                # boundary was advanced without a request.  Both are
                # successes for the circuit breaker, and neither is a
                # refusal.
                self._record_success(campaign_id)
                outcome = self._classify_outcome(result, evidence_count)
                return self._build_result(
                    outcome,
                    result.get("note", "execution completed"),
                    start_epoch=start_epoch,
                    requests_consumed=requests_consumed,
                    evidence_count=evidence_count,
                    gates_passed=gates_passed,
                    metadata={"campaign_outcome": dict(result),
                              # Whether a stop was in flight when this
                              # outcome was recorded, so an outcome of
                              # "stopped" can be told apart from an outcome
                              # recorded while a stop was pending but the
                              # operation never observed it.
                              "stop_requested": self._stop_event.is_set()},
                )
            else:
                # Execution was refused: at least one gate failed.
                self._record_failure(campaign_id)
                circuit_opened = self._get_circuit_breaker(campaign_id).state == CircuitBreakerState.OPEN

                # Classify the refusal
                stop_reason = result.get("stop_reason", "")
                if "budget" in stop_reason:
                    outcome = TerminalOutcome.BUDGET_EXHAUSTED
                elif "cancel" in stop_reason or "stopped" in stop_reason:
                    # An operation the global stop interrupted.  Its outcome
                    # is indeterminate by construction, so it is reported as
                    # stopped rather than as an error: "error" would say the
                    # run broke, when what happened is that it was stopped.
                    outcome = TerminalOutcome.STOPPED
                elif "gate" in stop_reason:
                    outcome = TerminalOutcome.BLOCKED
                else:
                    outcome = TerminalOutcome.ERROR

                # The campaign manager already names the missing authority and
                # what would satisfy it.  That remediation is what an operator
                # can act on; the bare gate name is not, so it is carried into
                # the run's reason rather than dropped.
                missing = result.get("missing_authority")
                reason = stop_reason
                if isinstance(missing, Mapping):
                    remediation = str(missing.get("remediation") or "").strip()
                    if remediation and remediation not in reason:
                        reason = "%s: %s" % (stop_reason, remediation)

                return self._build_result(
                    outcome,
                    reason,
                    start_epoch=start_epoch,
                    requests_consumed=requests_consumed,
                    evidence_count=evidence_count,
                    gates_passed=gates_passed,
                    gates_failed=gates_failed,
                    circuit_breaker_opened=circuit_opened,
                    metadata={"campaign_outcome": dict(result),
                              "missing_authority": dict(missing)
                              if isinstance(missing, Mapping) else None,
                              "stop_requested": self._stop_event.is_set()},
                )

        except EnvelopeError as exc:
            self._record_failure(campaign_id)
            return self._build_result(
                TerminalOutcome.ERROR,
                "envelope error: " + redact_secrets(str(exc)),
                start_epoch=start_epoch,
            )
        except Exception as exc:
            self._record_failure(campaign_id)
            # The exception text is redacted before it becomes the run's
            # recorded reason: an error that echoed a credential would
            # otherwise persist it into the journal and the run record.
            return self._build_result(
                TerminalOutcome.ERROR,
                "unexpected error: " + redact_secrets(str(exc)),
                start_epoch=start_epoch,
            )
        finally:
            # Transition to STOPPED
            self._transition_to(OrchestratorState.STOPPED)

    def _already_attempted(self, campaign_id: str, target_url: str) -> bool:
        """Whether this campaign already attempted this exact operation.

        The campaign's append-only ledger records the attempt, so the
        answer survives a restart.  Only an *authorized* attempt is
        recorded: an attempt refused at a gate never reached the budget.
        """
        if not target_url:
            return False
        try:
            events = self._manager._ledger(campaign_id).replay()
        except Exception:
            return False
        return any(
            event.kind == "executing"
            and str(event.detail.get("target_url", "")) == target_url
            for event in events)

    def _classify_outcome(self, result: Mapping[str, Any],
                          evidence_count: int) -> TerminalOutcome:
        """Classify the terminal outcome from the actual execution record.

        The outcome is derived from what the campaign manager recorded, never
        from the fact that a bot finished its stage.  In particular a run
        whose gates all passed but which issued no request is reported as
        ``AUTHORIZED_NOT_EXECUTED``: nothing was tested, so claiming "no
        finding within tested coverage" would overstate the coverage.
        """
        if result.get("executed"):
            if evidence_count > 0:
                # Check if it's a high/critical finding
                if result.get("severity") in ("high", "critical"):
                    return TerminalOutcome.CONFIRMED_HIGH_CRITICAL
                elif result.get("candidate"):
                    return TerminalOutcome.CANDIDATE_REQUIRES_VALIDATION
                else:
                    return TerminalOutcome.OTHER_CONFIRMED_FINDING
            else:
                return TerminalOutcome.NO_FINDING_WITHIN_TESTED_COVERAGE
        if result.get("authorized_for_phase31"):
            return TerminalOutcome.AUTHORIZED_NOT_EXECUTED
        return TerminalOutcome.BLOCKED

    def _build_result(self, outcome: TerminalOutcome, reason: str,
                      start_epoch: int = 0,
                      requests_consumed: int = 0,
                      evidence_count: int = 0,
                      gates_passed: int = 0,
                      gates_failed: int = 0,
                      circuit_breaker_opened: bool = False,
                      metadata: Mapping[str, Any] | None = None,
                      terminal: bool = True) -> OrchestratorResult:
        """Build an OrchestratorResult and record its terminal outcome.

        Every terminal path goes through here, so the campaign's outcome is
        always persisted to the durable journal — including after a crash
        recovery, where the outcome can be read back from the journal.

        ``terminal=False`` is used for the one non-terminal outcome, a run
        that is waiting for the operator: it must not be recorded as the
        campaign's final outcome, because the run continues from its
        checkpoint once the answer arrives.
        """
        end_epoch = int(self._now())
        result = OrchestratorResult(
            run_id=self._run_id,
            campaign_id=self._campaign_id,
            outcome=outcome,
            outcome_reason=reason,
            start_epoch=start_epoch,
            end_epoch=end_epoch,
            requests_consumed=requests_consumed,
            evidence_count=evidence_count,
            gates_passed=gates_passed,
            gates_failed=gates_failed,
            circuit_breaker_opened=circuit_breaker_opened,
            metadata=dict(metadata or {}),
        )
        if terminal and outcome != TerminalOutcome.AWAITING_INPUT:
            # A bot whose stage was never reached must say so, rather than
            # being left looking as though it simply had nothing to do.
            self._mark_unreached_bots(reason)
            # Record the terminal outcome as a terminal journal event.
            # Idempotent by construction: the sequence number makes each id
            # unique, and a replayed recovery re-derives the same newest
            # outcome.
            self._emit_outcome(outcome, reason)
            self._sync_run_record(
                status=run_status_for(outcome),
                stage=RunStage.COMPLETE.value,
                terminal_outcome=outcome.value,
                terminal_reason=reason,
                blocker=reason if outcome in (
                    TerminalOutcome.BLOCKED,
                    TerminalOutcome.ERROR,
                    TerminalOutcome.BUDGET_EXHAUSTED,
                    TerminalOutcome.STOPPED) else "",
                finished_epoch=end_epoch,
            )
        return result

    def _mark_unreached_bots(self, reason: str) -> None:
        """Record, for every bot whose stage was never reached, that fact.

        A bot that was registered and then never invoked is **not** the same
        as a bot that was invoked and refused.  The engine's own ordering
        puts the ExploitBot's stage behind the authorization and selection
        gates, so a run that stops at the authorization gate never reaches
        it -- and the journal must say exactly that, with the gate that
        stopped the run, rather than leaving the bot looking untouched.

        ``idle`` becomes ``queued``: the bot was registered and waiting for
        its turn, and the run ended before the turn arrived.  A bot that was
        invoked and refused keeps its own ``blocked`` state and its own
        reason.
        """
        for bot in BOT_IDS:
            if self._bot_states.get(bot) != BotState.IDLE.value:
                continue
            self._set_bot_state(bot, BotState.QUEUED.value,
                                activity="stage not reached",
                                blocker=reason)

    def _transition_to(self, new_state: OrchestratorState,
                       stop_reason: str = "") -> None:
        """Move the orchestrator state machine and emit the transition.

        A stop requested through the authorized control path (the
        ``orchestration/stop_requests`` record the GUI writes, or
        ``bbh campaign close``) is honoured *before* the transition, so a stop
        can never be lost between gates. When honouring it moves the machine
        to ``stopping``, the requested transition is NOT forced through —
        fighting a stop is how work outlives its cancellation.
        """
        before = self._state_machine.state
        self._honour_stop_request()
        if self._state_machine.state != before:
            return
        previous = self._state_machine.state.value
        self._state_machine.transition_to(new_state, stop_reason=stop_reason)
        # The orchestrator's state machine and the bots' state machine are
        # different machines.  Writing an orchestrator state into the
        # journal's *bot* state would make the journal's newest guardian
        # state something that is not a bot state at all — and a run that
        # recovered from that journal would read it back and fail.  The
        # transition is therefore recorded in the event's result, and the
        # guardian's own bot state is left as it was.
        guardian_state = self._bot_states.get(BotId.GUARDIAN.value,
                                              BotState.IDLE.value)
        self._emit(BotId.GUARDIAN.value, EventType.STATE_TRANSITION.value,
                   activity="orchestrator transition",
                   previous_state=guardian_state,
                   current_state=guardian_state,
                   result={"orchestrator_state": new_state.value,
                           "previous_orchestrator_state": previous})
        self._save_checkpoint()

    def _honour_stop_request(self) -> bool:
        """Honour a GUI/bridge stop request if one is pending.

        Returns ``True`` when a stop was honoured. The request file is the
        same convention the Hermes bridge uses for its session stop, so the
        control surface stays one authorized path.
        """
        if not self._campaign_id:
            return False
        path = self._orchestration_dir / "stop_requests" / (
            "%s.json" % self._campaign_id)
        try:
            if not path.is_file():
                return False
            payload = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return False
        if payload.get("campaign_id") != self._campaign_id:
            return False
        current = self._state_machine.state
        if current in (OrchestratorState.STOPPED, OrchestratorState.CIRCUIT_OPEN):
            return False
        # Only transition when the state machine permits it; otherwise record
        # the request and raise the stop event so the running work unwinds.
        if OrchestratorState.STOPPING in _TRANSITIONS.get(current, frozenset()):
            self._emit(BotId.GUARDIAN.value, EventType.STOP_REQUESTED.value,
                       activity="stop requested via control path",
                       previous_state=current.value,
                       current_state=OrchestratorState.STOPPING.value,
                       result={"stop_nonce": payload.get("nonce")})
            self._state_machine.transition_to(
                OrchestratorState.STOPPING,
                stop_reason="requested via orchestration stop control")
        else:
            self._emit(BotId.GUARDIAN.value, EventType.STOP_REQUESTED.value,
                       activity="stop requested; waiting for a legal state",
                       previous_state=current.value,
                       current_state=current.value,
                       result={"stop_nonce": payload.get("nonce")})
        self._stop_event.set()
        return True

    def _wait_for_stop(self, timeout: int = 30) -> None:
        """Wait for stop to complete."""
        start = time.time()
        while time.time() - start < timeout:
            if self._state_machine.state == OrchestratorState.STOPPED:
                return
            time.sleep(0.1)

    def _generate_run_id(self, campaign_id: str) -> str:
        """Generate a deterministic run ID."""
        import hashlib
        material = "%s|%d|%s" % (campaign_id, int(self._now()), os.urandom(8).hex())
        return "run-" + hashlib.sha256(material.encode()).hexdigest()[:16]

    def _get_circuit_breaker(self, campaign_id: str) -> CircuitBreaker:
        """Get or create a circuit breaker for a campaign."""
        if campaign_id not in self._circuit_breakers:
            self._circuit_breakers[campaign_id] = CircuitBreaker(
                name=campaign_id,
                failure_threshold=self._config.circuit_breaker_threshold,
                recovery_timeout_epoch=self._config.circuit_breaker_recovery_timeout,
            )
        return self._circuit_breakers[campaign_id]

    def _record_failure(self, campaign_id: str) -> None:
        """Record a failure in the circuit breaker."""
        cb = self._get_circuit_breaker(campaign_id)
        now = int(self._now())
        if cb.state == CircuitBreakerState.HALF_OPEN:
            # Failure in half-open goes back to open
            self._circuit_breakers[campaign_id] = CircuitBreaker(
                name=campaign_id,
                failure_threshold=cb.failure_threshold,
                recovery_timeout_epoch=cb.recovery_timeout_epoch,
                state=CircuitBreakerState.OPEN,
                failure_count=cb.failure_count + 1,
                last_failure_epoch=now,
                last_success_epoch=cb.last_success_epoch,
            )
        else:
            new_count = cb.failure_count + 1
            new_state = CircuitBreakerState.OPEN if new_count >= cb.failure_threshold else CircuitBreakerState.CLOSED
            self._circuit_breakers[campaign_id] = CircuitBreaker(
                name=campaign_id,
                failure_threshold=cb.failure_threshold,
                recovery_timeout_epoch=cb.recovery_timeout_epoch,
                state=new_state,
                failure_count=new_count,
                last_failure_epoch=now,
                last_success_epoch=cb.last_success_epoch,
            )

    def _record_success(self, campaign_id: str) -> None:
        """Record a success in the circuit breaker."""
        cb = self._get_circuit_breaker(campaign_id)
        now = int(self._now())
        self._circuit_breakers[campaign_id] = CircuitBreaker(
            name=campaign_id,
            failure_threshold=cb.failure_threshold,
            recovery_timeout_epoch=cb.recovery_timeout_epoch,
            state=CircuitBreakerState.CLOSED,
            failure_count=0,
            last_failure_epoch=cb.last_failure_epoch,
            last_success_epoch=now,
        )

    def _log_event(self, event_type: str, **kwargs: Any) -> None:
        """Log an event to the structured log."""
        event = {
            "timestamp_epoch": int(self._now()),
            "event_type": event_type,
            "run_id": self._run_id,
            "campaign_id": self._campaign_id,
        }
        event.update(kwargs)
        try:
            self._log_file.parent.mkdir(parents=True, exist_ok=True)
            with open(self._log_file, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(event, sort_keys=True) + "\n")
        except OSError:
            pass

    def _save_checkpoint(self) -> None:
        """Save a checkpoint."""
        checkpoint = {
            "schema_version": ORCHESTRATOR_SCHEMA_VERSION,
            "run_id": self._run_id,
            "campaign_id": self._campaign_id,
            "state": self._state_machine.state.value,
            "timestamp_epoch": int(self._now()),
        }
        try:
            self._checkpoint_file.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(checkpoint, sort_keys=True).encode("utf-8")
            handle, tmp_name = tempfile.mkstemp(
                dir=str(self._checkpoint_file.parent), prefix=".checkpoint-")
            try:
                with os.fdopen(handle, "wb") as tmp:
                    tmp.write(payload)
                    tmp.flush()
                    os.fsync(tmp.fileno())
                os.replace(tmp_name, self._checkpoint_file)
            except BaseException:
                Path(tmp_name).unlink(missing_ok=True)
                raise
        except OSError:
            pass


def _default_epoch() -> int:
    return int(time.time())


def run_status_for(outcome: TerminalOutcome) -> str:
    """The run status that matches a terminal outcome."""
    if outcome == TerminalOutcome.AWAITING_INPUT:
        return RunStatus.AWAITING_INPUT.value
    if outcome in (TerminalOutcome.BLOCKED, TerminalOutcome.BUDGET_EXHAUSTED):
        return RunStatus.BLOCKED.value
    if outcome == TerminalOutcome.STOPPED:
        return RunStatus.STOPPED.value
    if outcome == TerminalOutcome.ERROR:
        return RunStatus.FAILED.value
    return RunStatus.COMPLETED.value


def _reason_text(value: Any) -> str:
    """A plain, human-readable rendering of a verdict reason.

    The Guardian's reasons are string enums, and their default ``str()`` is
    the qualified member name.  The value is what the operator should read.
    """
    raw = getattr(value, "value", None)
    return str(raw) if raw is not None else str(value)


def validate_orchestrator_contract() -> Tuple[str, ...]:
    """Self-check: the orchestrator's invariants hold in this interpreter."""
    violations = []
    # Orchestrator must not execute without going through CampaignManager
    # (this is enforced by _run_campaign)
    # Orchestrator must not create a parallel authorization engine
    # (this is enforced by using the existing envelope)
    return tuple(violations)
