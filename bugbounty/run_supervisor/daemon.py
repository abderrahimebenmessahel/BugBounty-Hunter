"""The run supervisor daemon.

One daemon per operator GUI.  It owns the run, and it is the only process
that calls the orchestrator on the GUI's behalf -- the same call the CLI
makes.

Each pass of the loop does three things, in order:

1. **Start** a run for every start request waiting on disk.  The candidate
   program is selected here, by the supervisor, from the stored program
   records -- so the selection has the whole run history in front of it and
   can prefer a program that is not already blocked.  The GUI never picks
   the program; it asks for a run and the supervisor decides.
2. **Resume** a run that was paused for operator input once its answer has
   been recorded.  The run resumes from the stage it paused at, with the
   work it had already done intact.
3. **Recover** a run that a crash left in flight, so a restart continues the
   same run instead of starting a new one.

The daemon performs no network I/O.  Everything it does is local to the
data tree.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

if __package__ in (None, ""):  # pragma: no cover - direct invocation
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agent.orchestrator import TerminalOutcome
from agent.orchestration_events import (
    BotId, BotState, EventType, OrchestrationEvent, OrchestrationJournal,
    journal_dir_for, new_event_id,
)
from agent.run_lifecycle import (
    RunRecord, RunStage, RunStatus, RunStore, new_run_id,
)
from agent.run_service import (
    DEFAULT_CAPABILITY, build_manager, build_orchestrator,
    run_program_workflow, select_run_candidate,
)
from bugbounty.run_supervisor import state as supervisor_state
from bugbounty.run_supervisor.state import StartRequest

#: How often the loop runs.
POLL_SECONDS = 0.5

#: How many scheduler iterations one supervisor tick may spend on a
#: campaign before yielding.  The campaign is durable, so the next tick
#: continues exactly where this one stopped: the GUI and the other
#: services stay responsive, and the research is bounded per cycle.
CAMPAIGN_TICK_ITERATIONS = 8

#: The program package the daemon is run as.
PACKAGE = "bugbounty.run_supervisor.daemon"


def _pid_alive_ok(pid: int) -> bool:
    """Is this process id still alive?  Delegates to the scheduler's
    Windows-correct implementation."""
    from agent.campaign_scheduler import _pid_alive
    return _pid_alive(pid)


def _program_record(data_dir: str, program_id: str
                     ) -> Optional[Dict[str, Any]]:
    """One persisted program record, or None when it cannot be read."""
    path = Path(data_dir) / "programs" / ("%s.json" % program_id)
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return dict(payload) if isinstance(payload, dict) else None


def _log(data_dir: str, message: str) -> None:
    path = supervisor_state.daemon_log_file(data_dir)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"),
                                       message))
    except OSError:
        pass


def _bounded(value: Any, limit: int = 200) -> str:
    """A bounded rendering of a failure message, so a log line stays a line."""
    text = str(value or "")
    return text if len(text) <= limit else text[:limit] + "…"


def _parent_alive(pid: int) -> bool:
    """Whether the process that launched the supervisor is still running.

    On Windows a child's parent id does not change when the parent dies, so
    the liveness is checked through the process handle instead.
    """
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes
        process_query_limited_information = 0x1000
        still_active = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(
            process_query_limited_information, False, int(pid))
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == still_active
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


class RunSupervisor:
    """The supervisor's state machine over the data tree."""

    def __init__(self, data_dir: str | os.PathLike,
                 exit_with_parent: bool = False,
                 credential_store_dir: str | os.PathLike | None = None) -> None:
        self._data_dir = str(data_dir)
        # Optional dependency injection for offline fixtures.  Production
        # leaves this unset, so the operator's own secure store is used.
        self._credential_store_dir = credential_store_dir
        root = Path(self._data_dir) / "orchestration"
        self._run_store = RunStore(root / "runs")
        self._manager = build_manager(self._data_dir)
        self._runs_completed = 0
        self._stop = False
        self._exit_with_parent = exit_with_parent
        # Retries already spent, per run id.  Bounded by the recovery
        # policy; this counter exists so the policy budget is a budget.
        self._retry_attempts: Dict[str, int] = {}
        # Repairs already applied, per run id.  Bounded by the self-repair
        # workflow's own budget, so a repair loop is not a repair loop.
        self._repair_attempts: Dict[str, int] = {}

    # -- helpers ---------------------------------------------------------

    @property
    def data_dir(self) -> str:
        return self._data_dir

    def stop(self) -> None:
        self._stop = True

    def _orchestrator(self, run_id: str):
        """Build the engine, plus the optional advisory model seam.

        The seam is attached only when the operator enabled it in
        configuration (``extra.model_advisory.enabled``, off by default) AND
        every configured credential is present; otherwise the run is exactly
        the deterministic one it always was.  A model reading can never be
        required for a run to complete.
        """
        from agent.task_scheduler import TaskScheduler

        return build_orchestrator(
            self._manager, data_dir=self._data_dir, run_id=run_id,
            model_adapters=self._advisory_adapters(),
            scheduler=TaskScheduler(campaign_id=run_id, run_id=run_id,
                                    journal=None))

    def _advisory_adapters(self) -> Dict[str, Any]:
        """The advisory role adapters, or nothing when not enabled.

        Two independent conditions: the operator must have enabled the seam,
        and every role it names must have its credential available.  A
        missing credential means no adapter -- never a fallback to another
        role's key or to the existing NVIDIA credential.
        """
        try:
            from bugbounty.cli.utils import load_settings
            from agent.bot_model_adapters import (
                GATEWAY_MODEL_BOTS, build_bot_adapter, default_routing,
            )
            from agent.model_gateway import build_default_gateway

            settings = load_settings()
            config = (settings.extra or {}).get("model_advisory") or {}
            if not config.get("enabled"):
                return {}
            roles = [str(role) for role in (config.get("roles") or [])]
            roles = [role for role in roles if role in GATEWAY_MODEL_BOTS]
            if not roles:
                return {}
            gateway = build_default_gateway()
            routing = default_routing()
            adapters: Dict[str, Any] = {}
            for role in roles:
                entry = routing.get(role)
                if entry is None or not gateway.credential_state(
                        entry.provider).get("key_present"):
                    continue
                adapters[role] = build_bot_adapter(role, gateway,
                                                   routing=entry)
            return adapters
        except Exception as exc:  # noqa: BLE001 - advisory absence never
            _log(self._data_dir,                     # breaks a run
                 "advisory model seam not attached: %s" % exc)
            return {}

    def _active_run(self) -> Optional[RunRecord]:
        return self._run_store.active()

    # -- the loop --------------------------------------------------------

    def _decide_recovery(self, record: RunRecord, exc: Exception) -> Any:
        """Ask the bounded recovery policy what may be done about a failure.

        The policy decides; it never executes.  Authorization, scope, approval
        and envelope failures are never retried, so this cannot be used to
        re-attempt something the gates already refused.
        """
        from agent.recovery_policy import decide_recovery
        from agent.secret_redaction import redact_secrets

        # The reason is redacted here too: the decision's basis is journalled
        # verbatim, so a credential in the reason would persist into the
        # event stream even when the daemon log was redacted.
        return decide_recovery(
            terminal_outcome="error",
            reason=redact_secrets(str(exc)),
            attempts_already_made=self._retry_count(record.run_id))

    def _retry_count(self, run_id: str) -> int:
        """How many retries this run has already spent.

        Read from the durable record first: a retry bound that resets on
        restart is not a bound.  The in-memory value is only a cache for the
        record this pass is holding.
        """
        try:
            existing = self._run_store.get(run_id)
        except Exception:
            existing = None
        durable = int(existing.retry_attempts) if existing is not None else 0
        self._retry_attempts[run_id] = max(
            int(self._retry_attempts.get(run_id, 0)), durable)
        return self._retry_attempts[run_id]

    def _repair_count(self, run_id: str) -> int:
        """Repairs this run has already spent, durable first."""
        try:
            existing = self._run_store.get(run_id)
        except Exception:
            existing = None
        durable = int(existing.repair_attempts) if existing is not None else 0
        self._repair_attempts[run_id] = max(
            int(self._repair_attempts.get(run_id, 0)), durable)
        return self._repair_attempts[run_id]

    def _attempt_repair(self, record: RunRecord, exc: Exception,
                        decision: Any) -> Any:
        """Run the bounded self-repair workflow for a failed run.

        The workflow decides nothing about authorization: it applies only the
        two campaign-state repairs the existing solver bot performs, verifies
        the result, and returns the outcome for the caller to act on.  A
        failure inside the workflow itself is reported, never raised: a repair
        path that crashes the run it is repairing is not a repair.
        """
        # The durable record is the truth: the orchestrator binds the
        # campaign onto the run record while this pass runs, so the record
        # this method was handed may predate the binding.  A repair that
        # could not see the campaign would decline a repairable fault.
        try:
            fresh = self._run_store.get(record.run_id)
        except Exception:
            fresh = None
        if fresh is not None:
            record = fresh
        if not record.campaign_id:
            return None
        from agent.self_repair import attempt_run_repair
        from agent.secret_redaction import redact_secrets
        from agent.solver_bot import SolverBot

        # Redacted here as well as at the call site: the repair workflow
        # carries the failure text into the diagnosis, the journalled event
        # and the run record, so an exception that echoed a credential must
        # not reach any of them through this path either.
        failure = redact_secrets(str(exc))
        try:
            repair = attempt_run_repair(
                campaign_id=record.campaign_id,
                failure_reason=failure,
                solver_bot=SolverBot(self._manager),
                campaign_manager=self._manager,
                decision=decision,
                journal=OrchestrationJournal(journal_dir_for(self._data_dir)),
                attempts_already_made=self._retry_count(record.run_id),
                repair_attempts_already_made=self._repair_attempts.get(
                    record.run_id, 0))
        except Exception as repair_exc:  # noqa: BLE001 - never raise from here
            _log(self._data_dir, "run %s repair attempt raised: %s"
                 % (record.run_id, repair_exc))
            return None
        if repair.applied:
            # The budget counts repairs that were applied: an escalation that
            # never reached the repair is not a repair attempt.  Persisted
            # for the same reason the retry budget is.
            spent = self._repair_count(record.run_id) + 1
            self._repair_attempts[record.run_id] = spent
            try:
                self._run_store.update(record.run_id,
                                       repair_attempts=spent)
            except Exception:  # pragma: no cover - store hygiene
                _log(self._data_dir, "run %s repair counter not persisted"
                     % record.run_id)
        self._record_repair(record, repair)
        return repair

    def _record_repair(self, record: RunRecord, repair: Any) -> None:
        """Persist the repair outcome where an operator can read it.

        The run's history carries the original failure and the repair
        evidence side by side; the terminal outcome is untouched here.
        """
        _log(self._data_dir, "run %s self-repair %s: %s (%s)"
             % (record.run_id, "verified" if repair.verified else "rejected",
                repair.repair_type, repair.reason))
        try:
            existing = self._run_store.get(record.run_id)
            if existing is None:
                return
            entry = {
                "event": "self_repair",
                "repair_type": repair.repair_type,
                "applied": repair.applied,
                "verified": repair.verified,
                "reason": repair.reason,
                "verification_detail": repair.verification_detail,
                "authority_unchanged": repair.authority_unchanged,
                "requires_operator": repair.requires_operator,
                "resume_recommended": repair.resume_recommended,
                "epoch": int(time.time()),
            }
            self._run_store.update(record.run_id,
                                   history=tuple(existing.history) + (entry,))
        except Exception:
            pass

    def _escalate(self, record: RunRecord, exc: Exception, decision: Any,
                  repair: Any) -> None:
        """Escalate a failure the policy will not retry and no repair fixed.

        The run finishes as an error, the operator's decision request is
        recorded so the inbox says exactly what is needed, and the original
        failure is preserved rather than replaced by a summary.
        """
        prompt = str(getattr(decision, "operator_request_prompt", "") or "")
        from agent.secret_redaction import redact_secrets

        detail = ("the run raised an unexpected error: %s"
                  % redact_secrets(str(exc)))
        if repair is not None:
            detail += ("; the repair workflow %s: %s"
                       % ("verified nothing to resume"
                          if not repair.resume_recommended else "declined",
                          repair.reason))
        if not prompt and repair is not None:
            prompt = str(getattr(repair, "operator_prompt", "") or "")
        if prompt:
            detail += "; what is needed: %s" % prompt
            self._raise_operator_request(record, prompt,
                                         redact_secrets(str(exc)))
        _log(self._data_dir, "run %s escalated: %s" % (record.run_id, detail))
        # The escalation belongs in the durable record too: the console's
        # recovery section reads the run's history, so an escalation that
        # lived only in the journal would be invisible where an operator
        # looks for it.
        try:
            existing = self._run_store.get(record.run_id)
            if existing is not None:
                self._run_store.update(
                    record.run_id,
                    history=tuple(existing.history) + ({
                        "event": "escalation",
                        "reason": redact_secrets(str(exc)),
                        "repair_type": str(getattr(repair, "repair_type", "")),
                        "repair_verified": bool(getattr(repair, "verified",
                                                       False)),
                        "operator_request_category": str(
                            getattr(decision,
                                    "operator_request_category", "")),
                        "recovery_class": str(
                            getattr(decision, "recovery_class", "")),
                        "epoch": int(time.time()),
                    },))
        except Exception:  # a history failure must not lose the escalation
            _log(self._data_dir, "run %s escalation not recorded in history"
                 % record.run_id)
        self._finish(record, TerminalOutcome.ERROR, detail)

    def _raise_operator_request(self, record: RunRecord, prompt: str,
                                failure: str) -> None:
        """Record the operator decision the escalation needs, durably.

        The request is typed and correlated to this run, so it appears in the
        operator inbox with the run and stage it belongs to.  It supplies no
        authority: it asks for the decision, it never grants one.
        """
        if not record.run_id:
            return
        try:
            from agent.operator_input_requests import (
                InputType, OperatorInputStore,
            )

            store = OperatorInputStore(Path(self._data_dir) / "orchestration"
                                       / "input_requests")
            request = store.create(
                run_id=record.run_id,
                component="guardian",
                stage="recovery",
                question=prompt,
                reason=("the run failed and neither a bounded retry nor a "
                        "repair could continue it; the original failure is "
                        "preserved in the run's history"),
                # An escalation is an unresolvable blocker, not a
                # clarification: the inbox groups it accordingly so the
                # operator sees the category that says why it is asked for.
                input_type=InputType.UNRESOLVABLE,
                campaign_id=record.campaign_id,
                metadata={"failure": _bounded(failure)})
            self._run_store.update(record.run_id,
                                   pending_input_request_id=request.request_id)
        except Exception as exc:  # noqa: BLE001 - an unrecorded request is
            _log(self._data_dir,                   # logged, never fatal
                 "run %s operator request not recorded: %s"
                 % (record.run_id, exc))

    def _record_recovery_decision(self, record: RunRecord, decision: Any,
                                  reason: str) -> None:
        """Persist the decision where an operator can read it.

        The run's terminal outcome is unchanged by this: a recovery decision
        is a research finding about the runtime, never an authorization.
        """
        campaign_id = record.campaign_id or record.run_id
        try:
            journal = OrchestrationJournal(journal_dir_for(self._data_dir))
            # The journal's event id is per-process unique, so a recovery that
            # restarts never silently drops or collides this record.
            prior = len(journal.read_all(campaign_id))
            journal.append(OrchestrationEvent(
                campaign_id=campaign_id,
                event_id=new_event_id(campaign_id, BotId.GUARDIAN.value,
                                      prior + 1, int(time.time()),
                                      nonce="recovery-%d" % os.getpid()),
                timestamp_epoch=int(time.time()),
                bot=BotId.GUARDIAN.value,
                event_type=EventType.BOT_RESULT.value,
                activity="recovery decision: " + decision.recovery_class.value,
                current_state=BotState.COMPLETED.value,
                result=decision.to_dict(),
                evidence_refs=tuple(decision.basis),
            ))
        except Exception as exc:  # noqa: BLE001 - journal hygiene must never
            _log(self._data_dir,                     # stop the run
                 "run %s recovery decision not journalled: %s"
                 % (record.run_id, exc))
        _log(self._data_dir, "run %s recovery decision: %s (%s)"
             % (record.run_id, decision.recovery_class.value, decision.action.value))

    def run_once(self) -> None:
        """One pass: honour a stop, start, resume, recover."""
        self._honour_stop_request()
        self._resume_answered_runs()
        self._recover_interrupted_runs()
        self._start_requested_runs()
        self._start_launched_campaigns()
        self._renew_campaign_leases()
        self._reconcile_verification_requests()
        self._advance_verification_requests()
        self._resume_launched_campaigns()

    def run_forever(self) -> None:
        parent_pid = os.getppid() if self._exit_with_parent else 0
        while not self._stop:
            if parent_pid and not _parent_alive(parent_pid):
                # The process that launched the supervisor is gone. A daemon
                # that outlives its launcher would keep polling and writing
                # heartbeats for a GUI that no longer exists, so it stops.
                _log(self._data_dir,
                     "the launching process %d is gone; the supervisor exits"
                     % parent_pid)
                return
            try:
                # The heartbeat is written *before* the work, so the GUI sees
                # the supervisor as online from the moment the process is up
                # and never reports a live supervisor as offline merely
                # because the first pass has not finished yet.
                self._write_heartbeat()
                self.run_once()
            except Exception as exc:  # never let one bad pass kill the loop
                _log(self._data_dir, "pass failed: %s" % exc)
                _log(self._data_dir, traceback.format_exc())
            time.sleep(POLL_SECONDS)

    def _write_heartbeat(self) -> None:
        """Publish the supervisor's liveness and its current run."""
        try:
            active = self._active_run()
            supervisor_state.write_supervisor_status(
                self._data_dir,
                status="running",
                current_run_id=active.run_id if active else "",
                active=active is not None,
                runs_completed=self._runs_completed,
                campaigns=self._campaigns_summary(),
            )
        except Exception:
            pass

    # -- starting --------------------------------------------------------

    def _start_requested_runs(self) -> None:
        # A run is taken at a time: the orchestrator's state machine is a
        # single file, and the campaign manager is bound to one data tree.
        # A request that arrives while a run is in flight is **left in
        # place** -- taking it would silently drop the operator's intent --
        # and it is picked up when the run in flight reaches a terminal
        # state.
        if self._active_run() is not None:
            return
        for request in supervisor_state.list_start_requests(self._data_dir):
            if self._stop:
                return
            taken = supervisor_state.take_start_request(self._data_dir, request)
            if taken is None:
                # Another supervisor took it; never run the same request twice.
                continue
            try:
                self._start_run(request)
            except Exception as exc:
                _log(self._data_dir, "run %s failed to start: %s"
                     % (request.request_id, exc))
                _log(self._data_dir, traceback.format_exc())
            return

    # -- campaign launches -------------------------------------------------

    _WORKER_ID = "run-supervisor"

    def _start_launched_campaigns(self) -> None:
        """Take a durable launch request and start its campaign, bounded.

        The claim is the request file's move, exactly as for a run: a crash
        between the write and the take never loses the launch and never
        runs it twice.  The campaign then runs as the same durable
        scheduler loop the GUI and the CLI drive -- this pass adds no
        second engine and no authority of its own.
        """
        for request in supervisor_state.list_launch_requests(self._data_dir):
            if self._stop:
                return
            taken = supervisor_state.take_launch_request(self._data_dir,
                                                          request)
            if taken is None:
                # Another supervisor claimed it; never start it twice.
                continue
            try:
                self._start_launch(request)
            except Exception as exc:  # a bad launch is logged, never fatal
                _log(self._data_dir, "launch %s failed: %s"
                     % (request.request_id, exc))
                _log(self._data_dir, traceback.format_exc())
            return

    def _start_launch(self, request: Any) -> None:
        from agent.autonomous_launch import (
            launch_from_plan, prepare_launch_plan)

        plan, blocked = prepare_launch_plan(
            data_dir=self._data_dir, program_id=request.program_id,
            mode=request.mode,
            operator_policy=request.operator_policy,
            model_assist=request.model_assist)
        if blocked is not None:
            _log(self._data_dir,
                 "launch %s blocked: %s" % (request.request_id,
                                            blocked.get("error", "")))
            return
        program = _program_record(self._data_dir, request.program_id)
        if program is None:
            _log(self._data_dir, "launch %s blocked: no persisted program "
                 "record for %s" % (request.request_id,
                                    request.program_id))
            return
        from agent.campaign_preparation import (
            HackerOnePublicScopeSource, handle_for_program)
        from agent.autonomous_launch import read_scope_evidence
        handle = handle_for_program(program)
        evidence = read_scope_evidence(self._data_dir, program, handle=handle)
        campaign_id, state = launch_from_plan(
            data_dir=self._data_dir, plan=plan, program=program,
            evidence=evidence, tick=CAMPAIGN_TICK_ITERATIONS,
            worker_id=self._WORKER_ID, owner_pid=os.getpid())
        _log(self._data_dir,
             "launch %s started campaign %s (%s)"
             % (request.request_id, campaign_id, state.status))

    def _renew_campaign_leases(self) -> None:
        """Refresh this worker's lease on every non-terminal campaign.

        A campaign parked for the operator is still owned by this
        supervisor: the operator may resume it at any moment, and a second
        worker must see a FRESH lease rather than an expired one (an
        expired lease of a live holder was retaken silently -- the second
        defect the 2026-10-31 lease test caught).  A lease held by another
        live worker is left alone; a lease whose holder is dead is
        retaken, which is the designed recovery.
        """
        import os as _os

        from agent.autonomous_launch import durable_campaigns
        from agent.campaign_scheduler import CampaignScheduler

        _TERMINAL = ("stopped", "completed", "blocked", "budget_exhausted")
        for row in durable_campaigns(self._data_dir):
            if self._stop or row["status"] in _TERMINAL:
                continue
            from agent.autonomous_launch import research_provider_for
            scheduler = CampaignScheduler(
                campaign_id=row["campaign_id"], data_dir=self._data_dir,
                model_provider=research_provider_for(
                    Path(self._data_dir)))
            held = scheduler.lease_holder() or {}
            holder = str(held.get("worker_id", ""))
            if holder and holder != self._WORKER_ID:
                holder_pid = int(held.get("owner_pid", 0) or 0)
                if holder_pid and _pid_alive_ok(holder_pid):
                    continue    # another live worker owns it
            scheduler.claim_campaign(self._WORKER_ID,
                                     owner_pid=_os.getpid())

    def _reconcile_verification_requests(self) -> None:
        """Close approval→queue and taken→crash handoff gaps.

        Approval is persisted before the GUI can write its supervisor task, so
        a crash can leave an approved request with no pending task.  Recreate
        that task from durable scheduler state.  Conversely, a taken task whose
        attempt is running/approved is advanced directly: existing outcomes are
        merged, and an attempt with no durable outcome becomes BLOCKED without
        reissuing any request.  Finished attempts are never replayed.
        """
        from agent.campaign_scheduler import CampaignScheduler
        from bugbounty.run_supervisor import state as supervisor_state

        for state_path in (Path(self._data_dir) / "autonomous_campaigns").glob(
                "*/state.json"): 
            scheduler = CampaignScheduler(
                campaign_id=state_path.parent.name, data_dir=self._data_dir)
            state = scheduler.load_state()
            if state is None or state.paused_by == "operator":
                continue
            if state.status in ("stopped", "failed", "blocked"):
                continue
            for request in state.verification_requests:
                status = str(request.get("status", ""))
                if status not in ("approved", "running"):
                    continue
                request_id = str(request["verification_request_id"])
                pending = (supervisor_state
                           .verification_advance_requests_dir(self._data_dir)
                           / ("%s.json" % request_id))
                taken = (supervisor_state
                         .taken_verification_advance_requests_dir(
                             self._data_dir) / ("%s.json" % request_id))
                if pending.is_file():
                    continue
                if taken.is_file():
                    self._claim_and_advance_verification(
                        scheduler, state, request_id)
                    continue
                if status == "running":
                    # A running attempt without its task record is recovered
                    # directly, never re-executed as if it were newly approved.
                    self._claim_and_advance_verification(
                        scheduler, state, request_id)
                    continue
                supervisor_state.write_verification_advance_request(
                    self._data_dir,
                    supervisor_state.VerificationAdvanceRequest(
                        request_id=request_id,
                        campaign_id=state.campaign_id,
                        verification_request_id=request_id,
                        finding_id=str(request.get("finding_id", "")),
                        created_epoch=int(time.time())))

    def _claim_and_advance_verification(
            self, scheduler: Any, state: Any, request_id: str) -> bool:
        """Claim the campaign and advance exactly one bound request."""
        refusal = scheduler.claim_campaign(
            self._WORKER_ID, owner_pid=os.getpid())
        if refusal:
            return False
        scheduler._advance_verification(
            state, verification_request_id=request_id)
        return True

    def _advance_verification_requests(self) -> None:
        """Advance approved reproduction tasks under the campaign lease.

        This is deliberately not ``resume_campaign``: an approved verification
        request can otherwise sit forever behind awaiting/terminal campaign
        states.  Only the verification-specific advance runs; unrelated work,
        an operator pause, stopped/failed/blocked campaigns and another live
        worker's lease all leave the durable request pending for a later pass.
        """
        from agent.campaign_scheduler import CampaignScheduler
        from bugbounty.run_supervisor import state as supervisor_state

        for request in supervisor_state.list_verification_advance_requests(
                self._data_dir):
            if self._stop:
                return
            scheduler = CampaignScheduler(
                campaign_id=request.campaign_id, data_dir=self._data_dir)
            scheduler.credential_store_dir = self._credential_store_dir
            state = scheduler.load_state()
            if state is None or state.paused_by == "operator":
                continue
            if state.status in ("stopped", "failed", "blocked"):
                continue
            refusal = scheduler.claim_campaign(
                self._WORKER_ID, owner_pid=os.getpid())
            if refusal:
                continue
            taken = supervisor_state.take_verification_advance_request(
                self._data_dir, request)
            if taken is None:
                continue
            # Only this exact verification request advances.  No scheduler.run(),
            # no campaign status transition, and no unrelated operation is
            # scheduled by this pass.
            scheduler._advance_verification(
                state,
                verification_request_id=request.verification_request_id)
            _log(self._data_dir,
                 "verification %s advanced for campaign %s"
                 % (request.verification_request_id, request.campaign_id))

    def _resume_launched_campaigns(self) -> None:
        """Continue every durable campaign that is not terminal, bounded.

        A campaign parked for the operator (an input or an approval), a
        rate window, or a paused campaign all resume here on the tick after
        their blocker clears.  A campaign held by another live worker is
        left alone: two workers never run the same campaign concurrently.
        """
        from agent.autonomous_launch import (
            durable_campaigns, resume_campaign)

        _TERMINAL = ("stopped", "completed", "blocked", "budget_exhausted")
        # ``awaiting_input``/``awaiting_approval`` are deliberately absent:
        # the operator's answering action resumes the campaign itself, so a
        # supervisor pass must not churn a campaign that is waiting on a
        # human.  What this pass resumes is work that stopped without the
        # operator: an interrupted run, or a rate-window deferral whose
        # window has passed.  A campaign the OPERATOR paused
        # (``paused_by == "operator"``) is never auto-resumed -- overriding
        # the operator's explicit pause was a real defect caught by the
        # 2026-10-31 recovery test.
        for row in durable_campaigns(self._data_dir):
            if self._stop:
                return
            if row["status"] == "running":
                pass
            elif row["status"] == "paused" and \
                    str(row.get("paused_by", "")) != "operator":
                pass
            else:
                continue
            result = resume_campaign(
                data_dir=self._data_dir, campaign_id=row["campaign_id"],
                worker_id=self._WORKER_ID, owner_pid=os.getpid(),
                tick=CAMPAIGN_TICK_ITERATIONS)
            if result is None:
                continue
            if result.get("status") == "held_by_another_worker":
                continue
            _log(self._data_dir, "campaign %s advanced to %s"
                 % (row["campaign_id"], result.get("status", "")))

    def _campaigns_summary(self) -> Dict[str, Any]:
        """The campaign counts the supervisor heartbeat reports."""
        from agent.autonomous_launch import durable_campaigns

        rows = durable_campaigns(self._data_dir)
        _TERMINAL = ("stopped", "completed", "blocked", "budget_exhausted")
        return {"total": len(rows),
                "active": sum(1 for r in rows
                              if r["status"] not in _TERMINAL),
                "waiting": sum(1 for r in rows if r["status"].startswith(
                    "awaiting")),
                "paused": sum(1 for r in rows if r["status"] == "paused"),
                "completed": sum(1 for r in rows
                                 if r["status"] in _TERMINAL)}

    def _honour_stop_request(self) -> None:
        """Close a parked run when the operator asked it to stop.

        A run that is waiting for the operator is not inside a transition,
        so the orchestrator's own stop poll never runs for it.  The stop
        request is the same file the GUI's stop control writes, and it must
        be honoured here: the pending question is cancelled and the run
        reaches a terminal state instead of waiting forever.
        """
        record = self._active_run()
        if record is None or not record.campaign_id:
            return
        path = (Path(self._data_dir) / "orchestration" / "stop_requests"
                / ("%s.json" % record.campaign_id))
        if not path.is_file():
            return
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return
        if payload.get("campaign_id") != record.campaign_id:
            return
        try:
            path.unlink()
        except OSError:
            pass
        if record.pending_input_request_id:
            self._input_store().cancel(
                record.pending_input_request_id,
                "the run was stopped by the operator")
        reason = "stopped by the operator while waiting for operator input"
        self._record_stopped_in_journal(record, reason)
        try:
            self._run_store.update(
                record.run_id,
                status=RunStatus.STOPPED.value,
                stage=RunStage.COMPLETE.value,
                terminal_outcome=TerminalOutcome.STOPPED.value,
                terminal_reason=reason,
                blocker=reason,
                finished_epoch=int(time.time()),
            )
        except Exception:
            pass
        _log(self._data_dir, "run %s stopped by the operator" % record.run_id)

    def _record_stopped_in_journal(self, record, reason: str) -> None:
        """Record the stop in the journal, not only in the run record.

        A run that is stopped while it is parked never reaches the
        orchestrator's own terminal event, so the journal would otherwise
        show a run that simply stopped, with no terminal outcome — and the
        orchestration view reads the outcome from the journal.
        """
        try:
            from agent.orchestration_events import (
                EventType, OrchestrationEvent,
            )
        except Exception:
            return
        if not record.campaign_id:
            return
        try:
            from agent.orchestration_events import journal_dir_for
            journal = OrchestrationJournal(
                journal_dir_for(self._data_dir))
            event = OrchestrationEvent(
                campaign_id=record.campaign_id,
                event_id="evt-guardian-%s-stop-%s" % (record.campaign_id,
                                                      record.run_id),
                timestamp_epoch=int(time.time()),
                bot="guardian",
                event_type=EventType.BOT_ACTIVITY.value,
                activity="run stopped by the operator",
                previous_state="input_waiting",
                current_state="cancelled",
                blocker=reason,
                terminal_outcome=TerminalOutcome.STOPPED.value,
            )
            journal.append(event)
            outcome = OrchestrationEvent(
                campaign_id=record.campaign_id,
                event_id="evt-guardian-%s-outcome-%s" % (record.campaign_id,
                                                         record.run_id),
                timestamp_epoch=int(time.time()),
                bot="guardian",
                event_type=EventType.CAMPAIGN_OUTCOME.value,
                activity="campaign outcome",
                previous_state="cancelled",
                current_state="cancelled",
                blocker=reason,
                terminal_outcome=TerminalOutcome.STOPPED.value,
            )
            journal.append(outcome)
        except Exception as exc:
            _log(self._data_dir, "could not record the stop in the journal: %s"
                 % exc)

    def _input_store(self):
        from agent.operator_input_requests import OperatorInputStore
        return OperatorInputStore(Path(self._data_dir) / "orchestration"
                                  / "input_requests")

    def _start_run(self, request: StartRequest) -> None:
        """Select a candidate and run it."""
        active = self._active_run()
        if active is not None:
            # One run at a time: the orchestrator's state machine is a single
            # file, so two concurrent runs would fight over it.
            _log(self._data_dir,
                 "run %s deferred: run %s is still in flight"
                 % (request.request_id, active.run_id))
            return

        history = self._run_store.selection_history()
        report = select_run_candidate(self._data_dir, history=history)
        selected = report.get("selected")
        if not selected:
            self._record_failed_start(request, report)
            return

        capability_id = request.capability_id or DEFAULT_CAPABILITY
        run_id = new_run_id(str(selected.get("program_id") or ""),
                            capability_id)
        # The ranking the choice was made from is persisted with the run, so
        # a demotion (a program that was previously blocked) is auditable
        # even though that program was not the one selected.
        ranking = tuple(
            {"program_id": str(c.get("program_id") or ""),
             "name": str(c.get("name") or ""),
             "score": int(c.get("score") or 0),
             "demoted": bool(c.get("demoted")),
             "demotion_reason": str(c.get("demotion_reason") or "")}
            for c in (report.get("candidates") or [])
            if c.get("eligible"))
        record = RunRecord(
            run_id=run_id,
            status=RunStatus.RUNNING.value,
            stage=RunStage.SELECTING.value,
            program_id=str(selected.get("program_id") or ""),
            program_name=str(selected.get("name") or ""),
            capability_id=capability_id,
            selected_candidate=selected,
            selection_reason=str(selected.get("rationale") or ""),
            selection_ranking=ranking,
            created_epoch=int(time.time()),
            updated_epoch=int(time.time()),
            started_epoch=int(time.time()),
            requested_by=request.requested_by,
        )
        self._run_store.save(record)
        _log(self._data_dir, "run %s started for program %s"
             % (run_id, record.program_id))
        self._execute(record, request)

    def _record_failed_start(self, request: StartRequest,
                             report: Dict[str, Any]) -> None:
        reason = str(report.get("no_eligible_candidate_reason")
                     or "no stored program is eligible")
        run_id = new_run_id("no-candidate", DEFAULT_CAPABILITY)
        record = RunRecord(
            run_id=run_id,
            status=RunStatus.BLOCKED.value,
            stage=RunStage.SELECTING.value,
            terminal_outcome=TerminalOutcome.BLOCKED.value,
            terminal_reason=reason,
            blocker=reason,
            created_epoch=int(time.time()),
            updated_epoch=int(time.time()),
            finished_epoch=int(time.time()),
            requested_by=request.requested_by,
        )
        self._run_store.save(record)
        _log(self._data_dir, "run %s blocked: %s" % (run_id, reason))

    # -- executing -------------------------------------------------------

    def _execute(self, record: RunRecord, request: StartRequest) -> None:
        """Run one program through the canonical lifecycle."""
        envelope = None
        if request.envelope:
            from agent.campaign_authorization_envelope import (
                CampaignAuthorizationEnvelope, EnvelopeError,
            )
            try:
                envelope = CampaignAuthorizationEnvelope.from_dict(
                    dict(request.envelope))
            except EnvelopeError as exc:
                self._finish(record, TerminalOutcome.BLOCKED,
                             "the supplied envelope was refused: %s" % exc)
                return
        orchestrator = self._orchestrator(record.run_id)
        try:
            result = run_program_workflow(
                self._manager, orchestrator,
                program_id=record.program_id,
                capability_id=record.capability_id,
                approval_reference=request.approval_reference,
                envelope=envelope,
                run_id=record.run_id,
                campaign_id=record.campaign_id,
                completed_stages=record.completed_stages,
                selected_candidate=record.selected_candidate,
            )
        except Exception as exc:
            # The failure text is redacted before it reaches any durable
            # surface: an exception that echoed a credential would otherwise
            # persist it into the daemon log, the journal, the run record
            # and the operator escalation.  Only secret-shaped tokens are
            # masked, so the message stays diagnosable.
            from agent.secret_redaction import redact_secrets

            failure = redact_secrets(str(exc))
            _log(self._data_dir, "run %s raised: %s"
                 % (record.run_id, failure))
            _log(self._data_dir, redact_secrets(traceback.format_exc()))
            decision = self._decide_recovery(record, exc)
            self._record_recovery_decision(record, decision, failure)
            if decision.may_retry:
                # A bounded retry from the run's own completed stages.  This is
                # the same resume path the restart recovery uses, and the
                # execution ledger is one-shot, so no gate is weakened and no
                # already-authorized request is re-issued.
                _log(self._data_dir,
                     "run %s retrying (%d attempt(s) allowed, next after %.1fs)"
                     % (record.run_id, decision.attempts_allowed,
                        decision.cooldown_seconds))
                spent = self._retry_count(record.run_id) + 1
                self._retry_attempts[record.run_id] = spent
                try:
                    self._run_store.update(record.run_id,
                                           retry_attempts=spent)
                except Exception:  # a store failure must not lose the bound
                    _log(self._data_dir, "run %s retry counter not "
                         "persisted; continuing with the in-memory bound"
                         % record.run_id)
                return
            # The policy will not retry.  Before escalating, attempt the
            # bounded repair workflow: it applies only the two repairs the
            # solver bot performs, verifies the post-state and the unchanged
            # authority facts, and preserves the failure evidence either way.
            repair = self._attempt_repair(record, exc, decision)
            if repair is not None and repair.verified \
                    and repair.resume_recommended:
                # The campaign was repaired and verified.  The run stays in
                # flight and the next pass resumes it from the stages it had
                # completed -- the same resume path a restart uses, so no
                # already-authorized request is re-issued.
                _log(self._data_dir,
                     "run %s repaired (%s); resuming from its completed stages"
                     % (record.run_id, repair.repair_type))
                return
            if repair is not None and repair.verified:
                # A verified close: the run may not continue, and says so.
                self._finish(record, TerminalOutcome.BLOCKED,
                             "the run ended in a closed campaign after a "
                             "verified repair: %s" % repair.reason)
                return
            self._escalate(record, exc, decision, repair)
            return
        self._apply_result(record, result)

    def _apply_result(self, record: RunRecord, result: Any) -> None:
        if result.outcome == TerminalOutcome.AWAITING_INPUT:
            # Not a terminal outcome: the run is paused at a durable
            # checkpoint and continues when the operator answers.
            return
        self._runs_completed += 1
        _log(self._data_dir, "run %s finished: %s (%s)"
             % (record.run_id, result.outcome.value, result.outcome_reason))

    def _finish(self, record: RunRecord, outcome: TerminalOutcome,
                reason: str) -> None:
        try:
            self._run_store.update(
                record.run_id,
                status=RunStatus.BLOCKED.value,
                stage=RunStage.COMPLETE.value,
                terminal_outcome=outcome.value,
                terminal_reason=reason,
                blocker=reason,
                finished_epoch=int(time.time()),
            )
        except Exception:
            pass
        self._runs_completed += 1

    # -- resuming --------------------------------------------------------

    def _resume_answered_runs(self) -> None:
        """Continue a paused run once its answer has been recorded."""
        from agent.operator_input_requests import InputStatus, OperatorInputStore

        record = self._active_run()
        if record is None or record.status != RunStatus.AWAITING_INPUT.value:
            return
        if not record.pending_input_request_id:
            return
        store = OperatorInputStore(Path(self._data_dir) / "orchestration"
                                   / "input_requests")
        request = store.get(record.pending_input_request_id)
        if request is None or request.status != InputStatus.ANSWERED.value:
            return
        _log(self._data_dir, "run %s resuming after the operator answered %s"
             % (record.run_id, request.request_id))
        # Claim the run before executing it, so a second resumer (the CLI,
        # or a second supervisor) sees it as in flight and leaves it alone.
        try:
            self._run_store.update(record.run_id,
                                   status=RunStatus.RUNNING.value)
            record = self._run_store.get(record.run_id) or record
        except Exception:
            pass
        self._execute(record, StartRequest(
            request_id="resume-" + record.run_id,
            requested_by=record.requested_by,
            program_id=record.program_id,
            capability_id=record.capability_id,
        ))

    # -- recovering ------------------------------------------------------

    def _recover_interrupted_runs(self) -> None:
        """Continue a run that a crash left in flight."""
        record = self._active_run()
        if record is None:
            return
        if record.status not in (RunStatus.RUNNING.value,
                                 RunStatus.QUEUED.value):
            return
        # A run that was in flight when the process died is resumed from the
        # stages it had completed.  The stages it had not completed are run
        # again, which is safe: they are read-only or idempotent.
        _log(self._data_dir, "recovering run %s from stage %s"
             % (record.run_id, record.stage))
        self._execute(record, StartRequest(
            request_id="recover-" + record.run_id,
            requested_by=record.requested_by,
            program_id=record.program_id,
            capability_id=record.capability_id,
        ))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="The BugBounty-Hunter autonomous run supervisor.")
    parser.add_argument("--data-dir", required=True,
                        help="the project data tree this supervisor serves")
    parser.add_argument("--once", action="store_true",
                        help="run one pass and exit (used by the tests)")
    parser.add_argument("--exit-with-parent", action="store_true",
                        help="stop when the process that launched the "
                             "supervisor is gone")
    args = parser.parse_args(argv)

    supervisor = RunSupervisor(args.data_dir,
                               exit_with_parent=args.exit_with_parent)

    def _handle(signum, frame):  # pragma: no cover - signal path
        supervisor.stop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _handle)
        except (ValueError, OSError):  # pragma: no cover
            pass

    if args.once:
        supervisor.run_once()
        return 0
    supervisor.run_forever()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
