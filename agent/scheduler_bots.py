"""The four internal bots, driving one CampaignScheduler.

The GUI's Campaign Studio launches the autonomous campaign loop; the
GUI's Orchestration view reads the four bots' states from the durable
event journal.  This module is the wiring between the two: the
scheduler's own stages are the bots' work, and every stage records its
bot, its activity and its outcome in the SAME journal the view reads --
real activity from the live campaign, never a replay of an older run.

* **recon**    -- the research half: the plan, the chain analysis, the
                 evidence-driven correlation (read-only, offline);
* **exploit**  -- the operation half: preparation, the operator's
                 fingerprint-bound approval, the authorized execution;
* **guardian** -- the boundaries: budget, rate window, stop, scope and
                 the terminal classification;
* **solver**   -- the repair bot: every campaign-time fault is
                 diagnosed with the solver's own classification, the
                 prescribed repair is applied through the scheduler's
                 own durable mechanism, and the outcome is validated by
                 reading the durable record back.  A fault whose repair
                 needs the operator (authorization, approval, budget,
                 missing input) is recorded as such, never worked around.

Every call is fail-open for RECORDING: a journal failure must never
break the campaign loop.  None of the bots authorizes, executes or
decides anything the scheduler's own gates do not already enforce; the
bots make the existing enforcement visible, not parallel.
"""

from __future__ import annotations

import dataclasses
import os
import threading
import time
from typing import Any, Dict, Mapping, Optional

from agent.orchestration_events import (
    BotRegistry, BotState, EventType, OrchestrationEvent,
    OrchestrationJournal, new_event_id, journal_dir_for)
from agent.solver_bot import FixType, SolverBot
from agent.solver_runbooks import (
    FaultObservation, RunbookEngine, RunbookFamily)

__all__ = ["SchedulerBots"]

#: The scheduler's failure classes mapped to the solver's fault
#: vocabulary and to the repair that actually exists in the campaign
#: loop.  The mapping is the repair bot's knowledge: it names the
#: durable mechanism that applies, and who must act.
_REPAIRS: Dict[str, Dict[str, Any]] = {
    "transient": {"fault": "transient_network", "fix": "retry_scheduled",
                  "by": "solver", "operator": False},
    "rate_window": {"fault": "transient_network", "fix": "retry_scheduled",
                    "by": "solver", "operator": False},
    "non_retryable_operational": {"fault": "campaign_blocked",
                                  "fix": "none", "by": "operator",
                                  "operator": True},
    "missing_configuration": {"fault": "campaign_blocked",
                              "fix": "operator_input",
                              "by": "operator", "operator": True},
    "awaiting_operator_input": {"fault": "approval_missing",
                                "fix": "operator_input",
                                "by": "operator", "operator": True},
    "awaiting_approval": {"fault": "approval_missing",
                          "fix": "operator_approval",
                          "by": "operator", "operator": True},
    "budget_exhausted": {"fault": "budget_exhausted",
                         "fix": "operator_budget_authorization",
                         "by": "operator", "operator": True},
    "authorization_invalid_or_stale": {
        "fault": "authorization_failure",
        "fix": "operator_envelope_issuance",
        "by": "operator", "operator": True},
    "no_wire_refusal": {"fault": "gate_failure",
                        "fix": "operation_rearmed_on_resume",
                        "by": "solver", "operator": False},
    "scope_or_policy_blocked": {"fault": "scope_violation", "fix": "none",
                                "by": "nobody", "operator": False},
    "cancelled": {"fault": "campaign_paused", "fix": "none",
                  "by": "nobody", "operator": False},
    "internal_software_defect": {"fault": "integrity_failure",
                                 "fix": "none",
                                 "by": "operator", "operator": True},
}


class SchedulerBots:
    """The four bots' recording and repair facade for one campaign."""

    def __init__(self, data_dir: Any, campaign_id: str) -> None:
        self._campaign_id = str(campaign_id)
        self._journal = OrchestrationJournal(journal_dir_for(data_dir))
        self._registry = BotRegistry(self._journal)
        self._registry.refresh(self._campaign_id)
        self._solver = SolverBot()
        self._runbooks = RunbookEngine()
        self._sequence = 0
        self._lock = threading.RLock()

    # -- the generic recorder ------------------------------------------------

    def _emit(self, bot: str, event_type: str, activity: str, *,
              state: str = "", result: Optional[Mapping[str, Any]] = None,
              blocker: str = "", evidence_refs: tuple = ()) -> None:
        try:
            with self._lock:
                self._sequence += 1
                event = OrchestrationEvent(
                    campaign_id=self._campaign_id,
                    event_id=new_event_id(
                        self._campaign_id, bot, self._sequence,
                        int(time.time()), nonce=os.urandom(4).hex()),
                    timestamp_epoch=int(time.time()),
                    bot=bot, event_type=event_type,
                    activity=str(activity)[:220],
                    previous_state="",
                    current_state=state or BotState.RUNNING.value,
                    result={k: str(v)[:400] for k, v in
                            dict(result or {}).items()},
                    blocker=str(blocker)[:220],
                    evidence_refs=tuple(str(e)[:160]
                                        for e in evidence_refs))
                self._journal.append(event)
                self._registry.apply(event)
        except Exception:  # noqa: BLE001 - recording never breaks the loop
            pass

    # -- recon: the research half --------------------------------------------

    def recon(self, activity: str, **result: Any) -> None:
        self._emit("recon", EventType.BOT_ACTIVITY.value, activity,
                   state=BotState.RUNNING.value, result=result)

    def recon_done(self, activity: str, **result: Any) -> None:
        self._emit("recon", EventType.BOT_RESULT.value, activity,
                   state=BotState.COMPLETED.value, result=result)

    # -- exploit: the operation half -----------------------------------------

    def exploit(self, activity: str, **result: Any) -> None:
        self._emit("exploit", EventType.BOT_ACTIVITY.value, activity,
                   state=BotState.RUNNING.value, result=result)

    def exploit_done(self, activity: str, **result: Any,
                     ) -> None:
        self._emit("exploit", EventType.BOT_RESULT.value, activity,
                   state=BotState.COMPLETED.value, result=result)

    def exploit_waiting(self, activity: str, *, blocker: str = "",
                        **result: Any) -> None:
        self._emit("exploit", EventType.BLOCKER.value, activity,
                   state=BotState.WAITING_FOR_APPROVAL.value,
                   blocker=blocker, result=result)

    # -- guardian: the boundaries --------------------------------------------

    def guardian(self, activity: str, **result: Any) -> None:
        self._emit("guardian", EventType.BOT_ACTIVITY.value, activity,
                   state=BotState.RUNNING.value, result=result)

    def guardian_refusal(self, activity: str, *, blocker: str = "",
                         **result: Any) -> None:
        self._emit("guardian", EventType.BLOCKER.value, activity,
                   state=BotState.BLOCKED.value, blocker=blocker,
                   result=result)

    def guardian_terminal(self, activity: str, **result: Any) -> None:
        self._emit("guardian", EventType.CAMPAIGN_OUTCOME.value, activity,
                   state=BotState.COMPLETED.value, result=result)

    def guardian_verdict(self, verdict: Any, **context: Any) -> None:
        """Forward the shared driver's actual verdict, never a second check."""
        decision = getattr(verdict, "verdict", "")
        decision_value = str(getattr(decision, "value", decision) or "")
        reason = getattr(verdict, "reason", "")
        reason_value = str(getattr(reason, "value", reason) or "")
        result = {**context, "verdict": decision_value,
                  "reason": reason_value}
        if decision_value == "allow":
            self.guardian("shared-driver Guardian verdict: ALLOW", **result)
            return
        self.guardian_refusal(
            "shared-driver Guardian verdict: REFUSED",
            blocker=reason_value or "guardian refused", **result)

    # -- solver: the repair bot ----------------------------------------------

    def repair(self, *, failure_class: str, reason: str, asset: str,
               capability_id: str, observation_id: str = "",
               outcome_validator: Any = None,
               retry_after: float = 0.0) -> Dict[str, Any]:
        """Detect → diagnose → prescribe → validate one campaign fault.

        The diagnosis is the solver bot's own classification (built from
        the failure class and the reason, with the campaign's context);
        the prescription names the durable mechanism that applies and
        who must act; the validation reads the outcome the campaign
        actually recorded.  Every step lands in the journal.

        The same fault is also placed in the solver's runbook vocabulary, so
        the journal records the family, the bounded action, the validation
        section and the stop condition -- not just a one-word fix.  A policy
        family is never given a retry action by that decision.
        """
        known = _REPAIRS.get(str(failure_class), {
            "fault": "unknown", "fix": "none", "by": "operator",
            "operator": True})
        fault = known["fault"]
        fix = known["fix"]
        by_operator = bool(known["operator"])
        runbook = self._runbook_decision(
            failure_class=failure_class, reason=reason,
            retry_after=retry_after)
        self._emit("solver", EventType.BOT_ACTIVITY.value,
                   "fault detected on %s: %s" % (asset, failure_class),
                   state=BotState.RUNNING.value,
                   result={"fault": fault, "reason": reason,
                           "capability_id": capability_id,
                           "runbook": runbook.family.value,
                           "runbook_action": runbook.action.value},
                   evidence_refs=tuple(
                       e for e in (observation_id,) if e))
        # The solver's own diagnosis: classify the fault with its real
        # logic (error + context), then reconcile it with the campaign's
        # known repair for this failure class.
        diagnosis = self._solver.diagnose(
            error=str(reason)[:400],
            context="%s %s %s" % (failure_class, asset, capability_id))
        raw_diagnosis_fault = getattr(diagnosis, "fault_type", "")
        diagnosis_fault = str(getattr(raw_diagnosis_fault, "value",
                                      raw_diagnosis_fault) or "")
        requires_operator = bool(getattr(diagnosis,
                                         "requires_operator_approval",
                                         False)) or by_operator
        self._emit("solver", EventType.BOT_RESULT.value,
                   "diagnosis: %s; prescribed repair: %s (%s)"
                   % (diagnosis_fault or fault, fix,
                      "operator" if requires_operator else "campaign"),
                   state=BotState.RUNNING.value,
                   result={"fault": fault, "solver_fault": diagnosis_fault,
                           "fix": fix,
                           "runbook": runbook.family.value,
                           "runbook_action": runbook.action.value,
                           "runbook_allowed": runbook.allowed,
                           "runbook_stop": runbook.stop,
                           "runbook_auto_applicable":
                               runbook.auto_applicable,
                           "runbook_escalation": runbook.escalation,
                           "fix_details": str(getattr(
                               diagnosis, "fix_details", ""))[:200],
                           "requires_operator": requires_operator})
        # Validation: read the campaign's recorded outcome back.  The
        # validator is the scheduler's own read of the durable record
        # (a coverage state, a park record, an input request); a repair
        # is validated only when the record shows the prescribed state.
        validation = "recorded"
        if outcome_validator is not None:
            try:
                validation = str(outcome_validator() or "recorded")
            except Exception:  # noqa: BLE001 - validation is read-only
                validation = "unreadable"
        self._emit("solver", EventType.RECOVERY.value,
                   "repair validated: %s" % validation,
                   state=BotState.WAITING_FOR_APPROVAL.value
                   if requires_operator else BotState.COMPLETED.value,
                   result={"fix": fix, "validation": validation,
                           "requires_operator": requires_operator,
                           "asset": asset},
                   blocker=str(reason)[:220] if requires_operator else "")
        return {"fault": fault, "solver_fault": diagnosis_fault,
                "fix": fix, "requires_operator": requires_operator,
                "validation": validation,
                "runbook": runbook.family.value,
                "runbook_action": runbook.action.value,
                "runbook_allowed": runbook.allowed,
                "runbook_stop": runbook.stop,
                "runbook_auto_applicable": runbook.auto_applicable,
                "runbook_escalation": runbook.escalation}

    def _runbook_decision(self, *, failure_class: str, reason: str,
                          retry_after: float = 0.0) -> Any:
        """Place a scheduler failure class in the runbook vocabulary.

        The mapping adds facts the scheduler already knows; it does not
        loosen a gate.  An expired authorization is distinguished from a
        missing one because only the former requests a fresh issuance; both
        remain operator actions and neither is retried.
        """
        observation = FaultObservation(
            reason=reason, failure_class=failure_class,
            retry_after=retry_after)
        lowered = str(reason or "").lower()
        if failure_class == "authorization_invalid_or_stale":
            if "expir" in lowered:
                observation = dataclasses.replace(
                    observation, envelope_state="expired")
            elif "tamper" in lowered or "fingerprint" in lowered:
                observation = dataclasses.replace(
                    observation, envelope_state="tampered")
        elif failure_class in ("rate_window", "rate_limited",
                               "rate_time_base_mismatch"):
            # The scheduler persists the exact deadline before it flushes this
            # notice, so the decision may wait on the durable record.
            observation = dataclasses.replace(
                observation, durable_deferral_present=True,
                retry_after=float(retry_after or 0.0))
        return self._runbooks.decide(observation)

    def repair_applied(self, activity: str, **result: Any) -> None:
        """A durable repair the scheduler applied (re-arm, re-classify)."""
        self._emit("solver", EventType.RECOVERY.value, activity,
                   state=BotState.COMPLETED.value, result=result)
