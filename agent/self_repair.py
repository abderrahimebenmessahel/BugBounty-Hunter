"""Bounded, reviewable self-repair for a failed run.

The runtime already had the pieces of a repair story and none of the story:
``SolverBot`` diagnoses a fault and ``SolverBot.apply_fix`` can resume or
close a campaign, but nothing called either one, so a run that failed with a
repairable fault simply stopped and the operator was told "the run raised an
unexpected error" with no statement of whether anything safe could be done.

This module is that missing workflow, and it is bounded on purpose:

1. **Capture the failure.**  The exception text (bounded), the run's identity
   and the campaign it was working on.
2. **Gather the diagnostics.**  The existing solver bot's own diagnosis, taken
   before anything is touched.
3. **Ask the existing policy.**  ``agent.recovery_policy.decide_recovery``
   decides what may be done.  When the policy permits a bounded *retry*, this
   module does nothing: a retry is the supervisor's path, and a repair is not
   a second chance at a retry.
4. **Apply only the narrowly scoped repair the solver bot permits.**
   Exactly two repair types exist here -- ``resume_campaign`` and
   ``close_campaign`` -- because those are exactly the two the solver bot
   performs.  ``reauthorize``, ``reselect_target`` and ``record_approval`` are
   refused by the solver bot, and they stay refused: a repair that granted
   authority would be a safety breach dressed as a repair.
5. **Run the targeted and safety checks.**  The post-repair state must be the
   state the repair promised, the campaign's hash-chained ledger must still
   replay, and -- the check that matters most -- the campaign's *authority*
   facts must be byte-identical before and after.  A repair that moved an
   approval reference or an envelope is rejected, not recorded.
6. **Reject the repair if verification fails.**  An unverified repair is
   reported as unverified, with the original failure preserved beside it.
7. **Preserve the original failure and the repair evidence.**  Every step is
   journalled through the orchestration journal with the policy decision's
   basis carried as evidence references; nothing is overwritten.
8. **Escalate what needs a human.**  When the fix requires operator action,
   the outcome says so and carries the operator prompt the recovery policy
   wrote for exactly that class.
9. **Resume only from a validated state.**  ``resume_recommended`` is true
   only for a verified resume-type repair; the caller then continues the run
   from the stages it had already completed, through the same bounded
   recovery path it always used.

WHAT THIS MODULE NEVER DOES.

It never modifies authorization controls, frozen Phase 31 behaviour, safety
gates, or canonical integrity rules; it never issues a request; it never
widens a scope; it never invents an approval, a credential or an envelope.
It repairs campaign *state*, which is the only thing the existing repair
mechanism can reach, and it escalates everything else.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from agent.secret_redaction import redact_secrets
from typing import Any, List, Mapping, Optional, Tuple

REPAIR_SCHEMA_VERSION = "bbh-self-repair-v1"

#: The only repair types this workflow may apply: the exact set the existing
#: solver bot performs.  Anything else is escalated to the operator.
_APPLIABLE_FIXES = frozenset({"resume_campaign", "close_campaign"})

#: How many repairs one run may have.  The budget is per run and it is small:
#: a repair is a recovery action, and unbounded repair is unbounded optimism.
MAX_REPAIR_ATTEMPTS = 2


@dataclass(frozen=True)
class RepairOutcome:
    """What the workflow did, and the evidence that it did it."""

    repair_type: str
    applied: bool
    verified: bool
    reason: str
    verification_detail: str = ""
    authority_unchanged: bool = True
    requires_operator: bool = False
    operator_prompt: str = ""
    resume_recommended: bool = False
    steps: Tuple[str, ...] = ()
    evidence_refs: Tuple[str, ...] = ()
    diagnosis: Mapping[str, Any] = field(default_factory=dict)
    decision: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "schema_version": REPAIR_SCHEMA_VERSION,
            "repair_type": self.repair_type,
            "applied": self.applied,
            "verified": self.verified,
            "reason": self.reason,
            "verification_detail": self.verification_detail,
            "authority_unchanged": self.authority_unchanged,
            "requires_operator": self.requires_operator,
            "operator_prompt": self.operator_prompt,
            "resume_recommended": self.resume_recommended,
            "steps": list(self.steps),
            "evidence_refs": list(self.evidence_refs),
            "authorization_implied": False,
            "boundary": "STOP",
        }


def _bounded(value: Any, limit: int = 200) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[:limit] + "…"


def _authority_facts(campaign_manager: Any, campaign_id: str) -> Mapping[str, Any]:
    """The campaign's authority facts, as they stand *right now*.

    Read through the manager's own record accessor so the snapshot is the
    persisted truth rather than an in-memory guess.  A failed read is an empty
    snapshot, and an empty snapshot fails the comparison closed.
    """
    try:
        record = campaign_manager._require_record(campaign_id)
    except Exception:  # noqa: BLE001 - a missing campaign is an honest empty
        return {}
    return {
        "approval_reference": str(getattr(record, "approval_reference", "") or ""),
        "envelope_id": str(getattr(record, "envelope_id", "") or ""),
        "program_id": str(getattr(record, "program_id", "") or ""),
        "capability_id": str(getattr(record, "capability_id", "") or ""),
    }


def _derived_state(campaign_manager: Any, campaign_id: str) -> str:
    """The campaign's state as the canonical derivation computes it."""
    try:
        from agent.campaign_manager import derive_state

        record = campaign_manager._require_record(campaign_id)
        session = campaign_manager._coordinator.resume_campaign(campaign_id)
        events = campaign_manager._ledger(campaign_id).replay()
        import time

        derived = derive_state(record, session, events, int(time.time()))
        state = getattr(derived, "state", "")
        return str(getattr(state, "value", state) or "")
    except Exception as exc:  # noqa: BLE001 - surfaced, never guessed at
        return "unavailable: %s" % _bounded(redact_secrets(str(exc)))


def _operator_pause_flag(campaign_manager: Any, campaign_id: str) -> Optional[bool]:
    """The campaign's operator-pause flag, or None when it cannot be read.

    Pause is a flag on the record, not a state: the canonical derivation keeps
    computing a state underneath it.  So the repair's verification asks the
    flag directly -- a resume repair is verified when the pause it was
    diagnosed for is gone.
    """
    try:
        record = campaign_manager._require_record(campaign_id)
        return bool(getattr(record, "paused", False))
    except Exception:  # noqa: BLE001 - an unreadable flag fails closed
        return None


def _ledger_intact(campaign_manager: Any, campaign_id: str) -> Tuple[bool, str]:
    """The campaign's hash-chained ledger still replays after the repair."""
    try:
        campaign_manager._ledger(campaign_id).replay()
        return True, "the campaign ledger replayed intact"
    except Exception as exc:  # noqa: BLE001 - an integrity failure is a refusal
        return False, ("the campaign ledger refused the replay: %s"
                       % _bounded(redact_secrets(str(exc))))


def attempt_run_repair(*, campaign_id: str, failure_reason: str,
                       solver_bot: Any, campaign_manager: Any,
                       decision: Any = None, journal: Any = None,
                       attempts_already_made: int = 0,
                       repair_attempts_already_made: int = 0,
                       model_assist: Optional[ModelAssist] = None,
                       ) -> RepairOutcome:
    """Run the bounded repair workflow for one failed run.

    Returns the outcome; it never raises for a runtime fault, because a repair
    workflow that crashes the thing it is repairing is not a repair.  A fault
    in the workflow itself is reported as an unverified outcome with the
    reason, so the caller escalates exactly as it would have without it.
    """
    steps: List[str] = []
    # The failure text is redacted at the entry: it is carried into the
    # diagnosis, the journalled event and the run record, and an exception
    # that echoed a credential must not persist it through any of them.
    failure_reason = redact_secrets(failure_reason)
    campaign_id = str(campaign_id or "")
    if not campaign_id:
        return _escalated("none", "no campaign is bound to this run, so there "
                                  "is no campaign state to repair", steps)

    if repair_attempts_already_made >= MAX_REPAIR_ATTEMPTS:
        return _escalated(
            "none",
            "this run has already spent its repair budget (%d of %d)"
            % (repair_attempts_already_made, MAX_REPAIR_ATTEMPTS), steps)

    # 1 + 2: capture the failure and gather the diagnostics.
    diagnosis = solver_bot.diagnose(campaign_id=campaign_id,
                                    error=_bounded(failure_reason))
    fault = getattr(diagnosis, "fault_type", None)
    steps.append("diagnosed:%s" % (getattr(fault, "value", fault) or "unknown"))
    diagnosis_payload = diagnosis.to_dict() if hasattr(diagnosis, "to_dict") \
        else {}
    # An optional, advisory model reading of the same failure.  It labels;
    # it does not decide.  Its absence is recorded rather than hidden.
    assist = _assist_diagnosis(model_assist, campaign_id,
                               _bounded(failure_reason))
    if assist is not None:
        diagnosis_payload = dict(diagnosis_payload)
        diagnosis_payload["model_assist"] = assist

    # 3: the existing policy decides; a permitted retry is not a repair.
    if decision is None:
        from agent.recovery_policy import decide_recovery

        decision = decide_recovery(diagnosis=diagnosis,
                                   reason=_bounded(failure_reason),
                                   attempts_already_made=attempts_already_made)
    decision_payload = decision.to_dict() if hasattr(decision, "to_dict") else {}
    action = getattr(decision, "action", None)
    steps.append("decided:%s" % (getattr(action, "value", action) or "unknown"))
    if getattr(decision, "may_retry", False):
        return _escalated(
            "none",
            "the recovery policy permits a bounded retry, so the supervisor "
            "retries; a repair is not a second retry", steps,
            diagnosis=diagnosis_payload, decision=decision_payload)

    # 4: only the two repairs the solver bot performs may be applied.
    fix_type = str(getattr(getattr(diagnosis, "suggested_fix", None), "value",
                           "") or "")
    if fix_type not in _APPLIABLE_FIXES:
        prompt = str(getattr(decision, "operator_request_prompt", "") or "")
        return _escalated(
            fix_type or "none",
            "the diagnosed fix is %s, which requires operator action and is "
            "never applied by this workflow" % (fix_type or "none"), steps,
            requires_operator=True, operator_prompt=prompt,
            diagnosis=diagnosis_payload, decision=decision_payload)

    before = _authority_facts(campaign_manager, campaign_id)
    steps.append("authority_snapshot_taken")

    # 5: apply the narrowly scoped repair through the existing mechanism.
    try:
        fix = solver_bot.apply_fix(campaign_id, diagnosis)
        applied = bool(getattr(fix, "applied", False))
    except Exception as exc:  # noqa: BLE001 - a raising repair is a rejection
        return RepairOutcome(
            repair_type=fix_type, applied=False, verified=False,
            reason="the repair mechanism itself raised: %s" % _bounded(exc),
            requires_operator=True,
            operator_prompt=str(getattr(decision, "operator_request_prompt", "")
                                or ""),
            steps=tuple(steps + ["applied:raised"]),
            evidence_refs=_basis_of(decision, diagnosis),
            diagnosis=diagnosis_payload, decision=decision_payload)
    steps.append("applied:%s" % ("yes" if applied else "no"))
    if not applied:
        return RepairOutcome(
            repair_type=fix_type, applied=False, verified=False,
            reason="the repair was refused: %s"
                   % _bounded(getattr(fix, "reason", "")),
            requires_operator=True,
            operator_prompt=str(getattr(decision, "operator_request_prompt", "")
                                or ""),
            steps=tuple(steps), evidence_refs=_basis_of(decision, diagnosis),
            diagnosis=diagnosis_payload, decision=decision_payload)

    # 6: targeted and safety checks.
    after = _authority_facts(campaign_manager, campaign_id)
    authority_unchanged = before == after and bool(after)
    state_now = _derived_state(campaign_manager, campaign_id)
    ledger_ok, ledger_detail = _ledger_intact(campaign_manager, campaign_id)

    checks = {
        "authority_unchanged": authority_unchanged,
        "ledger_intact": ledger_ok,
    }
    if fix_type == "close_campaign":
        checks["state_is_closed"] = state_now == "closed"
    else:
        paused = _operator_pause_flag(campaign_manager, campaign_id)
        checks["operator_pause_cleared"] = paused is False
    verified = all(checks.values())
    detail = "; ".join("%s=%s" % (name, "ok" if ok else "FAILED")
                       for name, ok in checks.items())
    detail += "; campaign state now: %s" % (state_now or "unknown")
    steps.append("verified:%s" % ("yes" if verified else "no"))

    outcome = RepairOutcome(
        repair_type=fix_type, applied=True, verified=verified,
        reason=("the repair was applied and verified" if verified
                else "the repair was applied but verification failed"),
        verification_detail=detail,
        authority_unchanged=authority_unchanged,
        requires_operator=not verified,
        operator_prompt=str(getattr(decision, "operator_request_prompt", "") or ""),
        resume_recommended=bool(verified and fix_type == "resume_campaign"),
        steps=tuple(steps), evidence_refs=_basis_of(decision, diagnosis),
        diagnosis=diagnosis_payload, decision=decision_payload)

    # 7: the original failure and the repair evidence, journalled where the
    # operator already reads runtime findings.  A journal failure is carried
    # in the verification detail, never allowed to change the verdict.
    journal_note = _journal_repair(journal, campaign_id, outcome, failure_reason)
    if journal_note:
        outcome = replace(
            outcome,
            verification_detail="%s; %s" % (outcome.verification_detail,
                                            journal_note))
    return outcome


#: The optional model assist (amendment §8): a callable that takes the
#: sanitized failure trace and returns an advisory mapping, or ``None`` when
#: it has nothing to add.  It is consulted for its reading of a failure,
#: never for its permission.
ModelAssist = Any


def _assist_diagnosis(assist: Optional[ModelAssist], campaign_id: str,
                      failure: str) -> Optional[Dict[str, Any]]:
    """Consult the optional model assist, and record what it said.

    The trace handed to the model is the *sanitized* failure text: the same
    bounded, redacted string the rest of the workflow carries.  A model that
    is unavailable, slow, broken or unhelpful produces ``None`` or a recorded
    ``available: False`` reading -- the workflow then proceeds on its
    deterministic diagnosis exactly as it would have without a model.
    """
    if assist is None:
        return None
    try:
        reading = assist(campaign_id=campaign_id, failure=failure)
    except Exception as exc:  # noqa: BLE001 - an assist failure is not a fault
        return {"available": False,
                "reason": "the assist raised: %s"
                          % _bounded(redact_secrets(str(exc)))}
    if reading is None:
        return {"available": False, "reason": "the assist offered nothing"}
    if not isinstance(reading, Mapping):
        return {"available": False,
                "reason": "the assist did not return a mapping"}
    payload = dict(reading)
    payload["available"] = True
    payload["advisory"] = True
    return payload


def _escalated(repair_type: str, reason: str, steps: List[str], *,
               requires_operator: bool = False, operator_prompt: str = "",
               diagnosis: Mapping[str, Any] = None,
               decision: Mapping[str, Any] = None) -> RepairOutcome:
    steps = list(steps) + ["escalated"]
    return RepairOutcome(
        repair_type=repair_type, applied=False, verified=False, reason=reason,
        requires_operator=requires_operator, operator_prompt=operator_prompt,
        steps=tuple(steps), evidence_refs=(), diagnosis=diagnosis or {},
        decision=decision or {})


def _basis_of(decision: Any, diagnosis: Any) -> Tuple[str, ...]:
    basis = tuple(getattr(decision, "basis", ()) or ())
    evidence = tuple(getattr(diagnosis, "evidence", ()) or ())
    return tuple(dict.fromkeys((*evidence, *basis)))


def _journal_repair(journal: Any, campaign_id: str, outcome: RepairOutcome,
                    failure_reason: str) -> str:
    """Record the repair where the journal already records runtime findings.

    Returns a note when the journal write failed, which the caller carries in
    the outcome's verification detail: a journal failure must never turn a
    verified repair into an unverified one, and it must never be invisible.
    """
    if journal is None:
        return "no journal was supplied"
    try:
        import time

        from agent.orchestration_events import (
            BotId, BotState, EventType, OrchestrationEvent, new_event_id,
        )

        prior = len(journal.read_all(campaign_id))
        journal.append(OrchestrationEvent(
            campaign_id=campaign_id,
            event_id=new_event_id(campaign_id, BotId.SOLVER.value, prior + 1,
                                  int(time.time()), nonce="repair"),
            timestamp_epoch=int(time.time()),
            bot=BotId.SOLVER.value,
            event_type=EventType.RECOVERY.value,
            activity="self-repair %s: %s" % (
                "verified" if outcome.verified else "rejected",
                outcome.repair_type),
            current_state=BotState.COMPLETED.value if outcome.verified
            else BotState.BLOCKED.value,
            blocker="" if outcome.verified else _bounded(failure_reason),
            result=outcome.to_dict(),
            evidence_refs=outcome.evidence_refs,
        ))
        return ""
    except Exception as exc:  # noqa: BLE001 - journal hygiene never changes a verdict
        return "the journal write failed: %s" % _bounded(exc)


def validate_self_repair_contract() -> Tuple[str, ...]:
    """Self-check: this module's invariants hold in this interpreter."""
    violations: List[str] = []
    for forbidden in ("reauthorize", "reselect_target", "record_approval"):
        if forbidden in _APPLIABLE_FIXES:
            violations.append("%s must never be an applicable repair"
                              % forbidden)
    if MAX_REPAIR_ATTEMPTS < 1:
        violations.append("the repair budget must permit at least one attempt")
    return tuple(violations)
