"""The deterministic adaptive planner: which experiment earns the next request.

The planner reads the durable hypothesis ledger and selects ONE next
experiment.  It is deterministic: the same ledger, budget and capability
registry always yield the same decision, so a restart re-derives the plan
instead of improvising one.  No model is consulted and none is required.

SELECTION ORDER (all of it explicit, none of it a score that hides a rule):

1. **Only an actionable state proposes an experiment.**  A hypothesis whose
   last outcome was ``same`` is retired (negative knowledge: the exact
   operation was undifferentiated, so re-running it is a repeat).  A
   ``blocked`` outcome asks the operator for the missing authority.  A
   ``failed`` execution asks for repair.  None of those schedules a request.
2. **Preconditions are tri-state.**  A ``False`` or ``UNKNOWN`` precondition
   blocks the experiment and is named.  Unknown is not satisfied.
3. **The capability contract must be applicable.**  The capability must be in
   the canonical registry, and its observations must be gradeable by a
   registered comparator; an ungradeable experiment cannot produce an answer.
4. **An already-executed operation is never scheduled again.**  The ledger's
   executed-operation map is the duplicate-prevention key, and the action's own
   content-addressed id is the fallback before the canonical preparation path
   has bound an ``opfp-`` fingerprint.
5. **The budget is a hard bound.**  An action that costs more than the
   remaining request budget is not selected; there is no partial execution.
6. **Ranking is information gain per request**, then the hypothesis id, then
   the strategy's fixed rank, then the action id.  Integer arithmetic only:
   the ordering is reproducible across interpreters and restarts.

WHAT THE PLANNER DOES NOT DO.

It issues no request, mints no approval, and asserts no authority.  The
selected action carries ``requires_operator_authorization=True``; the caller
prepares it through the canonical path, which decides.  A selected action is a
*proposal*, and the decision object says so.

The action an outcome licenses is read from the hypothesis record's own
``next_actions`` table (``agent.hypothesis_ledger``), so a campaign cannot
answer an inconvenient outcome with a strategy the record never declared.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple

from agent.hypothesis_ledger import (
    HypothesisLedger, HypothesisLedgerError, HypothesisRecord,
    HypothesisStatus, NextStrategy, OutcomeKind)

__all__ = [
    "PLAN_SCHEMA_VERSION", "ACTION_SCHEMA_VERSION", "PlannerError",
    "PlannerBudget", "ExperimentAction", "PlannerDecision",
    "select_next_experiment",
]

PLAN_SCHEMA_VERSION = "bbh-adaptive-plan-v1"
ACTION_SCHEMA_VERSION = "bbh-adaptive-action-v1"

#: The fixed strategy order used as a deterministic tie-break.  Reproduction
#: comes first because it is the step closest to a demonstrated finding; a
#: first observation comes last because every other action refines evidence
#: the campaign already holds.
_STRATEGY_RANK: Mapping[str, int] = {
    NextStrategy.REPRODUCE.value: 0,
    NextStrategy.ALTERNATIVE.value: 1,
    NextStrategy.OBSERVE.value: 2,
}


class PlannerError(HypothesisLedgerError):
    """The planner was asked to plan something it cannot represent."""


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


def _digest(value: Any) -> str:
    return hashlib.sha256(
        _canonical(value).encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class PlannerBudget:
    """The remaining request budget.  A hard bound, never a suggestion."""

    remaining_requests: int
    max_cost_per_action: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.remaining_requests, int) or \
                self.remaining_requests < 0:
            raise PlannerError("remaining_requests must be non-negative")
        if not isinstance(self.max_cost_per_action, int) or \
                self.max_cost_per_action < 0:
            raise PlannerError("max_cost_per_action must be non-negative")

    def permits(self, cost: int) -> bool:
        if cost > self.remaining_requests:
            return False
        if self.max_cost_per_action and cost > self.max_cost_per_action:
            return False
        return True


@dataclass(frozen=True)
class ExperimentAction:
    """One proposed experiment.  A proposal, never an authority."""

    action_id: str
    hypothesis_id: str
    program_id: str
    capability_id: str
    strategy: str
    comparator: str = ""
    expected_information_gain: int = 1
    request_cost: int = 1
    authorization_requirements: Tuple[str, ...] = ()
    requires_operator_authorization: bool = True
    operation_fingerprint: str = ""
    dedup_key: str = ""
    rationale: str = ""
    schema_version: str = ACTION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != ACTION_SCHEMA_VERSION:
            raise PlannerError("experiment action schema mismatch")
        if self.strategy not in _STRATEGY_RANK:
            raise PlannerError(
                "only observe, alternative and reproduce are experiments; "
                "retire/request_authority/repair are not schedulable")
        if not 0 <= int(self.expected_information_gain) <= 5:
            raise PlannerError("expected_information_gain is an ordinal 0..5")
        if int(self.request_cost) < 1:
            raise PlannerError("an experiment costs at least one request")
        if not str(self.action_id).startswith("act-"):
            raise PlannerError("an action id is content-addressed")

    @property
    def score(self) -> int:
        """Information gain per request, in integer arithmetic."""
        return (int(self.expected_information_gain) * 1000) // \
            max(1, int(self.request_cost))

    def dedup_keys(self) -> Tuple[str, ...]:
        keys = []
        if self.operation_fingerprint:
            keys.append(self.operation_fingerprint)
        keys.append(self.dedup_key or self.action_id)
        return tuple(dict.fromkeys(keys))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "action_id": self.action_id,
            "hypothesis_id": self.hypothesis_id,
            "program_id": self.program_id,
            "capability_id": self.capability_id,
            "strategy": self.strategy,
            "comparator": self.comparator,
            "expected_information_gain": self.expected_information_gain,
            "request_cost": self.request_cost,
            "score": self.score,
            "authorization_requirements": list(
                self.authorization_requirements),
            "requires_operator_authorization": (
                self.requires_operator_authorization),
            "operation_fingerprint": self.operation_fingerprint,
            "dedup_key": self.dedup_key,
            "rationale": self.rationale,
        }


@dataclass(frozen=True)
class PlannerDecision:
    """One deterministic decision, with every considered row and its reason."""

    decision_id: str
    program_id: str
    selected: Optional[ExperimentAction]
    considered: Tuple[Mapping[str, Any], ...]
    reason: str
    budget_remaining: int
    no_request_issued: bool = True
    schema_version: str = PLAN_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != PLAN_SCHEMA_VERSION:
            raise PlannerError("planner decision schema mismatch")
        if not self.no_request_issued:
            raise PlannerError(
                "the planner never issues a request; no_request_issued is "
                "fixed true")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "decision_id": self.decision_id,
            "program_id": self.program_id,
            "selected": (self.selected.to_dict()
                         if self.selected is not None else None),
            "considered": [dict(row) for row in self.considered],
            "reason": self.reason,
            "budget_remaining": self.budget_remaining,
            "no_request_issued": self.no_request_issued,
        }


def _default_capability_available(capability_id: str) -> bool:
    from agent.authorized_operation_capabilities import CAPABILITY_INDEX
    return str(capability_id) in CAPABILITY_INDEX


def _default_comparator_available(capability_id: str) -> bool:
    from agent.comparison_registry import comparator_for
    return comparator_for(capability_id) is not None


def _row(hypothesis_id: str, *, action: Optional[ExperimentAction] = None,
         status: str, reason: str) -> Dict[str, Any]:
    row = {"hypothesis_id": hypothesis_id, "status": status,
           "reason": reason}
    if action is not None:
        row["action_id"] = action.action_id
        row["strategy"] = action.strategy
        row["capability_id"] = action.capability_id
        row["score"] = action.score
    return row


def _reproduction_recorded(record: HypothesisRecord) -> bool:
    return any(outcome.comparator == "independent_reproduction_v1"
               for outcome in record.outcome_history)


def _action_for(record: HypothesisRecord) -> Tuple[
        Optional[ExperimentAction], Optional[NextStrategy]]:
    """The record's own next action, or the non-schedulable strategy."""
    last = record.last_outcome
    if last is None:
        strategy = NextStrategy.OBSERVE
        comparator = ""
        capability = record.capability_id
        cost = record.request_cost
        rationale = ("the first experiment: observe the declared capability "
                     "under an exact approval")
    else:
        action = record.next_action()
        strategy = NextStrategy(action.strategy)
        if strategy in (NextStrategy.RETIRE, NextStrategy.REPAIR,
                        NextStrategy.REQUEST_AUTHORITY):
            return None, strategy
        if strategy is NextStrategy.REPRODUCE and _reproduction_recorded(record):
            return None, NextStrategy.RETIRE
        comparator = action.comparator
        capability = action.capability_id or record.capability_id
        cost = max(action.max_requests, record.request_cost)
        rationale = action.rationale or (
            "the outcome %s licenses strategy %s"
            % (last.outcome, strategy.value))
    from agent.hypothesis_ledger import derive_action_id
    action_id = derive_action_id(
        hypothesis_id=record.hypothesis_id, strategy=strategy.value,
        capability_id=capability, comparator=comparator)
    return ExperimentAction(
        action_id=action_id,
        hypothesis_id=record.hypothesis_id,
        program_id=record.program_id,
        capability_id=capability,
        strategy=strategy.value,
        comparator=comparator,
        expected_information_gain=record.information_gain,
        request_cost=cost,
        authorization_requirements=record.authorization_requirements,
        operation_fingerprint="",
        dedup_key=action_id,
        rationale=rationale,
    ), strategy


def select_next_experiment(
        ledger: HypothesisLedger, *,
        budget: PlannerBudget,
        program_id: str = "",
        capability_available: Optional[Callable[[str], bool]] = None,
        comparator_available: Optional[Callable[[str], bool]] = None,
) -> PlannerDecision:
    """Select one experiment, deterministically, or explain why none exists."""
    if not isinstance(ledger, HypothesisLedger):
        raise PlannerError("select_next_experiment takes a HypothesisLedger")
    capability_available = capability_available or _default_capability_available
    comparator_available = comparator_available or _default_comparator_available

    rows: list = []
    eligible: list = []
    for record in ledger.records():
        if program_id and record.program_id != str(program_id):
            rows.append(_row(record.hypothesis_id, status="skipped",
                             reason="another program"))
            continue
        if record.information_gain <= 0:
            rows.append(_row(record.hypothesis_id, status="skipped",
                             reason="the hypothesis estimates no information "
                                    "gain"))
            continue
        if record.status is HypothesisStatus.BLOCKED:
            rows.append(_row(record.hypothesis_id, status="blocked",
                             reason="the last experiment was blocked; the "
                                    "operator must supply the missing "
                                    "authority or test state"))
            continue
        action, strategy = _action_for(record)
        if action is None:
            if strategy is NextStrategy.RETIRE:
                rows.append(_row(
                    record.hypothesis_id, status="retired",
                    reason="the exact tested operation was undifferentiated "
                           "or already reproduced; negative knowledge is "
                           "recorded and a repeat is not scheduled"))
            elif strategy is NextStrategy.REQUEST_AUTHORITY:
                rows.append(_row(
                    record.hypothesis_id, status="blocked",
                    reason="the record asks the operator for the missing "
                           "authority; that is an input request, not an "
                           "experiment"))
            else:
                rows.append(_row(
                    record.hypothesis_id, status="blocked",
                    reason="the previous execution failed; the cause must be "
                           "repaired before a retry"))
            continue
        if record.blocking_preconditions():
            rows.append(_row(
                record.hypothesis_id, action=action, status="blocked",
                reason="; ".join(record.blocking_preconditions())))
            continue
        last = record.last_outcome
        if action.strategy == NextStrategy.ALTERNATIVE.value and last is not None:
            # An "alternative" that repeats the executed capability and
            # comparator is the same experiment under a different label.
            if action.capability_id == record.capability_id and \
                    action.comparator == last.comparator:
                rows.append(_row(
                    record.hypothesis_id, action=action, status="skipped",
                    reason="the declared alternative repeats the executed "
                           "capability and comparator; an inconclusive result "
                           "is answered by a genuinely different strategy"))
                continue
        if not capability_available(action.capability_id):
            rows.append(_row(
                record.hypothesis_id, action=action, status="skipped",
                reason="the capability is not registered in the canonical "
                       "operation catalogue"))
            continue
        if action.strategy != NextStrategy.REPRODUCE.value and \
                not comparator_available(action.capability_id):
            rows.append(_row(
                record.hypothesis_id, action=action, status="skipped",
                reason="no registered comparator can grade this capability's "
                       "observations; the experiment could not answer the "
                       "question"))
            continue
        duplicate = next(
            (key for key in action.dedup_keys() if ledger.is_executed(key)),
            "")
        if duplicate:
            rows.append(_row(
                record.hypothesis_id, action=action, status="skipped",
                reason="operation %s already ran; the ledger records it once "
                       "and the duplicate is not scheduled" % duplicate))
            continue
        if not budget.permits(action.request_cost):
            rows.append(_row(
                record.hypothesis_id, action=action, status="skipped",
                reason="the remaining budget (%d) does not permit a cost of "
                       "%d" % (budget.remaining_requests,
                               action.request_cost)))
            continue
        rows.append(_row(record.hypothesis_id, action=action,
                         status="eligible",
                         reason=action.rationale))
        eligible.append(action)

    if not eligible:
        reason = ("no experiment is eligible: every hypothesis is retired, "
                  "blocked, ungradeable, already executed, or beyond the "
                  "remaining budget")
        decision = PlannerDecision(
            decision_id="plan-" + _digest({"program_id": program_id,
                                           "rows": rows}),
            program_id=str(program_id), selected=None,
            considered=tuple(rows), reason=reason,
            budget_remaining=budget.remaining_requests)
        return decision

    def _sort_key(action: ExperimentAction) -> Tuple[int, str, int, str]:
        return (-action.score, action.hypothesis_id,
                _STRATEGY_RANK.get(action.strategy, 9), action.action_id)

    eligible.sort(key=_sort_key)
    selected = eligible[0]
    reason = ("selected %s for hypothesis %s: strategy %s, capability %s, "
              "gain %d per %d request(s)"
              % (selected.action_id, selected.hypothesis_id,
                 selected.strategy, selected.capability_id,
                 selected.expected_information_gain,
                 selected.request_cost))
    rows = [
        (dict(row, status="selected") if row.get("action_id") ==
         selected.action_id and row.get("status") == "eligible" else row)
        for row in rows]
    return PlannerDecision(
        decision_id="plan-" + _digest({
            "program_id": str(program_id),
            "selected": selected.to_dict(),
            "rows": rows}),
        program_id=str(program_id), selected=selected,
        considered=tuple(rows), reason=reason,
        budget_remaining=budget.remaining_requests)
