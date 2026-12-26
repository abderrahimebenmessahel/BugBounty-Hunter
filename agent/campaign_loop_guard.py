"""A no-progress guard for a campaign that keeps passing without changing.

The live journal evidence: 140,061 ``iteration`` rows, 136,701
``resumable_park_pending`` rows and 47,940 ``rate_limited_approved`` rows,
against 299 completed actions.  The scheduler had a durable checkpoint but no
breaker that said "this pass changed nothing, and neither did the last
hundred"; the supervisor kept resuming it.

This module is the breaker as a *focused* collaborator.  It reads a
``SchedulerState`` (duck-typed, so the canonical scheduler is not imported or
edited), builds a progress snapshot that ignores the iteration counter, and
after N identical passes returns a verdict.  The caller may then park the
campaign; :meth:`CampaignLoopGuard.park` sets a terminal, reviewable state so
the supervisor cannot resume it automatically.

It never deletes an event, an observation or an unresolved blocker.  A
campaign with the same evidence but a growing budget is not stuck; a campaign
with a new observation, a new park or a new request is not stuck.  Only a
state that genuinely did not change is.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from typing import Any, Dict, Iterable, Mapping, Optional, Tuple

from agent.state_hygiene import (
    NoProgressDetector, NoProgressVerdict, ProgressSnapshot,
)

__all__ = ["CampaignLoopGuard", "snapshot_from_state",
           "validate_loop_guard_contract"]

LOOP_GUARD_SCHEMA_VERSION = "bbh-campaign-loop-guard-v1"

#: Statuses that mean a human or a terminal outcome is in control.  Waiting
#: there is not a spin: the campaign is not passing on its own.
_INTENTIONAL_PARK_STATUSES = frozenset({
    "awaiting_input", "awaiting_approval", "completed", "blocked",
    "stopped", "budget_exhausted",
})


def _get(source: Any, name: str, default: Any = None) -> Any:
    if isinstance(source, Mapping):
        return source.get(name, default)
    return getattr(source, name, default)


def _digest(value: Any) -> str:
    try:
        payload = json.dumps(value, sort_keys=True, default=str,
                             separators=(",", ":"))
    except (TypeError, ValueError):
        payload = repr(value)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _coverage_digest(state: Any) -> str:
    rows = []
    for coverage in _get(state, "coverage", ()) or ():
        rows.append({
            "asset": _get(coverage, "asset", ""),
            "state": _get(coverage, "state", ""),
            "capabilities": list(_get(coverage, "capabilities_assessed", ()) or ()),
            "requests": int(_get(coverage, "requests_spent", 0) or 0),
            "observations": list(_get(coverage, "observations", ()) or ()),
            "findings": list(_get(coverage, "findings", ()) or ()),
            "last_outcome": _get(coverage, "last_outcome", ""),
            "failure_class": _get(coverage, "failure_class", ""),
            "waiting_on": _get(coverage, "waiting_on", ""),
            "note": _get(coverage, "note", ""),
        })
    rows.sort(key=lambda row: row["asset"])
    return _digest(rows)


def _pending_approvals(state: Any) -> Tuple[int, str]:
    pending = [
        {
            "fingerprint": _get(approval, "fingerprint", ""),
            "status": _get(approval, "status", ""),
            "reference_length": _get(approval, "reference_length", 0),
        }
        for approval in (_get(state, "approvals", ()) or ())
        if str(_get(approval, "status", "")) == "pending"
    ]
    pending.sort(key=lambda row: str(row.get("fingerprint", "")))
    return len(pending), _digest(pending)


def _pending_inputs(state: Any) -> int:
    parked = 0
    for entry in _get(state, "parked", ()) or ():
        if str(_get(entry, "waiting_on", "")) or \
                str(_get(entry, "failure_class", "")) == \
                "awaiting_operator_input":
            parked += 1
    return parked + len(_get(state, "input_requests", ()) or ())


def snapshot_from_state(state: Any) -> ProgressSnapshot:
    """Build the breaker's snapshot from a scheduler state (duck-typed)."""
    budgets = _get(state, "budgets", {}) or {}
    plan = _get(state, "plan", {}) or {}
    assets = []
    for asset in (plan.get("assets") or []) if isinstance(plan, Mapping) else []:
        actions = []
        for action in asset.get("actions") or []:
            actions.append({
                "capability_id": action.get("capability_id", ""),
                "execution_class": action.get("execution_class", ""),
                "target": action.get("target", ""),
                "status": action.get("status", ""),
            })
        actions.sort(key=lambda item: json.dumps(item, sort_keys=True))
        assets.append({"asset": asset.get("asset", ""), "actions": actions})
    assets.sort(key=lambda item: item["asset"])
    pending_approval_count, pending_approval_digest = _pending_approvals(state)
    return ProgressSnapshot(
        iteration=int(_get(state, "iterations", 0) or 0),
        status=str(_get(state, "status", "") or ""),
        coverage_digest=_coverage_digest(state),
        evidence_count=len(_get(state, "observations", ()) or ()),
        pending_inputs=_pending_inputs(state),
        pending_approvals=pending_approval_count,
        pending_approvals_digest=pending_approval_digest,
        requests_spent=int(budgets.get("campaign_requests_spent", 0) or 0),
        plan_digest=_digest(assets),
    )


class CampaignLoopGuard:
    """Observe scheduler passes and expose a truthful stale-loop verdict."""

    def __init__(self, *, max_identical: int = 12, window: int = 64,
                 detector: Optional[NoProgressDetector] = None) -> None:
        self._detector = detector or NoProgressDetector(
            max_identical=max_identical, window=window)

    def observe(self, state: Any) -> NoProgressVerdict:
        status = str(_get(state, "status", "") or "")
        paused_by = str(_get(state, "paused_by", "") or "")
        if status in _INTENTIONAL_PARK_STATUSES or (
                status == "paused" and paused_by == "operator"):
            # A campaign waiting for the operator, or already terminal, is
            # not passing on its own.  Counting its unchanged state as a spin
            # would turn a legitimate park into a blocked campaign.
            self._detector.reset()
            return NoProgressVerdict(
                stuck=False, identical_passes=0,
                reason=("the campaign is intentionally parked or terminal; "
                        "waiting is not a spin"),
                recommended_action="continue")
        snapshot = snapshot_from_state(state)
        if status == "paused" and paused_by == "rate_window":
            # A rate-window pass is an active wait: the campaign resumes
            # itself, so repeated identical deferrals are a spin candidate.
            snapshot = replace(snapshot, status="running")
        return self._detector.observe(snapshot)

    def park(self, state: Any, verdict: NoProgressVerdict,
             *, terminal: bool = True) -> Dict[str, Any]:
        """Park or block a stuck campaign, preserving every record.

        ``terminal=True`` sets ``status="blocked"`` so the supervisor's
        auto-resume cannot pick the campaign up again; the operator sees the
        reason and can resume it explicitly.  ``terminal=False`` uses a
        paused state for a caller that will resume it itself.
        """
        if not verdict.stuck:
            return {"schema_version": LOOP_GUARD_SCHEMA_VERSION,
                    "parked": False, "reason": "the campaign is making progress",
                    "verdict": verdict.to_dict()}
        if isinstance(state, Mapping):
            raise TypeError("park needs the mutable scheduler state object")
        state.status = "blocked" if terminal else "paused"
        state.paused_by = "no_progress"
        state.terminal_reason = verdict.reason
        summary = {
            "schema_version": LOOP_GUARD_SCHEMA_VERSION,
            "parked": True,
            "terminal": bool(terminal),
            "status": state.status,
            "paused_by": state.paused_by,
            "reason": verdict.reason,
            "identical_passes": verdict.identical_passes,
            "first_iteration": verdict.first_iteration,
            "last_iteration": verdict.last_iteration,
            "authorization_implied": False,
        }
        return summary

    def status(self) -> Dict[str, Any]:
        return {"schema_version": LOOP_GUARD_SCHEMA_VERSION,
                "history": [list(pair) for pair in self._detector.history],
                "authorization_implied": False}


def validate_loop_guard_contract() -> Tuple[str, ...]:
    """Self-check: an unchanged state trips; a changed one resets."""
    violations = []
    guard = CampaignLoopGuard(max_identical=3)

    class _State:
        iterations = 0
        status = "running"
        coverage = ()
        observations = ()
        parked = ()
        input_requests = ()
        approvals = ()
        budgets = {"campaign_requests_spent": 1}
        plan = {"assets": [{"asset": "example.com", "actions": []}]}

    state = _State()
    verdict = None
    for index in range(1, 4):
        state.iterations = index
        verdict = guard.observe(state)
    if verdict is None or not verdict.stuck:
        violations.append("an unchanged campaign did not trip the guard")
    state.observations = ({"observation_id": "new"},)
    if guard.observe(state).stuck:
        violations.append("a new observation did not reset the guard")
    state.status = "running"
    state.budgets = {"campaign_requests_spent": 2}
    if guard.observe(state).stuck:
        violations.append("a growing budget did not reset the guard")
    return tuple(violations)
