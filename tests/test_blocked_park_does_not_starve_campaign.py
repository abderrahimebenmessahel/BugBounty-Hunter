"""A blocked park must not starve the campaign's independent work.

The module's own contract states it: "an action waiting for input or
approval never blocks independent offline work on other assets."  The
2026-11-04 defect broke exactly that.  ``_resume_parked`` handled the
parked operations in order and, on an ``AuthorizationMissing`` -- an
approved operation whose envelope was never issued, which only the
operator's two out-of-band references can supply -- it RETURNED
immediately instead of continuing to the next parked record.

One permanently-blocked park then starved the entire campaign: every
later iteration re-parked that same operation and returned before
reaching any other asset's work.  On the live Coinbase campaign this
produced ~18,000 identical iterations -- ``paradex.io`` parked on an
authorization it could never obtain, while ``tagomi.com``'s prepared
approval and every other asset's remaining work were never reached.

This file locks in the corrected behaviour:

* a blocked park records its refusal ONCE per parked operation (not once
  per pass -- the supervisor resumes the campaign many times and the same
  refusal would otherwise flood the event log), and the loop CONTINUES;
* the parked operation's approval and park record both survive, so the
  operator's issuance still resumes exactly that operation;
* independent work on other assets proceeds in the same pass.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Sequence

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.campaign_scheduler import (  # noqa: E402
    AssetCoverage, AuthorizationMissing, CampaignScheduler,
    SchedulerCollaborators, SchedulerState, StepResult, operation_fingerprint)


class BlockedThenWorking(SchedulerCollaborators):
    """A collaborator whose first target-facing operation raises
    ``AuthorizationMissing`` (the never-issued envelope) and whose second
    one succeeds -- the shape the starvation defect reversed."""

    def __init__(self) -> None:
        self.executions: list = []
        self._served = False

    def execute_target_facing(self, asset: str, action: Any,
                              context: Any) -> StepResult:
        self.executions.append({"asset": asset,
                                "capability_id": action.get(
                                    "capability_id", "")})
        if not self._served:
            self._served = True
            raise AuthorizationMissing(
                "the operation is approved but not yet authorized: issue "
                "the envelope through the existing issuance seam")
        return StepResult(
            kind="observation",
            statement="the authorized request observed the endpoint on %s"
                      % asset,
            confidence="observed", request_cost=1,
            provenance="operator-approved execution")


def _plan() -> Dict[str, Any]:
    return {"assets": [
        {"asset": "blocked.example", "actions": [
            {"capability_id": "controlled_duplicate_parameter_observation",
             "resolved_inputs": {"query_key": "search",
                                 "first_value": "notes",
                                 "second_value": "files",
                                 "target_path": "/"},
             "objective": "observe the duplicate parameter",
             "expected_cost_requests": 1, "requires_request": True,
             "pinnable": True}]},
        {"asset": "workable.example", "actions": [
            {"capability_id": "controlled_duplicate_parameter_observation",
             "resolved_inputs": {"query_key": "search",
                                 "first_value": "notes",
                                 "second_value": "files",
                                 "target_path": "/"},
             "objective": "observe the duplicate parameter",
             "expected_cost_requests": 1, "requires_request": True,
             "pinnable": True}]}]}


BLOCKED_FP = operation_fingerprint(
    "blocked.example", _plan()["assets"][0]["actions"][0])
WORKABLE_FP = operation_fingerprint(
    "workable.example", _plan()["assets"][1]["actions"][0])


def _state(clock: float) -> SchedulerState:
    return SchedulerState(
        campaign_id="camp-fixture", program_id="prog-refresh-fixture",
        mode="coverage", status="running", started_utc="", updated_utc="",
        budgets={"campaign_request_limit": 8, "campaign_requests_spent": 0},
        coverage=(AssetCoverage(asset="blocked.example"),
                  AssetCoverage(asset="workable.example")),
        plan=_plan(),
        approvals=(
            # The blocked operation: approved, and its record survives.
            {"fingerprint": BLOCKED_FP, "asset": "blocked.example",
             "capability_id": "controlled_duplicate_parameter_observation",
             "status": "approved",
             "operation": {"root": "", "asset": "blocked.example"}},
            # The workable one: approved and issuable.
            {"fingerprint": WORKABLE_FP, "asset": "workable.example",
             "capability_id": "controlled_duplicate_parameter_observation",
             "status": "approved",
             "operation": {"root": "", "asset": "workable.example"}}),
        parked=(
            {"opid": "opid-blocked", "asset": "blocked.example",
             "capability_id": "controlled_duplicate_parameter_observation",
             "waiting_on": BLOCKED_FP, "kind": "approval"},
            {"opid": "opid-workable", "asset": "workable.example",
             "capability_id": "controlled_duplicate_parameter_observation",
             "waiting_on": WORKABLE_FP, "kind": "approval"}))


def test_a_blocked_park_does_not_block_the_other_assets_work() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        collaborators = BlockedThenWorking()
        scheduler = CampaignScheduler(
            campaign_id="camp-fixture", data_dir=tmp,
            collaborators=collaborators, clock=lambda: 0.0)
        state = _state(0.0)
        resumed = scheduler._resume_parked(state)
        assert resumed is not None, \
            "the loop returned before reaching the second parked record"
        # The blocked operation is still parked, its approval intact.
        parked_assets = {str(p.get("asset")) for p in resumed.parked}
        assert "blocked.example" in parked_assets
        approval = next(a for a in resumed.approvals
                        if a.get("fingerprint") == BLOCKED_FP)
        assert approval.get("status") == "approved"
        # The independent work ran in the SAME pass.
        executed = [e["asset"] for e in collaborators.executions]
        assert "workable.example" in executed, executed
        assert any(o.kind == "observation"
                   and o.asset == "workable.example"
                   for o in resumed.observations)


def test_the_blocked_refusal_is_recorded_once_not_once_per_pass() -> None:
    """The supervisor resumes the campaign many times; the same refusal
    must not flood the event log."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        collaborators = BlockedThenWorking()
        scheduler = CampaignScheduler(
            campaign_id="camp-fixture", data_dir=tmp,
            collaborators=collaborators, clock=lambda: 0.0)
        # The first pass records it.
        state = scheduler._resume_parked(_state(0.0))
        # Rebuild the same campaign (a supervisor restart): the refusal is
        # already in the durable events, so a second pass adds none.
        rebuilt = _state(0.0)
        rebuilt.events = state.events
        rebuilt.observations = state.observations
        rebuilt.parked = state.parked
        after = scheduler._resume_parked(rebuilt)
        refusals = [e for e in after.events
                    if e.get("event") == "execution_awaiting_authorization"
                    and e.get("fingerprint") == BLOCKED_FP]
        assert len(refusals) == 1, refusals
