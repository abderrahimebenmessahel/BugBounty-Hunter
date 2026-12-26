"""Evidence-driven follow-up derivation must be reachable while running.

``derive_follow_up_pass`` was reachable only from ``_settle``'s terminal
branch, so a RUNNING campaign with retained evidence never ran it.  The live
Booking.com campaign carried 22,569 candidate edges, 27 already-approved
follow-up actions and zero derived actions, purely because its status was
``running`` rather than terminal.

What this file locks in:

* a running campaign with anchored evidence derives follow-ups without
  waiting for terminal settlement;
* the derivation is idempotent: re-running it does not duplicate actions;
* it re-runs when genuinely new evidence arrives (the anchored cursor grows);
* the derived actions are executable work that reaches the approval path;
* a parked or rate-deferred operation does not starve the derivation of the
  other eligible actions.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.campaign_scheduler import (  # noqa: E402
    CampaignScheduler, CampaignStatus, CoverageState, SchedulerCollaborators,
    SchedulerState, _anchored_observation_count,
    _full_pass_needs_derivation)
from agent.authorized_operation_capabilities import (  # noqa: E402
    CAPABILITY_INDEX)

EPOCH = 1_794_357_683.0


class _Noop(SchedulerCollaborators):
    pass


def _scheduler(tmp: Path, campaign_id: str = "camp-follow") -> CampaignScheduler:
    return CampaignScheduler(campaign_id=campaign_id, data_dir=tmp,
                             collaborators=_Noop(), clock=lambda: EPOCH)


def _plan(asset: str = "api.example.com") -> Dict[str, Any]:
    def _action(for_asset: str) -> Dict[str, Any]:
        return {
            "capability_id": "controlled_duplicate_parameter_observation",
            "resolved_inputs": {"hostname": for_asset,
                                "query_key": "search",
                                "first_value": "notes",
                                "second_value": "files",
                                "target_path": "/"},
            "objective": "observe the duplicate parameter",
            "expected_cost_requests": 1,
            "execution_class": "class_3_target_facing_execution",
            # The planner's own marker for a capability that can be pinned to
            # an exact approvable target; the derivation reads it to find the
            # baseline action.
            "pinnable": True,
            "requires_request": True,
        }

    return {"assets": [{"asset": asset, "actions": [_action(asset)]},
                       {"asset": "www.example.com",
                        "actions": [_action("www.example.com")]}],
            "budget": {"campaign_request_limit": 16,
                       "campaign_requests_spent": 0,
                       "per_asset_requests": 8,
                       "requests_per_window": 4, "window_seconds": 60.0},
            "mode": "comprehensive", "program_id": "prog-follow",
            "program_name": "Follow Up Fixture",
            "scope_fingerprint": "follow-scope",
            "schema_version": "bbh-campaign-plan-v1"}


def _with_anchor(state: SchedulerState, asset: str
                 ) -> SchedulerState:
    """Give the campaign one request-bearing observation on ``asset``."""
    from agent.campaign_scheduler import Observation
    state.observations = state.observations + (Observation(
        observation_id="obs-anchor-1", asset=asset,
        capability_id="controlled_duplicate_parameter_observation",
        kind="observation",
        statement="the authorized request retained evidence",
        provenance="operator-approved execution",
        confidence="observed", request_cost=1,
        detail={"execution_class": "class_3_target_facing_execution"}),)
    state.budgets["campaign_requests_spent"] = 1
    return state


def _actions_of(state: SchedulerState) -> List[str]:
    return [str(a.get("capability_id"))
            for asset in state.plan["assets"]
            for a in asset.get("actions") or ()]


# -- 1. reachability ---------------------------------------------------------

def test_a_running_campaign_derives_from_its_own_evidence() -> None:
    """The exact defect: running + evidence => no derivation."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        scheduler = _scheduler(tmp)
        state = scheduler.launch(_plan())
        # The campaign is RUNNING with anchored evidence -- not terminal.
        state.status = CampaignStatus.RUNNING.value
        _with_anchor(state, "api.example.com")
        scheduler._persist(state)

        reloaded = scheduler.load_state()
        assert reloaded is not None
        assert _full_pass_needs_derivation(reloaded), (
            "the derivation cursor does not recognise new anchored evidence")
        scheduler.derive_follow_up_pass(reloaded)
        actions = _actions_of(reloaded)
        # The differential follow-up is the derived second request.
        assert "controlled_duplicate_binding_differential" in actions, (
            "a running campaign with retained evidence derived nothing: %s"
            % actions)
        # And the cursor moved, so the pass will not re-run on nothing.
        assert reloaded.plan["follow_up_derived"] == \
            _anchored_observation_count(reloaded)
        assert not _full_pass_needs_derivation(reloaded)


def test_the_derivation_is_idempotent() -> None:
    """Re-running the pass must not duplicate derived actions."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        scheduler = _scheduler(tmp)
        state = scheduler.launch(_plan())
        state.status = CampaignStatus.RUNNING.value
        _with_anchor(state, "api.example.com")
        scheduler._persist(state)

        first = scheduler.load_state()
        scheduler.derive_follow_up_pass(first)
        once = _actions_of(first)
        scheduler.derive_follow_up_pass(first)
        twice = _actions_of(first)
        assert once == twice, "the pass duplicated its own actions"
        assert once.count("controlled_duplicate_binding_differential") == 1


def test_the_derivation_reruns_on_new_evidence() -> None:
    """A second retained observation on a NEW asset derives new work."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        scheduler = _scheduler(tmp)
        state = scheduler.launch(_plan())
        state.status = CampaignStatus.RUNNING.value
        _with_anchor(state, "api.example.com")
        scheduler._persist(state)

        first = scheduler.load_state()
        scheduler.derive_follow_up_pass(first)
        before = _actions_of(first)

        # A second asset's evidence arrives (a second anchor).
        _with_anchor(first, "www.example.com")
        scheduler._persist(first)
        assert _full_pass_needs_derivation(first), (
            "the cursor did not notice the new anchor")

        scheduler.derive_follow_up_pass(first)
        after = _actions_of(first)
        assert len(after) > len(before), (
            "new evidence derived no new work: %s -> %s" % (before, after))


def test_a_parked_operation_does_not_starve_the_derivation() -> None:
    """A rate-deferred park must not hide the other eligible actions."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        scheduler = _scheduler(tmp)
        state = scheduler.launch(_plan())
        state.status = CampaignStatus.RUNNING.value
        _with_anchor(state, "api.example.com")
        # The one parked operation is deferred far into the future.
        state.rate_deferred = {
            "api.example.com|controlled_duplicate_parameter_observation":
                EPOCH + 10_000.0}
        scheduler._persist(state)

        reloaded = scheduler.load_state()
        scheduler.derive_follow_up_pass(reloaded)
        # The derived action is still present and executable.
        assert "controlled_duplicate_binding_differential" in \
            _actions_of(reloaded)
        # And _next_action can still name real work despite the deferral.
        choice = scheduler._next_action(reloaded)
        assert choice is not None, (
            "the deferred operation starved every other eligible action")
