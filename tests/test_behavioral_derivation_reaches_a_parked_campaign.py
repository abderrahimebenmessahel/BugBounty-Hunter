"""The behavioural derivation must reach a PARKED campaign.

The 2026-11-04 disconnect: the behavioural follow-up derivation lives inside
``derive_follow_up_pass``, which ``_settle`` calls only when every asset is
terminal.  But ``_settle`` returns at its ``state.parked`` branch -- the normal
state once the first pass has run and the operator has not yet authorised --
before reaching that check.  A parked campaign therefore never derived it.

The symptom was a fully disconnected capability: the live Coinbase campaign
had 22 behavioural candidates named by its OWN retained response observations,
zero of them in its plan, and an empty ``behavioral_summary`` -- because
``follow_up_derived`` was already ``True`` from a pass that had run before the
behavioural block was added to it.

The fix derives on the loop's idle path (the same principle the two evidence
recoveries use), gated by its own durable flag so it is derived once and the
derivation is idempotent per record.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Mapping, Sequence

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.campaign_preparation import prepare_campaign  # noqa: E402
from agent.campaign_scheduler import (  # noqa: E402
    AssetCoverage, CampaignScheduler, SchedulerCollaborators,
    SchedulerState, StepResult)

from tests.test_automatic_issuance_refresh import (  # noqa: E402
    _fake_program, _scope_evidence)
from tests.test_stale_ledger_snapshot_recovery import (  # noqa: E402
    _scheduler_plan)


def _prepare_root(tmp: Path) -> Path:
    from tests.test_automatic_issuance_refresh import _prepare_root as prep
    return prep(tmp)


def _response_observation(root: Path, *, status: int = 200,
                          markers: Sequence[str] = ("redirect_target",
                                                    "html_document"),
                          target: str) -> Path:
    payload = {
        "schema_version": "bbh-response-observation-v1",
        "asset": "example.com",
        "program_id": "prog-refresh-fixture",
        "capability_id": "controlled_duplicate_parameter_observation",
        "target_url": target,
        "status_code": status,
        "content_type": "text/html; charset=utf-8",
        "body_length": 64,
        "body_digest": "c" * 64,
        "observation_digest": "robs-aaaaaaaaaaaaaaa2",
        "differential_signature": "dsig-2222222222222222222222",
        "authorization_id": "lauth-fixture",
        "mission_id": "msn-fixture",
        "structural_markers": list(markers),
    }
    directory = root / "response_observations"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "obs.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _anchored_state(tmp: Path, root: Path) -> SchedulerState:
    """A parked campaign whose first pass completed with retained evidence."""
    from agent.campaign_scheduler import Observation
    target = "https://example.com/next?to=https%3A%2F%2Fother.example"
    observation = Observation(
        observation_id="obs-anchored-fixture", asset="example.com",
        capability_id="controlled_duplicate_parameter_observation",
        kind="observation",
        statement="the authorized request retained evidence",
        provenance="operator-approved execution",
        confidence="observed", request_cost=1,
        detail={"execution_class": "class_3_target_facing_execution",
                "target_url": target,
                "resolved_inputs": {"query_key": "to",
                                    "target_path": "/next"},
                "evidence_classification": "verified_live"})
    state = SchedulerState(
        campaign_id="camp-fixture", program_id="prog-refresh-fixture",
        mode="chain_discovery", status="awaiting_approval",
        started_utc="", updated_utc="",
        budgets={"campaign_request_limit": 8, "campaign_requests_spent": 0},
        # The asset is parked, and the campaign has nothing schedulable:
        # exactly the state the defect hid the derivation from.
        coverage=(AssetCoverage(asset="example.com",
                                state="waiting_for_approval",
                                waiting_on="opfp-fixture"),),
        plan=_scheduler_plan(tmp),
        approvals=({"fingerprint": "opfp-fixture", "asset": "example.com",
                    "capability_id": "controlled_duplicate_parameter_"
                    "observation",
                    "status": "approved",
                    "operation": {"root": str(root),
                                  "asset": "example.com"}},),
        parked=({"opid": "opid-fixture", "asset": "example.com",
                 "capability_id": "controlled_duplicate_"
                 "parameter_observation",
                 "waiting_on": "opfp-fixture", "kind": "approval"},),
        events=(), attempts=(), observations=(observation,))

    # The first pass already ran: record its identity so the loop has
    # nothing schedulable, which is the idle state the derivation needs.
    for action in state.plan["assets"][0]["actions"]:
        identity = _identity_of(state, "example.com", action)
        if identity:
            state = state.__class__(**{
                **{f: getattr(state, f)
                   for f in state.__dataclass_fields__},
                "attempts": state.attempts + (identity,)})
    return state


def _identity_of(state: SchedulerState, asset: str,
                 action: Mapping[str, Any]) -> str:
    """The deduplication identity the scheduler would execute."""
    from agent.campaign_planner import operation_identity
    return operation_identity(
        campaign_id=state.campaign_id, asset=asset,
        capability_id=str(action.get("capability_id", "")),
        resolved_inputs=dict(action.get("resolved_inputs") or {}),
        objective=str(action.get("objective", "")),
        stage=str(action.get("stage", "initial")),
        dependencies=tuple(action.get("dependencies")
                            or action.get("depends_on") or ()),
        identity_context=str(action.get("identity_context", "")),
        contract_fingerprint=str(action.get("contract_fingerprint",
                                             "")))


def test_a_parked_campaign_derives_the_evidence_named_behaviors() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        _response_observation(
            root, target="https://example.com/next?to=https%3A%2F%2Fother"
                         ".example")
        state = _anchored_state(tmp, root)
        scheduler = CampaignScheduler(campaign_id="camp-fixture",
                                      data_dir=tmp)
        # The defeft's precondition: nothing schedulable, so the campaign
        # parks and would never reach the terminal path.
        assert scheduler._next_action(state) is None
        after = scheduler._iterate(state)
        # The derivation ran and the plan carries the derived actions.
        # The gate is the anchor COUNT it derived from, not a boolean: a
        # campaign whose evidence grows must re-derive, so one-shot would
        # strand the live Insightly campaign's 200-OK evidence.
        recorded = after.plan.get("behavioral_follow_up_derived")
        assert isinstance(recorded, int) and recorded > 0, recorded
        assert after.behavioral_summary.get("derived"), after.behavioral_summary
        actions = [a for pa in after.plan["assets"] for a in pa["actions"]
                   if a.get("behavior_class")]
        assert actions, "no behavioural follow-up reached the plan"
        # It named a DISTINCT vulnerability class from the retained marker,
        # not a response difference.
        assert any(a["behavior_class"] == "open_redirect" for a in actions)
        # And it is evidence-named: the key and path come from the
        # observation's own URL, and the value is the baseline's own,
        # distinguished -- never an invented placeholder.
        chosen = next(a for a in actions
                      if a["behavior_class"] == "open_redirect")
        resolved = chosen["resolved_inputs"]
        assert resolved["query_key"] == "to"
        assert resolved["target_path"] == "/next"
        assert resolved["second_value"] == "https://other.example"
        assert resolved["first_value"] == "https://other.example-bbh-distinct"


def test_the_derivation_is_derived_once_and_idempotent() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        _response_observation(
            root, target="https://example.com/next?to=https%3A%2F%2Fother"
                         ".example")
        state = _anchored_state(tmp, root)
        scheduler = CampaignScheduler(campaign_id="camp-fixture",
                                      data_dir=tmp)
        first = scheduler._iterate(state)
        count_after_first = sum(
            1 for pa in first.plan["assets"] for a in pa["actions"]
            if a.get("behavior_class"))
        # A later supervisor pass derives nothing new while the anchor set
        # is unchanged: the recorded count holds and the derivation is
        # idempotent per record.
        recorded = first.plan.get("behavioral_follow_up_derived")
        second = scheduler._iterate(first)
        count_after_second = sum(
            1 for pa in second.plan["assets"] for a in pa["actions"]
            if a.get("behavior_class"))
        assert count_after_second == count_after_first
        assert second.behavioral_summary == first.behavioral_summary or \
            second.plan.get("behavioral_follow_up_derived") is True


def test_an_unanchored_asset_derives_nothing_and_says_why() -> None:
    """The honest boundary: without a completed first-pass observation that
    retained derived evidence there is no baseline, and the derivation
    records that instead of fabricating one."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        _response_observation(
            root, target="https://example.com/next?to=https%3A%2F%2Fother"
                         ".example")
        state = _anchored_state(tmp, root)
        # No anchor: the observation cost nothing.
        state = state.__class__(**{
            **{f: getattr(state, f) for f in state.__dataclass_fields__},
            "observations": ()})
        scheduler = CampaignScheduler(campaign_id="camp-fixture",
                                      data_dir=tmp)
        after = scheduler._iterate(state)
        actions = [a for pa in after.plan["assets"] for a in pa["actions"]
                   if a.get("behavior_class")]
        assert not actions
        assert any("no completed first-pass observation"
                   in str(e.get("reason", ""))
                   for e in after.unresolved_transitions)
