"""The stale-ledger-snapshot misclassification, and its repair.

The second shape of the retention-misclassification defect, found on the
live Coinbase campaign on 2026-11-02:

* an operation executed and produced a durable response observation
  (a real 200/text-html record under the root's
  ``response_observations/``), and its ledger recorded
  ``evidence_retained``;
* the campaign's ledger-recovery absorption read the ledger BEFORE that
  ``evidence_retained`` event landed, so it classified the absorbed
  execution ``inconclusive``;
* the absorption's idempotence guard -- which is correct for the normal
  case -- then blocked the accurate record from ever being absorbed, so
  the misclassification became permanent;
* and a permanent ``inconclusive`` anchor is indistinguishable from "the
  baseline never completed", so the differential derivation refused to
  derive a second request for that asset and recorded it as unresolved.

The repair is the repair bot's own recovery: the record names its
``ledger_root``, the durable ledger now DOES name a retention, so the
recovery re-reads the ledger and corrects the record.  A ledger that
never names a retention is left exactly as it is -- the repair never
manufactures evidence.

Offline throughout.
"""

from __future__ import annotations

import dataclasses
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.campaign_preparation import prepare_campaign  # noqa: E402
from agent.campaign_scheduler import (  # noqa: E402
    AssetCoverage, CampaignScheduler, Observation, SchedulerState)

from tests.test_automatic_issuance_refresh import (  # noqa: E402
    _fake_program, _prepare_root)

TARGET = "https://example.com/?search=notes&search=files"


def _scheduler_plan(tmp: Path) -> Dict[str, Any]:
    """The minimum durable plan a scheduler pass over this asset needs."""
    return {"assets": [{"asset": "example.com", "actions": [
        {"capability_id": "controlled_duplicate_parameter_observation",
         "resolved_inputs": {"hostname": "example.com",
                             "query_key": "search",
                             "first_value": "notes",
                             "second_value": "files",
                             "target_path": "/"},
         "objective": "observe the duplicate parameter",
         "expected_cost_requests": 1,
         "requires_request": True,
         "pinnable": True}]}],
            "budget": {"campaign_request_limit": 4,
                       "campaign_requests_spent": 0,
                       "per_asset_requests": 4},
            "mode": "chain_discovery", "program_id": "prog-refresh-fixture",
            "program_name": "Refresh Fixture",
            "scope_fingerprint": "fixture-scope",
            "schema_version": "bbh-campaign-plan-v1"}


def _ledger_with_events(root: Path, kinds: Sequence[str]) -> None:
    """A durable Phase 31 ledger under a root, with the named event kinds."""
    campaign_dir = root / "campaign_manager" / "camp-fixture"
    campaign_dir.mkdir(parents=True, exist_ok=True)
    from agent.campaign_manager import CampaignLedger
    issued_path = root / "issued_context.json"
    issued = json.loads(issued_path.read_text(encoding="utf-8")) \
        if issued_path.is_file() else {}
    issued.update({"campaign_id": "camp-fixture", "target_url": TARGET})
    issued_path.write_text(json.dumps(issued), encoding="utf-8")
    from tests.fixtures.campaign_records import ensure_campaign_record
    ledger_fingerprint = ensure_campaign_record(root, "camp-fixture")
    ledger = CampaignLedger(root / "campaign_manager", "camp-fixture")
    ledger.append(kind="created", recorded_epoch=int(time.time()),
                  detail={}, campaign_fingerprint=ledger_fingerprint)
    for kind in kinds:
        ledger.append(
            kind=kind, recorded_epoch=int(time.time()),
            detail={"target_url": TARGET} if kind == "executing" else {
                "authorization_id": "lauth-fixture",
                "mission_id": "msn-fixture", "observation_count": 0},
            campaign_fingerprint=ledger_fingerprint)


def _absorbed_snapshot_observation(root: Path) -> Observation:
    """The record a stale-ledger-snapshot absorption produced."""
    return Observation(
        observation_id="obs-stale-snapshot-fixture",
        asset="example.com",
        capability_id="controlled_duplicate_parameter_observation",
        kind="inconclusive",
        statement="the authorized request completed (absorbed from the "
                  "durable ledger)",
        provenance="authorized execution (ledger absorption)",
        confidence="derived",
        request_cost=1,
        detail={"execution_class": "class_3_target_facing_execution",
                "target_url": TARGET,
                "ledger_root": str(root),
                "absorption": "recovered from the durable Phase 31 ledger"})


def _state(tmp: Path, observation: Observation, plan: Dict[str, Any],
           coverage: Sequence[AssetCoverage] = ()) -> SchedulerState:
    return SchedulerState(
        campaign_id="camp-fixture", program_id="prog-refresh-fixture",
        mode="chain_discovery", status="running", started_utc="",
        updated_utc="", plan=plan, coverage=tuple(coverage), budgets={},
        events=(), attempts=(), observations=(observation,))


def _derive(state: SchedulerState) -> Dict[str, Any]:
    from agent.differential_follow_up import derive_differential_follow_up
    return derive_differential_follow_up(
        state, capability_id="controlled_duplicate_binding_differential",
        ceiling=2, spec_capability="controlled_duplicate_parameter_observation")


# ---------------------------------------------------------------------------


def test_ledger_now_retains_reads_the_durable_ledger() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = tmp / "root-a"
        root.mkdir()
        _ledger_with_events(root, ("executing", "evidence_retained"))
        assert CampaignScheduler._ledger_now_retains(str(root)) is True
        empty = tmp / "root-b"
        empty.mkdir()
        _ledger_with_events(empty, ("executing",))
        assert CampaignScheduler._ledger_now_retains(str(empty)) is False
        assert CampaignScheduler._ledger_now_retains("") is False
        assert CampaignScheduler._ledger_now_retains(
            str(tmp / "nothing")) is False


def test_repair_bot_reclassifies_a_stale_snapshot_observation() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        _ledger_with_events(root, ("executing", "evidence_retained"))
        observation = _absorbed_snapshot_observation(root)
        state = _state(tmp, observation, _scheduler_plan(tmp))
        scheduler = CampaignScheduler(campaign_id="camp-fixture",
                                      data_dir=tmp)
        assert scheduler._reclassify_retained_observations(state) == 1
        repaired = state.observations[0]
        assert repaired.kind == "observation"
        assert repaired.confidence == "observed"
        assert repaired.detail.get("evidence_classification") == \
            "verified_live"
        assert repaired.detail.get("supported") is True
        assert repaired.detail.get(
            "reclassified_from_stale_ledger_snapshot") is True
        assert any(e.get("event") == "observation_reclassified"
                   for e in state.events)
        # Idempotent: the repair never runs twice on one record.
        assert scheduler._reclassify_retained_observations(state) == 0
        assert state.observations[0].kind == "observation"


def test_repair_bot_leaves_a_genuinely_incomplete_execution_alone() -> None:
    """A ledger that never names a retention is a genuinely
    not-retained execution: the record stays as it is.  The repair never
    manufactures evidence."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        _ledger_with_events(root, ("executing",))
        observation = _absorbed_snapshot_observation(root)
        state = _state(tmp, observation, _scheduler_plan(tmp))
        scheduler = CampaignScheduler(campaign_id="camp-fixture",
                                      data_dir=tmp)
        assert scheduler._reclassify_retained_observations(state) == 0
        assert state.observations[0].kind == "inconclusive"
        assert not any(e.get("event") == "observation_reclassified"
                       for e in state.events)


def test_repaired_snapshot_observation_anchors_the_differential() -> None:
    """The consequence that matters: once the stale-snapshot record is
    repaired, the differential derivation anchors on the asset's own
    baseline instead of recording the asset as unresolved."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        _ledger_with_events(root, ("executing", "evidence_retained"))
        observation = _absorbed_snapshot_observation(root)
        state = _state(
            tmp, observation, _scheduler_plan(tmp),
            coverage=(AssetCoverage(asset="example.com",
                                    state="partially_assessed"),))
        scheduler = CampaignScheduler(campaign_id="camp-fixture",
                                      data_dir=tmp)
        scheduler._reclassify_retained_observations(state)
        derived = _derive(state)
        assert derived["derived"] == 1, derived
        assert derived["no_anchor"] == 0
        # The derived action carries the anchored asset's own baseline.
        action = next(a for pa in state.plan["assets"] for a in
                      pa["actions"]
                      if a.get("capability_id") ==
                      "controlled_duplicate_binding_differential")
        assert action["resolved_inputs"]["first_value"] == "files"
        assert action["resolved_inputs"]["second_value"] == "notes"


def test_unrepaired_snapshot_leaves_the_asset_unresolved() -> None:
    """The control: without the repair the same state derives nothing and
    records the honest unresolved reason -- which is why the defect
    blocked a pair rather than fabricating one."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        _ledger_with_events(root, ("executing", "evidence_retained"))
        observation = _absorbed_snapshot_observation(root)
        state = _state(
            tmp, observation, _scheduler_plan(tmp),
            coverage=(AssetCoverage(asset="example.com",
                                    state="partially_assessed"),))
        derived = _derive(state)
        assert derived["derived"] == 0
        assert derived["no_anchor"] == 1
        assert any("not completed with retained evidence"
                   in str(entry.get("reason", ""))
                   for entry in state.unresolved_transitions)


def test_the_loop_converges_the_repair_without_a_resume() -> None:
    """The repair reaches a live loop, not only the resume path.

    A campaign resumed by a process carrying an older module -- or one
    whose ledger keeps growing across supervisor restarts -- never reaches
    the resume-time recovery again.  The loop runs the recovery itself
    whenever the campaign would otherwise have nothing to schedule: that
    is the only moment it can change the outcome, and both recoveries are
    idempotent per record so repeating them is harmless.

    The once-per-campaign durable flag this replaced was NOT equivalent:
    a supervisor-driven campaign only ever calls ``run()``, never
    ``resume()``, so the flag let the recovery run exactly once across
    every later supervisor pass and then never again -- and a durable
    ledger that kept growing stayed un-absorbed forever."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        _ledger_with_events(root, ("executing", "evidence_retained"))
        observation = _absorbed_snapshot_observation(root)
        plan = _scheduler_plan(tmp)
        state = SchedulerState(
            campaign_id="camp-fixture", program_id="prog-refresh-fixture",
            mode="chain_discovery", status="running", started_utc="",
            updated_utc="", plan=plan, coverage=(), budgets={}, events=(),
            attempts=(), observations=(observation,))
        scheduler = CampaignScheduler(campaign_id="camp-fixture",
                                      data_dir=tmp)
        before = state.observations[0]
        assert before.kind == "inconclusive"
        state = scheduler._iterate(state)
        after = next(o for o in state.observations
                     if o.observation_id == before.observation_id)
        assert after.kind == "observation", after.kind
        assert after.detail.get("evidence_classification") == "verified_live"
        # There is no once-per-campaign flag to consult: the recovery is
        # triggered by idleness, and it is idempotent per record, so the
        # corrected record survives any number of later passes unchanged.
        assert not state.plan.get("evidence_convergence_done")
        again = scheduler._iterate(state)
        same = next(o for o in again.observations
                    if o.observation_id == before.observation_id)
        assert same.kind == "observation"
        assert same.detail.get("evidence_classification") == "verified_live"
        # Re-classification adds nothing on a second pass.
        assert len(again.observations) == len(state.observations)
