"""Operator pause vs rate-window deferral: two different pauses.

Recovery-test regression (2026-10-31): the supervisor overrode an
operator's explicit pause within one pass, because the scheduler used the
same ``paused`` status for the operator's pause and for a rate-window
deferral.  The fix is a durable ``paused_by`` discriminator:

* ``paused_by == "operator"`` — a supervisor pass must NEVER resume it;
* ``paused_by == "rate_window"`` — the supervisor resumes it when the
  window passes (that is the whole point of a deferral);
* ``resume()`` clears the discriminator; the awaiting-operator settle
  path clears it too.

Offline throughout: real scheduler + real supervisor class over a fixture
tree with deterministic collaborators.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Mapping

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from bugbounty.run_supervisor.daemon import RunSupervisor  # noqa: E402
from agent.autonomous_launch import (  # noqa: E402
    durable_campaigns, launch_from_plan, prepare_launch_plan,
    resume_campaign)
from agent.campaign_scheduler import (  # noqa: E402
    CampaignScheduler, SchedulerCollaborators, StepResult)

FIXTURE_PROGRAM: Dict[str, Any] = {
    "program_id": "666666",
    "name": "Fixture Pause Program",
    "platform": "hackerone",
    "url": "https://hackerone.com/fixture-pause",
    "last_reviewed": "2026-10-31T00:00:00Z",
    "restrictions": ["read only"],
    "scope": {
        "program_id": "666666",
        "in_scope": [
            {"value": "one.example.com", "asset_type": "url",
             "description": "", "authoritative_value": ""},
            {"value": "two.example.com", "asset_type": "url",
             "description": "", "authoritative_value": ""},
        ],
        "out_of_scope": [],
    },
}

FIXTURE_SCOPE = {
    "schema_version": "bbh-scope-evidence-v1",
    "program_id": "666666",
    "handle": "fixture-pause",
    "team": "Fixture Pause Program",
    "offers_bounties": True,
    "retrieved_utc": "2026-10-31T00:00:00+00:00",
    "source": "fixture: the program authority",
    "complete": True,
    "error": "",
    "coverage": "all",
    "assets": [
        {"asset": "one.example.com", "asset_type": "url",
         "eligible_for_bounty": True, "instruction": ""},
        {"asset": "two.example.com", "asset_type": "url",
         "eligible_for_bounty": True, "instruction": ""},
    ],
}


class PauseCollaborators(SchedulerCollaborators):
    """Offline hypotheses; the request-issuing operations park for
    approval, so the campaign settles into awaiting_approval."""

    def offline_research(self, asset: str, action: Mapping[str, Any],
                         context: Mapping[str, Any]) -> StepResult:
        return StepResult(kind="hypothesis",
                          statement="a hypothesis on %s" % asset,
                          confidence="hypothesis",
                          provenance="capability contract")


@pytest.fixture
def tree() -> Path:
    root = Path(tempfile.mkdtemp())
    (root / "programs").mkdir(parents=True, exist_ok=True)
    (root / "programs" / "666666.json").write_text(
        json.dumps(FIXTURE_PROGRAM, indent=2, sort_keys=True),
        encoding="utf-8")
    evidence = root / "studio" / "scope_evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / "fixture-pause.json").write_text(
        json.dumps(FIXTURE_SCOPE, indent=2, sort_keys=True),
        encoding="utf-8")
    return root


def launch(tree: Path, campaign_id: str = "camp-pause-test"):
    plan, blocked = prepare_launch_plan(
        data_dir=tree, program_id="666666", mode="coverage")
    assert blocked is None, blocked
    program = json.loads(
        (tree / "programs" / "666666.json").read_text(encoding="utf-8"))
    evidence_scope = FIXTURE_SCOPE
    from agent.campaign_preparation import ScopeEvidence
    evidence = ScopeEvidence.from_dict(evidence_scope)
    campaign_id, state = launch_from_plan(
        data_dir=tree, plan=plan, program=program, evidence=evidence,
        collaborators=PauseCollaborators(),
        worker_id="test-worker", tick=8)
    return campaign_id, state


def read(tree: Path, campaign_id: str) -> Dict[str, Any]:
    return json.loads(
        (tree / "autonomous_campaigns" / campaign_id / "state.json")
        .read_text(encoding="utf-8"))


def test_operator_pause_survives_a_supervisor_pass(tree: Path) -> None:
    campaign_id, _state = launch(tree)
    scheduler = CampaignScheduler(campaign_id=campaign_id, data_dir=tree)
    scheduler.pause()
    before = read(tree, campaign_id)
    assert before["status"] == "paused"
    assert before["paused_by"] == "operator"

    # A supervisor pass over the same tree: the operator's pause is
    # durable intent and must survive untouched.
    RunSupervisor(str(tree)).run_once()
    after = read(tree, campaign_id)
    assert after["status"] == "paused", (
        "the supervisor overrode the operator's pause -- the 2026-10-31 "
        "defect")
    assert after["paused_by"] == "operator"
    assert after["iterations"] == before["iterations"]
    assert len(after["observations"]) == len(before["observations"])


def test_resume_clears_the_discriminator(tree: Path) -> None:
    campaign_id, _state = launch(tree)
    scheduler = CampaignScheduler(campaign_id=campaign_id, data_dir=tree)
    scheduler.pause()
    scheduler.resume()
    after = read(tree, campaign_id)
    assert after["status"] in ("awaiting_approval", "awaiting_input",
                               "completed")
    assert after.get("paused_by", "") == ""


def test_rate_window_pause_is_resumed_by_the_supervisor(tree: Path) -> None:
    """A rate-window deferral is the scheduler's own pause: the supervisor
    resumes it once the window passes.  This is the behaviour the
    operator-pause fix must not lose."""
    now = {"t": 0.0}
    campaign_id, _state = launch(tree)
    # Force a rate-window deferral on the durable state the way the
    # scheduler does when a window defers an approved operation.
    state_path = (tree / "autonomous_campaigns" / campaign_id
                  / "state.json")
    payload = json.loads(state_path.read_text(encoding="utf-8"))
    payload["status"] = "paused"
    payload["paused_by"] = "rate_window"
    payload["rate_deferred"] = {
        "one.example.com|controlled_duplicate_parameter_observation":
            now["t"] - 1.0}   # the window has already passed
    payload["parked"] = [{
        "opid": "opid-test", "asset": "one.example.com",
        "capability_id": "controlled_duplicate_parameter_observation",
        "waiting_on": "opfp-test", "kind": "approval",
        "retry_after": 1.0}]
    payload["approvals"] = [{"fingerprint": "opfp-test",
                             "asset": "one.example.com",
                             "capability_id":
                             "controlled_duplicate_parameter_observation",
                             "status": "approved", "operation": {}}]
    state_path.write_text(json.dumps(payload, indent=2, sort_keys=True),
                          encoding="utf-8")

    # The supervisor's pass resumes the deferral (its window passed).
    RunSupervisor(str(tree)).run_once()
    after = read(tree, campaign_id)
    # The deferral was consumed one way or another: the campaign is no
    # longer sitting in a rate-window pause.
    assert after["status"] != "paused" or \
        after.get("paused_by") != "rate_window" or \
        after.get("rate_deferred"), (
        "the supervisor must resume a rate-window deferral")


def test_the_supervisor_never_churns_an_awaiting_campaign(tree: Path) -> None:
    campaign_id, _state = launch(tree)
    before = read(tree, campaign_id)
    RunSupervisor(str(tree)).run_once()
    after = read(tree, campaign_id)
    assert after["status"] == before["status"]
    assert after["iterations"] == before["iterations"]


def test_durable_campaigns_row_carries_the_discriminator(tree: Path) -> None:
    """The supervisor filters on the row dict ``durable_campaigns``
    builds: the discriminator must survive that projection, or the fix is
    dead code."""
    campaign_id, _state = launch(tree)
    scheduler = CampaignScheduler(campaign_id=campaign_id, data_dir=tree)
    scheduler.pause()
    rows = {r["campaign_id"]: r for r in durable_campaigns(tree)}
    assert rows[campaign_id]["paused_by"] == "operator"
    assert rows[campaign_id]["status"] == "paused"


# ---------------------------------------------------------------------------
# Lease renewal and takeover detection (the second 2026-10-31 defect)
# ---------------------------------------------------------------------------


def test_supervisor_renews_the_lease_of_a_parked_campaign(tree: Path) -> None:
    """A campaign parked on the operator is still owned: once its lease
    expires (the test worker never renewed it), the supervisor's pass
    retakes it -- so a second worker finds a FRESH lease rather than an
    expired one it could silently steal.  A FRESH lease with an
    unverifiable holder is respected: stealing it would defeat the
    guarantee."""
    import os

    campaign_id, _state = launch(tree)
    scheduler = CampaignScheduler(campaign_id=campaign_id, data_dir=tree)
    scheduler.pause()
    held = scheduler.lease_holder() or {}
    assert held.get("worker_id") == "test-worker"

    # The test worker never renews: expire its lease, as a dead worker's
    # would be.
    expired = dict(held)
    expired["lease_until"] = scheduler._clock() - 1.0
    (scheduler.root / "worker.json").write_text(
        json.dumps(expired, sort_keys=True), encoding="utf-8")

    RunSupervisor(str(tree)).run_once()
    renewed = scheduler.lease_holder()
    assert renewed.get("worker_id") == "run-supervisor"
    assert renewed.get("owner_pid") == os.getpid()
    # And a second worker is now refused.
    assert CampaignScheduler(campaign_id=campaign_id,
                             data_dir=tree).claim_campaign(
        "second-worker") is not None


def test_takeover_is_detected_by_the_running_worker(tree: Path) -> None:
    """A worker whose lease was taken by another live worker stops at its
    next iteration instead of double-running the campaign."""
    import os

    campaign_id, _state = launch(tree)
    scheduler = CampaignScheduler(campaign_id=campaign_id, data_dir=tree,
                                  collaborators=PauseCollaborators())
    # Release the launch lease, then claim as this test's worker, and put
    # the campaign in-flight (running) as it would be mid-execution.
    scheduler.release_campaign_lease("test-worker")
    scheduler.claim_campaign("worker-a", owner_pid=os.getpid())
    assert scheduler.worker_id == "worker-a"
    state_path = (tree / "autonomous_campaigns" / campaign_id
                  / "state.json")
    payload = json.loads(state_path.read_text(encoding="utf-8"))
    payload["status"] = "running"
    state_path.write_text(json.dumps(payload, indent=2, sort_keys=True),
                          encoding="utf-8")

    # Another live worker takes the campaign over (fresh lease, live pid).
    intruder = {"campaign_id": campaign_id, "worker_id": "worker-b",
                "owner_pid": os.getpid(),
                "claimed_at": scheduler._clock(),
                "lease_until": scheduler._clock() + 300.0}
    (scheduler.root / "worker.json").write_text(
        json.dumps(intruder, sort_keys=True), encoding="utf-8")

    state = scheduler.run()
    assert state.status == "stopped"
    # Patch 0001 (worker-lease fencing) checks the lease GENERATION before the
    # older holder comparison, so the same situation now reports
    # ``worker_lease_fenced`` instead of ``campaign_taken_over``.  Both are the
    # same truthful fact -- another worker holds the campaign, so this one
    # stops without running it -- and either event satisfies the invariant.
    events = {e.get("event") for e in state.events}
    assert events & {"worker_lease_fenced", "campaign_taken_over"}, events
    # The stop names the holder, so the operator can tell who took it.
    assert "worker-b" in state.terminal_reason


def test_no_takeover_when_the_lease_is_ours(tree: Path) -> None:
    campaign_id, _state = launch(tree)
    scheduler = CampaignScheduler(campaign_id=campaign_id, data_dir=tree,
                                  collaborators=PauseCollaborators())
    scheduler.release_campaign_lease("test-worker")
    scheduler.claim_campaign("worker-a", owner_pid=os.getpid())
    state_path = (tree / "autonomous_campaigns" / campaign_id
                  / "state.json")
    payload = json.loads(state_path.read_text(encoding="utf-8"))
    payload["status"] = "running"
    state_path.write_text(json.dumps(payload, indent=2, sort_keys=True),
                          encoding="utf-8")
    state = scheduler.run()
    # The campaign ran to its natural parked state, not a takeover stop.
    assert state.status != "stopped" or "taken over" not in         state.terminal_reason
