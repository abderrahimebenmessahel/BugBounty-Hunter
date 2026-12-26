"""The run supervisor drives autonomous campaigns: the durable lifecycle.

Directive (master engineering mission, §3): long-running campaigns must be
durable, observable, resumable and recoverable through the **existing** run
supervisor -- not a second supervisor, and not one long HTTP request.

These tests prove, offline, against a fixture program:

* a launch request is a durable file under the supervisor's own protocol,
  claimed exactly once (the move is the claim);
* the supervisor's pass drives the existing planner and scheduler in a
  bounded tick, so it yields and resumes;
* a campaign waiting for the operator does not churn on later passes;
* two workers never run the same campaign (the durable lease refuses);
* a process restart recovers progress without duplicating work;
* the heartbeat reports the campaigns honestly (offline vs online, and
  the waiting/active counts);
* an interrupted campaign resumes from its durable checkpoint;
* a launch for a program that cannot be planned is logged and never
  fabricated.

No test contacts a live target: the suite runs under the project's
loopback-only guard, and the launch request names a fixture program.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from bugbounty.run_supervisor import state as supervisor_state  # noqa: E402
from bugbounty.run_supervisor.daemon import (  # noqa: E402
    CAMPAIGN_TICK_ITERATIONS, RunSupervisor)
from agent.campaign_planner import (  # noqa: E402
    credential_execution_consumable)

FIXTURE_PROGRAM: Dict[str, Any] = {
    "program_id": "999999",
    "name": "Fixture Research Program",
    "platform": "hackerone",
    "url": "https://hackerone.com/fixture-research",
    "last_reviewed": "2026-10-28T00:00:00Z",
    "restrictions": ["read only"],
    "scope": {
        "program_id": "999999",
        "in_scope": [
            {"value": "app.example.com", "asset_type": "url",
             "description": "", "authoritative_value": ""},
            {"value": "api.example.com", "asset_type": "url",
             "description": "", "authoritative_value": ""},
        ],
        "out_of_scope": [],
    },
}

FIXTURE_SCOPE = {
    "schema_version": "bbh-scope-evidence-v1",
    "program_id": "999999",
    "handle": "fixture-research",
    "team": "Fixture Research Program",
    "offers_bounties": True,
    "retrieved_utc": "2026-10-28T00:00:00+00:00",
    "source": "fixture: the program authority",
    "complete": True,
    "error": "",
    "coverage": "all",
    "assets": [
        {"asset": "app.example.com", "asset_type": "url",
         "eligible_for_bounty": True, "instruction": ""},
        {"asset": "api.example.com", "asset_type": "url",
         "eligible_for_bounty": True, "instruction": ""},
    ],
}


@pytest.fixture
def tree() -> Path:
    root = Path(tempfile.mkdtemp())
    (root / "programs").mkdir(parents=True, exist_ok=True)
    (root / "programs" / "999999.json").write_text(
        json.dumps(FIXTURE_PROGRAM, indent=2, sort_keys=True),
        encoding="utf-8")
    evidence = root / "studio" / "scope_evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / "fixture-research.json").write_text(
        json.dumps(FIXTURE_SCOPE, indent=2, sort_keys=True),
        encoding="utf-8")
    return root


def queue_launch(root: Path, mode: str = "coverage",
                 request_id: str = "launch-0001") -> Any:
    request = supervisor_state.LaunchRequest(
        request_id=request_id, requested_by="test", program_id="999999",
        mode=mode, created_epoch=int(time.time()))
    supervisor_state.write_launch_request(root, request)
    return request


def campaigns(root: Path):
    from agent.autonomous_launch import durable_campaigns
    return durable_campaigns(root)


# ---------------------------------------------------------------------------
# The durable launch protocol
# ---------------------------------------------------------------------------


def test_launch_request_is_durable_and_claimed_once(tree: Path) -> None:
    queue_launch(tree)
    assert [r.request_id for r in
            supervisor_state.list_launch_requests(tree)] == ["launch-0001"]
    supervisor = RunSupervisor(str(tree))
    supervisor.run_once()
    # The claim is the move: no request waits, and the taken record exists.
    assert supervisor_state.list_launch_requests(tree) == ()
    taken = list((tree / "orchestration" / "launch_requests" / "taken")
                 .glob("*.json"))
    assert len(taken) == 1
    # The campaign exists and is durable from the first pass.
    rows = campaigns(tree)
    assert len(rows) == 1
    assert rows[0]["campaign_id"].startswith("camp-coverage-")
    assert (tree / "autonomous_campaigns" /
            rows[0]["campaign_id"] / "state.json").is_file()


def test_supervisor_drives_the_existing_planner_and_scheduler(tree: Path) -> None:
    """The supervisor adds no engine of its own: the campaign it drives is
    the same durable scheduler state the GUI and the CLI write and read."""
    queue_launch(tree)
    RunSupervisor(str(tree)).run_once()
    rows = campaigns(tree)
    state_payload = json.loads((tree / "autonomous_campaigns" /
                                rows[0]["campaign_id"] /
                                "state.json").read_text(encoding="utf-8"))
    assert state_payload["schema_version"] == "bbh-campaign-scheduler-v1"
    assert state_payload["program_id"] == "999999"
    # The bounded tick ran offline research first and reached the operator's
    # exact-approval boundary for the public-surface discovery operation.
    # The provenance increment removed the generic input questions: a
    # capability whose inputs no authorized evidence names is blocked, not
    # asked as a placeholder, so the first pass produces NO operator input
    # request and exactly the approvals the evidence supports.
    pending_inputs = [r for r in state_payload["input_requests"]
                      if r.get("status") == "pending"]
    assert pending_inputs == [], (
        "the first pass must not fan out placeholder input questions")
    approvals = state_payload["approvals"]
    pending_approvals = [a for a in approvals if a.get("status") == "pending"]
    assert pending_approvals, "the campaign reached no approval boundary"
    assert any(a.get("capability_id") ==
               "controlled_public_surface_observation"
               for a in pending_approvals), (
        "the only request-issuing operation should be the evidence-grounded "
        "public-surface discovery")
    observations = state_payload["observations"]
    assert observations, "the offline research must have run"
    # The invariant is that a ZERO-COST hypothesis observation exists, not
    # which execution class recorded it: a capability whose inputs the
    # operator must supply is class_2 and now records its offline hypothesis
    # before parking, because waiting for an input must not stop the
    # campaign's knowledge from growing.
    executed = [o for o in observations
                if int(o.get("request_cost") or 0) == 0
                and str(o.get("kind", "")) == "hypothesis"]
    assert executed, (
        "no zero-cost hypothesis observation: the offline research did not "
        "run, so the discovery layer is starved")
    # Every iteration is inside the bounded tick passes plus the extra
    # settle/credential-boundary iterations.  The exact planner step count
    # is not the invariant; unbounded churn is.
    assert state_payload["iterations"] <= CAMPAIGN_TICK_ITERATIONS * 4


def test_one_supervisor_pass_bounds_the_initial_launch_to_the_tick(
        tree: Path, monkeypatch) -> None:
    """The tick must bound the FIRST pass, not only a follow-up pass.

    ``CampaignScheduler.launch`` ends with ``run(max_iterations=tick)``, so a
    caller that omits ``tick`` makes the scheduler fall back to its own
    module-wide bound (200) and then runs a second, separately bounded pass on
    top of it.  That let one supervisor tick execute up to
    ``max_iterations + tick`` iterations -- the opposite of the bounded pass
    the supervisor relies on to yield control.

    ``iterations <= CAMPAIGN_TICK_ITERATIONS * 4`` cannot catch this: a
    campaign that parks at the operator's boundary stops the loop early and
    never approaches the larger bound.  The bound actually passed to ``run``
    is the thing that has to be asserted.
    """
    from agent.campaign_scheduler import CampaignScheduler

    bounds = []
    real_run = CampaignScheduler.run

    def recording_run(self, *, max_iterations=None):
        bounds.append(max_iterations)
        return real_run(self, max_iterations=max_iterations)

    monkeypatch.setattr(CampaignScheduler, "run", recording_run)
    queue_launch(tree)
    RunSupervisor(str(tree)).run_once()

    assert bounds, "the supervisor pass never drove the scheduler loop"
    assert None not in bounds, (
        "an unbounded scheduler run escaped during the launch: %r" % (bounds,))
    assert bounds[0] == CAMPAIGN_TICK_ITERATIONS, (
        "the initial launch must be bounded by the supervisor tick, got %r"
        % (bounds[0],))


def test_a_waiting_campaign_does_not_churn_on_later_passes(
        tree: Path) -> None:
    queue_launch(tree)
    supervisor = RunSupervisor(str(tree))
    supervisor.run_once()
    before = campaigns(tree)[0]
    for _ in range(4):
        supervisor.run_once()
    after = campaigns(tree)[0]
    assert after["status"] == before["status"]
    # No extra work was scheduled while the campaign waits for the
    # operator: the iteration count is stable.
    assert after["iterations"] == before["iterations"]


def test_two_workers_never_run_one_campaign(tree: Path) -> None:
    queue_launch(tree)
    first = RunSupervisor(str(tree))
    first.run_once()
    campaign_id = campaigns(tree)[0]["campaign_id"]
    from agent.campaign_scheduler import CampaignScheduler
    scheduler = CampaignScheduler(campaign_id=campaign_id, data_dir=tree)
    # A second worker refuses the lease while the first holds it.
    refusal = scheduler.claim_campaign("second-worker")
    assert refusal is not None
    assert "concurrently" in refusal
    # The first worker renews and releases.
    scheduler.renew_campaign_lease("run-supervisor")
    scheduler.release_campaign_lease("run-supervisor")
    assert scheduler.claim_campaign("second-worker") is None


def test_restart_recovers_without_duplicating(tree: Path) -> None:
    queue_launch(tree)
    RunSupervisor(str(tree)).run_once()
    first = campaigns(tree)[0]
    state_path = (tree / "autonomous_campaigns" / first["campaign_id"]
                  / "state.json")
    attempts_before = json.loads(
        state_path.read_text(encoding="utf-8"))["attempts"]
    # A "restart": a brand-new supervisor over the same tree resumes the
    # durable campaign instead of re-requesting it.
    restarted = RunSupervisor(str(tree))
    for _ in range(2):
        restarted.run_once()
    after = json.loads(state_path.read_text(encoding="utf-8"))
    # No (asset, capability) attempt was scheduled twice.
    keys = after["attempts"]
    assert len(keys) == len(set(keys))
    assert set(attempts_before) <= set(keys)
    # No second launch request is pending (the claim was the move).
    assert supervisor_state.list_launch_requests(tree) == ()


def test_interrupted_campaign_resumes_from_its_checkpoint(tree: Path) -> None:
    queue_launch(tree)
    RunSupervisor(str(tree)).run_once()
    campaign_id = campaigns(tree)[0]["campaign_id"]
    from agent.autonomous_launch import resume_campaign
    from agent.campaign_scheduler import CampaignScheduler
    # The supervisor that launched it holds the lease; a resumed worker
    # (a restarted supervisor would be one) releases the previous holder's
    # claim only when that holder is gone, so the test releases it the way
    # a finished worker does.
    scheduler = CampaignScheduler(campaign_id=campaign_id, data_dir=tree)
    scheduler.release_campaign_lease("run-supervisor")
    # The durable state parks for the operator: a resume from the same
    # checkpoint makes progress only where the state says there is work.
    outcome = resume_campaign(data_dir=tree, campaign_id=campaign_id,
                              worker_id="test-worker", owner_pid=os.getpid(),
                              tick=4)
    assert outcome is not None
    assert outcome["campaign_id"] == campaign_id
    assert outcome["status"] in ("awaiting_approval", "awaiting_input",
                                 "completed", "running", "paused")
    # A LIVE holder refuses a second worker: the resume above claimed the
    # campaign with this process's pid.
    from agent.campaign_scheduler import CampaignScheduler
    scheduler = CampaignScheduler(campaign_id=campaign_id, data_dir=tree)
    held = scheduler.lease_holder()
    assert held and held.get("owner_pid")
    assert scheduler.claim_campaign("second-worker") is not None
    # A DEAD holder's lease is retaken: a crashed worker never blocks the
    # campaign forever, which is what makes restart recovery work.
    scheduler.release_campaign_lease("test-worker")
    stale = {"campaign_id": campaign_id, "worker_id": "crashed-worker",
             "owner_pid": 2 ** 30, "claimed_at": 0.0,
             "lease_until": 10.0 ** 12}
    (scheduler.root / "worker.json").write_text(
        json.dumps(stale), encoding="utf-8")
    assert scheduler.claim_campaign("recovery-worker") is None
    outcome = resume_campaign(data_dir=tree, campaign_id=campaign_id,
                              worker_id="recovery-worker",
                              owner_pid=os.getpid(), tick=2)
    assert outcome["status"] != "held_by_another_worker"


def test_heartbeat_reports_campaigns_honestly(tree: Path) -> None:
    queue_launch(tree)
    supervisor = RunSupervisor(str(tree))
    supervisor.run_once()
    supervisor._write_heartbeat()
    status = supervisor_state.read_supervisor_status(tree)
    assert status["campaigns"]["total"] == 1
    assert status["campaigns"]["waiting"] == 1
    # A tree with no supervisor at all reads as offline, never as healthy.
    empty = Path(tempfile.mkdtemp())
    assert supervisor_state.read_supervisor_status(
        empty)["ui_status"] == "offline"


def test_an_unplannable_launch_is_loged_not_fabricated(tree: Path) -> None:
    """A launch for a program whose current scope cannot be established
    fails closed: no campaign is created, and the refusal is in the
    supervisor's own log."""
    # No cached evidence and no authority reachable offline: the plan
    # blocks, and the launch request is still claimed exactly once.
    queue_launch(tree, request_id="launch-blocked")
    evidence = tree / "studio" / "scope_evidence" / "fixture-research.json"
    evidence.unlink()
    supervisor = RunSupervisor(str(tree))
    supervisor.run_once()
    assert campaigns(tree) == []
    assert supervisor_state.list_launch_requests(tree) == ()
    log = tree / "orchestration" / "supervisor" / "daemon.log"
    assert log.is_file()
    assert "blocked" in log.read_text(encoding="utf-8")


def test_the_launch_protocol_rejects_a_wrong_schema(tree: Path) -> None:
    directory = supervisor_state.launch_requests_dir(tree)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "bad.json").write_text(
        json.dumps({"schema_version": "not-this-protocol"}), encoding="utf-8")
    # An unreadable request is never silently dropped and never guessed at:
    # it stays in place, out of the runnable list.
    assert supervisor_state.list_launch_requests(tree) == ()
    assert (directory / "bad.json").is_file()
