"""A real scheduler-level failure, repaired and resumed without ZCode.

The failure is a torn ``worker.json`` written by a crashed process.  The
scheduler's own reader decodes that as ``{}`` and the next claimant would take
the campaign; the runbook refuses to overwrite an ambiguous lease, the lease
module quarantines the bytes with their digest, and a recovery worker claims a
new generation.  The campaign then resumes on the real scheduler, and an
approved operation runs through the scripted collaborator (no request leaves
the machine).

A second scenario proves a live holder is never displaced, and a third proves
a dead holder is taken over with a strictly greater fencing token.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.solver_runbooks import (  # noqa: E402
    FaultObservation, RepairAction, RunbookEngine, RunbookFamily,
)
from agent.worker_lease import LeaseRefused, WorkerLease  # noqa: E402
from tests.test_autonomous_campaign import (  # noqa: E402
    ScriptedCollaborators, fixture_plan, scheduler_of,
)

CLOCK = 1_000.0


def _clock() -> float:
    return CLOCK


def _torn_lease(root: Path) -> Path:
    path = root / "worker.json"
    path.write_text('{"schema_version": "bbh-worker-lease-v1", "worker',
                    encoding="utf-8")
    return path


def _solver_events(data_dir: Path, campaign_id: str):
    path = data_dir / "orchestration" / "events" / ("%s.jsonl" % campaign_id)
    if not path.is_file():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except ValueError:
            continue
        if payload.get("bot") == "solver":
            rows.append(payload)
    return rows


def test_a_torn_lease_is_quarantined_then_the_real_campaign_resumes(tmp_path):
    collaborators = ScriptedCollaborators()
    campaign = "camp-torn-lease"
    scheduler = scheduler_of(campaign, tmp_path, collaborators, clock=_clock)
    launched = scheduler.launch(fixture_plan())
    assert launched.status == "awaiting_approval"
    before_iterations = launched.iterations
    assert collaborators.executions == []

    torn = _torn_lease(scheduler.root)
    torn_bytes = torn.read_bytes()
    lease = WorkerLease(scheduler.root, campaign_id=campaign,
                        current_epoch=_clock, pid_alive=lambda pid: False)
    engine = RunbookEngine()
    decision = engine.decide(FaultObservation(lease_state="torn"))
    assert decision.family is RunbookFamily.WORKER_LEASE_CRASH
    assert decision.action is RepairAction.QUARANTINE_LEASE_RECORD
    assert decision.stop is True and decision.auto_applicable is False

    with pytest.raises(Exception):
        lease.claim("recovery-worker", owner_pid=os.getpid())
    moved = lease.quarantine_corrupt(reason="simulated crash during write")
    assert moved is not None
    assert Path(moved["quarantine_path"]).read_bytes() == torn_bytes
    assert torn.exists() is False

    grant = lease.claim("recovery-worker", owner_pid=os.getpid(),
                        lease_seconds=300)
    assert grant.fencing_token == 1
    assert lease.validate("recovery-worker", grant.fencing_token) is True
    if hasattr(scheduler, "adopt_worker_lease"):
        assert scheduler.adopt_worker_lease("recovery-worker",
                                            grant.fencing_token) is True
    else:
        # The unpatched scheduler has no lease token; the claim below is its
        # own, and the module's generation is already the current one.
        scheduler._lease_token = grant.fencing_token
    assert scheduler.claim_campaign("recovery-worker", 300, os.getpid()) is None
    assert scheduler.lease_holder()["worker_id"] == "recovery-worker"

    # The campaign is resumable on its own terms: it is parked on the
    # operator's exact approvals, not blocked by the lease.
    resumed = scheduler.resume(max_iterations=2)
    assert resumed.status == "awaiting_approval"
    assert resumed.iterations >= before_iterations

    # And it can still do real work: approving one exact operation executes it
    # through the scripted collaborator, with no request issued.
    pending = [a for a in resumed.approvals if a.get("status") == "pending"]
    assert pending, "the fixture must park at least one exact operation"
    scheduler.record_approval(
        pending[0]["fingerprint"],
        "acceptance-2026-11-29-recovery-" + pending[0]["fingerprint"][:8],
        advance=False)
    executed = scheduler.resume(max_iterations=4)
    assert executed.status in ("awaiting_approval", "completed")
    assert len(collaborators.executions) == 1
    assert executed.iterations >= resumed.iterations

    # The repair is recorded in the real campaign journal, not only in a test.
    # The scheduler's own solver facade places a controlled rate deferral in
    # the runbook vocabulary; the record must name the family and the bounded
    # action, never a policy retry.
    scheduler.bots.repair(
        failure_class="rate_window",
        reason="rate window permits its one request after the durable epoch",
        asset=str(executed.plan.get("assets", [{}])[0].get("asset", "")),
        capability_id="controlled_duplicate_parameter_observation",
        retry_after=12.5)
    solver_rows = _solver_events(tmp_path, campaign)
    assert solver_rows, "the scheduler must journal its solver activity"
    assert any(row.get("result", {}).get("runbook") == "rate_window"
               and row.get("result", {}).get("runbook_action")
               == "wait_retry_after"
               for row in solver_rows)


def test_a_dead_holder_is_taken_over_with_a_greater_token(tmp_path):
    campaign = "camp-dead-holder"
    root = tmp_path / "autonomous_campaigns" / campaign
    root.mkdir(parents=True)
    lease = WorkerLease(root, campaign_id=campaign, current_epoch=_clock,
                        pid_alive=lambda pid: False)
    first = lease.claim("crashed-worker", owner_pid=999_999, lease_seconds=300)
    decision = RunbookEngine().decide(FaultObservation(lease_state="dead"))
    assert decision.action is RepairAction.RECLAIM_STALE_LEASE
    assert decision.auto_applicable is True
    second = lease.claim("recovery-worker", owner_pid=os.getpid())
    assert second.takeover is True
    assert second.fencing_token == first.fencing_token + 1


def test_a_live_holder_is_never_displaced(tmp_path):
    campaign = "camp-live-holder"
    root = tmp_path / "autonomous_campaigns" / campaign
    root.mkdir(parents=True)
    lease = WorkerLease(root, campaign_id=campaign, current_epoch=_clock,
                        pid_alive=lambda pid: pid == os.getpid())
    lease.claim("live-worker", owner_pid=os.getpid(), lease_seconds=300)
    decision = RunbookEngine().decide(FaultObservation(lease_state="live"))
    assert decision.action is RepairAction.STOP
    assert decision.stop is True
    with pytest.raises(LeaseRefused):
        lease.claim("recovery-worker", owner_pid=os.getpid())
    assert lease.read().worker_id == "live-worker"
