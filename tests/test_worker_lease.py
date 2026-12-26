"""Fail-closed worker leases, fencing tokens, and crash recovery.

The scheduler's own ``worker.json`` is written non-atomically and a same-id
claim bypasses the liveness check.  These tests lock in the replacement
module's invariants: a torn record is refused and quarantined (never
overwritten), a live holder is never displaced, a dead holder's takeover
advances the fencing token, and a stale token cannot release or validate.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.solver_runbooks import (  # noqa: E402
    FaultObservation, RepairAction, RunbookEngine, RunbookFamily,
)
from agent.worker_lease import (  # noqa: E402
    LeaseCorrupt, LeaseRefused, WorkerLease, validate_worker_lease_contract,
)


class Clock:
    def __init__(self, epoch: float = 1_000.0) -> None:
        self.epoch = epoch

    def __call__(self) -> float:
        return self.epoch


def _lease(tmp_path: Path, clock: Clock, alive=lambda pid: False) -> WorkerLease:
    return WorkerLease(tmp_path, campaign_id="camp-lease",
                       current_epoch=clock, pid_alive=alive)


def test_a_first_claim_starts_at_token_one(tmp_path):
    lease = _lease(tmp_path, Clock())
    grant = lease.claim("worker-a", owner_pid=11)
    assert grant.fencing_token == 1
    assert grant.record.generation == 1
    assert grant.takeover is False
    assert lease.validate("worker-a", 1) is True
    assert lease.status()["state"] == "held"


def test_a_same_id_renewal_requires_the_token_while_the_holder_is_live(tmp_path):
    lease = _lease(tmp_path, Clock(), alive=lambda pid: pid == 11)
    lease.claim("worker-a", owner_pid=11)
    with pytest.raises(LeaseRefused):
        lease.claim("worker-a", owner_pid=12)
    renewed = lease.claim("worker-a", owner_pid=12, fencing_token=1,
                         lease_seconds=60)
    assert renewed.fencing_token == 1
    assert renewed.record.generation == 1


def test_a_dead_same_id_holder_is_taken_over_with_a_new_token(tmp_path):
    lease = _lease(tmp_path, Clock(), alive=lambda pid: False)
    first = lease.claim("worker-a", owner_pid=999_999)
    second = lease.claim("worker-a", owner_pid=12)
    assert second.takeover is True
    assert second.fencing_token == first.fencing_token + 1
    assert lease.validate("worker-a", first.fencing_token) is False


def test_release_does_not_reset_the_fencing_high_water(tmp_path):
    lease = _lease(tmp_path, Clock(), alive=lambda pid: pid == 7)
    first = lease.claim("worker-a", owner_pid=7)
    assert lease.release("worker-a", first.fencing_token) is True
    second = lease.claim("worker-b", owner_pid=8)
    assert second.fencing_token > first.fencing_token
    assert lease.validate("worker-a", first.fencing_token) is False


def test_an_unknown_owner_lease_is_upgraded_and_old_token_fenced(tmp_path):
    lease = _lease(tmp_path, Clock(), alive=lambda pid: False)
    first = lease.claim("worker-a", owner_pid=0)
    second = lease.claim("worker-a", owner_pid=12)
    assert second.takeover is True
    assert second.fencing_token == first.fencing_token + 1
    assert lease.owns_generation("worker-a", first.fencing_token) is False
    assert lease.owns_generation("worker-a", second.fencing_token) is True


def test_concurrent_claims_have_one_winner(tmp_path):
    import threading

    lease = _lease(tmp_path, Clock(), alive=lambda pid: True)
    results = []

    def _claim(worker, pid):
        try:
            results.append(lease.claim(worker, owner_pid=pid))
        except LeaseRefused:
            results.append(None)

    threads = [threading.Thread(target=_claim, args=("w-%d" % i, 100 + i))
               for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    winners = [result for result in results if result is not None]
    assert len(winners) == 1


def test_a_live_holder_is_never_displaced(tmp_path):
    clock = Clock()
    lease = _lease(tmp_path, clock, alive=lambda pid: pid == 42)
    lease.claim("worker-a", owner_pid=42, lease_seconds=300)
    with pytest.raises(LeaseRefused):
        lease.claim("worker-b", owner_pid=43)
    assert lease.read().worker_id == "worker-a"


def test_a_dead_holder_is_taken_over_with_a_new_token(tmp_path):
    clock = Clock()
    lease = _lease(tmp_path, clock, alive=lambda pid: False)
    first = lease.claim("worker-a", owner_pid=999_999, lease_seconds=300)
    second = lease.claim("worker-b", owner_pid=12)
    assert second.takeover is True
    assert second.previous_token == first.fencing_token
    assert second.fencing_token == first.fencing_token + 1
    assert second.record.generation == first.record.generation + 1
    assert lease.validate("worker-a", first.fencing_token) is False
    assert lease.validate("worker-b", second.fencing_token) is True


def test_an_unexpired_lease_is_refused_even_to_a_dead_pid(tmp_path):
    clock = Clock()
    lease = _lease(tmp_path, clock, alive=lambda pid: False)
    lease.claim("worker-a", owner_pid=0, lease_seconds=300)
    # owner_pid 0 cannot be proved alive, so a fresh lease is still not a
    # free-for-all: the *lease* is live until its deadline.  The module's
    # rule is that a dead recorded pid permits takeover; pid 0 is treated as
    # unknown, so this documents the conservative reading.
    with pytest.raises(LeaseRefused):
        lease.claim("worker-b", owner_pid=12)


def test_a_stale_token_cannot_release_or_validate(tmp_path):
    clock = Clock()
    lease = _lease(tmp_path, clock, alive=lambda pid: False)
    first = lease.claim("worker-a", owner_pid=1)
    clock.epoch += 1_000
    second = lease.claim("worker-b", owner_pid=2)
    assert lease.release("worker-a", first.fencing_token) is False
    assert lease.validate("worker-a", first.fencing_token) is False
    assert lease.release("worker-b", second.fencing_token) is True
    assert lease.read() is None


def test_release_by_worker_keeps_the_finished_worker_contract(tmp_path):
    lease = _lease(tmp_path, Clock(), alive=lambda pid: pid == 7)
    lease.claim("worker-a", owner_pid=7)
    assert lease.release_by_worker("worker-b") is False
    assert lease.release_by_worker("worker-a") is True
    assert lease.read() is None


def test_a_legacy_lease_is_read_and_taken_over_safely(tmp_path):
    """The pre-fencing worker.json must upgrade, not block every campaign."""
    lease = _lease(tmp_path, Clock(), alive=lambda pid: False)
    lease.path.write_text(json.dumps({
        "campaign_id": "camp-lease", "worker_id": "crashed-worker",
        "owner_pid": 2 ** 30, "claimed_at": 0.0, "lease_until": 10.0 ** 12,
    }), encoding="utf-8")
    record = lease.read()
    assert record.is_legacy is True
    assert record.fencing_token == 0
    grant = lease.claim("recovery-worker", owner_pid=12)
    assert grant.takeover is True
    assert grant.fencing_token == 1
    assert grant.record.generation == 1


def test_a_lapsed_lease_still_belongs_to_its_worker_until_replaced(tmp_path):
    clock = Clock()
    lease = _lease(tmp_path, clock, alive=lambda pid: False)
    grant = lease.claim("worker-a", owner_pid=1, lease_seconds=10)
    clock.epoch += 11
    assert lease.validate("worker-a", grant.fencing_token) is False
    assert lease.owns_generation("worker-a", grant.fencing_token) is True
    assert lease.release_by_worker("worker-a") is True
    assert lease.owns_generation("worker-a", grant.fencing_token) is False


def test_a_torn_lease_is_refused_and_quarantined_not_overwritten(tmp_path):
    clock = Clock()
    lease = _lease(tmp_path, clock)
    lease.path.write_text('{"schema_version": "bbh-worker-lease-v1", "work',
                          encoding="utf-8")
    before = lease.path.read_bytes()
    with pytest.raises(LeaseCorrupt):
        lease.claim("worker-a", owner_pid=1)
    assert lease.path.read_bytes() == before          # untouched

    engine = RunbookEngine()
    decision = engine.decide(FaultObservation(lease_state="torn"))
    assert decision.family is RunbookFamily.WORKER_LEASE_CRASH
    assert decision.action is RepairAction.QUARANTINE_LEASE_RECORD
    assert decision.stop is True and decision.auto_applicable is False

    moved = lease.quarantine_corrupt(reason="torn lease")
    assert moved is not None
    quarantined = Path(moved["quarantine_path"])
    assert quarantined.is_file()
    assert quarantined.read_bytes() == before
    assert moved["sha256"] == hashlib.sha256(before).hexdigest()
    assert lease.path.exists() is False
    grant = lease.claim("worker-a", owner_pid=1)
    assert grant.fencing_token == 1


def test_a_readable_lease_is_not_quarantined(tmp_path):
    lease = _lease(tmp_path, Clock())
    lease.claim("worker-a", owner_pid=1)
    assert lease.quarantine_corrupt() is None
    assert lease.read().worker_id == "worker-a"


def test_the_default_liveness_probe_never_kills_the_process_it_checks():
    """On Windows, os.kill(pid, 0) can terminate the holder.  The default
    probe must answer without sending any signal; this test would kill the
    test process if it regressed to os.kill on Windows."""
    import os as _os
    from agent.worker_lease import _default_pid_alive
    assert _default_pid_alive(_os.getpid()) is True
    assert _default_pid_alive(2 ** 30) is False


def test_the_lease_contract_self_check_holds():
    assert validate_worker_lease_contract() == ()
