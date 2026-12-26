"""The restart-safe time model, and the recovery of campaigns that broke it.

The scheduler persisted ``time.monotonic()`` (an uptime counter) in
``state.json``.  After a reboot that counter restarts near zero, so every
pre-reboot timestamp sat far in the future, ``elapsed`` went negative, and
``minimum_interval - elapsed`` became a deferral measured in days.  Four live
campaigns were rate-starved that way with 27 approved follow-ups never run.

What this file locks in:

* the scheduler's clock is a durable epoch (``time.time``), never monotonic;
* the persisted timestamps survive a process restart and a simulated reboot;
* a campaign carrying legacy monotonic values is RECOVERED rather than left
  permanently blocked -- the rate window is reset to a full cooldown, and the
  budget accounting is preserved untouched;
* the migration never grants a fresh request allowance and never resets a
  budget or issuance counter;
* no rate-limit bypass occurs during migration.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.campaign_scheduler import (  # noqa: E402
    CampaignScheduler, CampaignStatus, SchedulerCollaborators, SchedulerState)

#: A value that cannot be a Unix epoch timestamp for a real event.
MONOTONIC_LIKE = 1_733_396.0
#: A real epoch (~2026).
EPOCH_NOW = 1_794_357_683.0


class _Noop(SchedulerCollaborators):
    """A collaborator that records nothing and refuses nothing."""


def _scheduler(tmp: Path, clock: Any = None, campaign_id: str = "camp-rate"
               ) -> CampaignScheduler:
    return CampaignScheduler(campaign_id=campaign_id, data_dir=tmp,
                             collaborators=_Noop(), clock=clock)


def _plan(**budget: Any) -> Dict[str, Any]:
    return {"assets": [{"asset": "api.example.com", "actions": []}],
            "budget": {"campaign_request_limit": 8,
                       "campaign_requests_spent": 0,
                       "per_asset_requests": 4,
                       **budget},
            "mode": "coverage", "program_id": "prog-rate",
            "program_name": "Rate Fixture",
            "scope_fingerprint": "rate-scope",
            "schema_version": "bbh-campaign-plan-v1"}


def _launch(tmp: Path, plan: Dict[str, Any]) -> SchedulerState:
    scheduler = _scheduler(tmp)
    return scheduler.launch(_plan() if plan is None else plan)


# -- 1. the clock is an epoch ------------------------------------------------

def test_the_default_clock_is_an_epoch_not_a_monotonic_counter() -> None:
    """The default clock must be durable across processes and reboots.

    A monotonic counter resets on reboot and would put every persisted
    timestamp in the future, so the default must be an epoch.  This is the
    behavioural check: constructing a scheduler with no injected clock and
    reading its clock back must give an epoch-scale value, not a small
    uptime counter.
    """
    import time
    with tempfile.TemporaryDirectory() as raw:
        scheduler = CampaignScheduler(campaign_id="camp-clock",
                                      data_dir=Path(raw),
                                      collaborators=_Noop())
        now = float(scheduler._clock())
        assert now > CampaignScheduler.EPOCH_FLOOR, (
            "the scheduler's clock reads %r, which is an uptime counter, not "
            "a durable epoch" % now)
        # It tracks the wall clock, so a second read is not identical.
        time.sleep(0.01)
        assert float(scheduler._clock()) >= now


def test_a_persisted_timestamp_survives_a_restart() -> None:
    """A request recorded now is still recent after the process is rebuilt."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        state = _launch(tmp, None)
        state.request_times = (EPOCH_NOW,)
        state.last_request_at = {"api.example.com": EPOCH_NOW}
        scheduler = _scheduler(tmp, clock=lambda: EPOCH_NOW + 5.0)
        scheduler._persist(state)

        # A fresh instance, as a restart would build.
        reloaded = _scheduler(tmp, clock=lambda: EPOCH_NOW + 5.0
                              ).load_state()
        assert reloaded is not None
        assert reloaded.request_times == (EPOCH_NOW,)
        # Five seconds later the per-asset interval (60/4 = 15 s) binds.
        allowed, retry_after = _scheduler(
            tmp, clock=lambda: EPOCH_NOW + 5.0)._rate_allows(reloaded,
                                                             "api.example.com")
        assert allowed is False
        assert 9.5 < retry_after <= 10.5, retry_after


def test_a_simulated_reboot_does_not_starve_a_campaign() -> None:
    """The defect that produced 18-day deferrals, reproduced and refused.

    The campaign made requests in a previous boot, persisting
    ``time.monotonic()`` values (~1.7 M s).  The machine rebooted, so the
    current clock is a real epoch again.  The load must recover the stale
    values rather than computing an 18-day deferral from them.
    """
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        state = _launch(tmp, None)
        # The pre-reboot (monotonic) evidence.
        state.request_times = (MONOTONIC_LIKE,)
        state.last_request_at = {"api.example.com": MONOTONIC_LIKE}
        state.rate_deferred = {"api.example.com|cap": MONOTONIC_LIKE + 60.0}
        # The budget accounting that MUST survive.
        state.budgets["campaign_requests_spent"] = 3
        state.capability_requests = {"api.example.com|cap": 1}
        state.attempts = ("opid-1",)
        clock = lambda: EPOCH_NOW  # noqa: E731 - the post-reboot wall clock
        _scheduler(tmp, clock=clock)._persist(state)

        reloaded = _scheduler(tmp, clock=clock).load_state()
        assert reloaded is not None
        # Every stale value was replaced by a durable epoch.
        assert all(float(t) >= 1_000_000_000 for t in reloaded.request_times)
        for value in reloaded.last_request_at.values():
            assert float(value) >= 1_000_000_000
        for value in reloaded.rate_deferred.values():
            assert float(value) >= 1_000_000_000
        # The deferral is a real cooldown, not 18 days.
        for value in reloaded.rate_deferred.values():
            assert 0 <= value - EPOCH_NOW <= 60.0, value - EPOCH_NOW
        # The budget accounting is untouched.
        assert reloaded.budgets["campaign_requests_spent"] == 3
        assert reloaded.capability_requests == {"api.example.com|cap": 1}
        assert reloaded.attempts == ("opid-1",)
        # The migration is recorded, with its reason.
        migrated = [e for e in reloaded.events
                    if e.get("event") == "rate_time_base_migrated"]
        assert migrated, "the migration was not recorded durably"
        assert "monotonic" in migrated[0]["reason"]
        assert migrated[0]["budget_accounting_preserved"] is True
        # And the campaign is not permanently blocked.
        allowed, retry_after = _scheduler(tmp, clock=clock)._rate_allows(
            reloaded, "api.example.com")
        assert retry_after < 3600, retry_after


def test_the_migration_is_idempotent() -> None:
    """A second load must not migrate again or re-record the event."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        state = _launch(tmp, None)
        state.request_times = (MONOTONIC_LIKE,)
        clock = lambda: EPOCH_NOW  # noqa: E731
        _scheduler(tmp, clock=clock)._persist(state)
        first = _scheduler(tmp, clock=clock).load_state()
        first_count = sum(1 for e in first.events
                          if e.get("event") == "rate_time_base_migrated")
        second = _scheduler(tmp, clock=clock).load_state()
        second_count = sum(1 for e in second.events
                           if e.get("event") == "rate_time_base_migrated")
        assert first_count == 1
        assert second_count == first_count, "the migration re-ran"


def test_a_clean_state_is_not_migrated() -> None:
    """An epoch-valued campaign must pass through untouched."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        state = _launch(tmp, None)
        state.request_times = (EPOCH_NOW,)
        state.last_request_at = {"api.example.com": EPOCH_NOW}
        _scheduler(tmp, clock=lambda: EPOCH_NOW)._persist(state)
        reloaded = _scheduler(tmp, clock=lambda: EPOCH_NOW).load_state()
        assert reloaded is not None
        assert not any(e.get("event") == "rate_time_base_migrated"
                       for e in reloaded.events)
        assert reloaded.request_times == (EPOCH_NOW,)


# -- 2. the rate limiter's own arithmetic -----------------------------------

def test_negative_elapsed_time_never_produces_a_huge_deferral() -> None:
    """The exact arithmetic that produced 18-day deferrals."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        state = _launch(tmp, None)
        # A timestamp in the future relative to the clock.
        state.last_request_at = {"api.example.com": EPOCH_NOW + 1_000_000}
        scheduler = _scheduler(tmp, clock=lambda: EPOCH_NOW)
        allowed, retry_after = scheduler._rate_allows(state, "api.example.com")
        # Whatever the answer, the deferral must never exceed the window.
        assert 0.0 <= retry_after <= 60.0, retry_after


def test_the_global_window_across_assets_is_preserved() -> None:
    """Two campaigns' shared global bound still counts their requests."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        state = _launch(tmp, None)
        # Four requests (the window's count) all inside the window.
        now = EPOCH_NOW
        state.request_times = (now - 10, now - 20, now - 30, now - 40)
        scheduler = _scheduler(tmp, clock=lambda: now)
        allowed, retry_after = scheduler._rate_allows(state, "other.example.com")
        assert allowed is False, "the global window was bypassed"
        assert 0 < retry_after <= 50.0, retry_after


def test_an_expired_window_allows_the_request() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        state = _launch(tmp, None)
        now = EPOCH_NOW
        state.request_times = (now - 120.0,)
        state.last_request_at = {"api.example.com": now - 120.0}
        scheduler = _scheduler(tmp, clock=lambda: now)
        allowed, retry_after = scheduler._rate_allows(state, "api.example.com")
        assert allowed is True
        assert retry_after == 0.0


def test_an_unexpired_window_blocks_it() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        state = _launch(tmp, None)
        now = EPOCH_NOW
        state.last_request_at = {"api.example.com": now - 1.0}
        scheduler = _scheduler(tmp, clock=lambda: now)
        allowed, retry_after = scheduler._rate_allows(state, "api.example.com")
        assert allowed is False
        assert 13.9 < retry_after < 15.0, retry_after


def test_a_starved_parked_retry_after_is_reset() -> None:
    """A parked record's retry_after is a DURATION, not a timestamp.

    ``_rate_allows`` bounds it by the window or the minimum interval, so a
    duration in the millions of seconds is a non-epoch clock's uptime counter
    written into it -- the live ``camp-comprehensive-e02551cca4b5`` carried
    1,794,189,033 and 1,731,275 second "deferrals" (57 years, 20 days), which
    kept ``_settle`` pausing the campaign on a window that had long expired.
    Leaving them strands a rate-starved campaign forever.
    """
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        scheduler = CampaignScheduler(campaign_id="camp-starved",
                                      data_dir=tmp, clock=lambda: EPOCH_NOW)
        scheduler.launch(_plan())
        state = scheduler.load_state()
        assert state is not None
        state.request_times = (EPOCH_NOW - 5.0, 10.0)      # 10.0 is monotonic
        state.last_request_at = {"api.example.com": 999.5}   # monotonic
        state.rate_deferred = {"api.example.com|cap": 12345.6}
        # A plausible duration survives; a starvation-grade one does not.
        state.parked = ({"opid": "opid-a", "asset": "api.example.com",
                         "capability_id": "cap", "waiting_on": "opfp-a",
                         "kind": "approval", "retry_after": 12.0},
                        {"opid": "opid-b", "asset": "api.example.com",
                         "capability_id": "cap", "waiting_on": "opfp-b",
                         "kind": "approval", "retry_after": 1794189033.279},
                        {"opid": "opid-c", "asset": "api.example.com",
                         "capability_id": "cap", "waiting_on": "opfp-c",
                         "kind": "approval", "retry_after": 1731275.155})
        migrated = scheduler._migrate_legacy_monotonic_state(state)
        durations = {p["opid"]: p["retry_after"] for p in migrated.parked}
        assert durations["opid-a"] == 12.0, (
            "a plausible window deferral was rewritten: %r" % durations)
        assert durations["opid-b"] < 60.0, (
            "a 57-year deferral survived the migration: %r" % durations)
        assert durations["opid-c"] < 60.0, (
            "a 20-day deferral survived the migration: %r" % durations)
        # The rate fields the migration already handled are untouched by this.
        assert all(v >= 1_000_000_000 for v in migrated.request_times), (
            migrated.request_times)
        assert migrated.rate_deferred["api.example.com|cap"] > EPOCH_NOW
        # And the event says what it did, rather than doing it silently.
        recorded = next(e for e in migrated.events
                        if e.get("event") == "rate_time_base_migrated")
        assert recorded["stale_parked_retry_after"] == 2, recorded


def test_a_legitimate_parked_deferral_is_not_touched() -> None:
    """Only contamination is rewritten; a real deferral stands."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        scheduler = CampaignScheduler(campaign_id="camp-legit",
                                      data_dir=tmp, clock=lambda: EPOCH_NOW)
        scheduler.launch(_plan())
        state = scheduler.load_state()
        assert state is not None
        state.parked = ({"opid": "opid-a", "asset": "api.example.com",
                         "capability_id": "cap", "waiting_on": "opfp-a",
                         "kind": "approval", "retry_after": 15.0},)
        before = _dict_of(state.parked)
        migrated = scheduler._migrate_legacy_monotonic_state(state)
        assert _dict_of(migrated.parked) == before, (
            "a legitimate deferral was rewritten")


def _dict_of(records):
    return tuple(sorted((dict(r) for r in records),
                        key=lambda r: str(r.get("opid", ""))))

def test_an_expired_deferral_does_not_park_the_campaign_forever() -> None:
    """The deadline decides, not the presence of the duration.

    A parked record's ``retry_after`` is a DURATION in seconds and is never
    cleared, so testing its presence parked the campaign forever on a window
    that had long passed: the live campaign held eight parked records with
    10.7-15.0 second deferrals while all 67 of its ``rate_deferred`` epoch
    entries had already expired -- nine hours of "paused" that no further pass
    could advance.
    """
    from agent.campaign_scheduler import CampaignStatus
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        scheduler = CampaignScheduler(campaign_id="camp-deadline",
                                      data_dir=tmp, clock=lambda: EPOCH_NOW)
        scheduler.launch(_plan())
        state = scheduler.load_state()
        assert state is not None
        asset = "api.example.com"
        capability = "controlled_duplicate_parameter_observation"
        # The window passed 60 seconds ago: the epoch deadline is in the past.
        state.rate_deferred = {"%s|%s" % (asset, capability):
                               EPOCH_NOW - 60.0}
        state.parked = ({"opid": "opid-a", "asset": asset,
                         "capability_id": capability,
                         "waiting_on": "opfp-a", "kind": "approval",
                         "retry_after": 15.0},)
        # The blocker is resolved, so the campaign has work to do.
        state.approvals = ({"fingerprint": "opfp-a", "asset": asset,
                            "capability_id": capability,
                            "status": "approved"},)
        state.input_requests = ()
        scheduler._persist(state)
        reloaded = scheduler.load_state()
        assert reloaded is not None
        # The stale duration is gone, and the campaign is not parked on the
        # rate window: an expired window is not a deferral.
        assert not any(p.get("retry_after") for p in reloaded.parked), (
            "an expired duration still parks the campaign")
        assert reloaded.paused_by != "rate_window", (
            "an expired window still reports as a rate window")


def test_a_live_deferral_still_parks_the_campaign() -> None:
    """The guard that keeps a real window from being spun against."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        scheduler = CampaignScheduler(campaign_id="camp-live-window",
                                      data_dir=tmp,
                                      clock=lambda: EPOCH_NOW)
        scheduler.launch(_plan())
        state = scheduler.load_state()
        assert state is not None
        asset = "api.example.com"
        capability = "controlled_duplicate_parameter_observation"
        # The deadline is still 30 seconds in the future.
        state.rate_deferred = {"%s|%s" % (asset, capability):
                               EPOCH_NOW + 30.0}
        state.parked = ({"opid": "opid-a", "asset": asset,
                         "capability_id": capability,
                         "waiting_on": "opfp-a", "kind": "approval",
                         "retry_after": 30.0},)
        scheduler._persist(state)
        reloaded = scheduler.load_state()
        assert reloaded is not None
        assert any(p.get("retry_after") for p in reloaded.parked), (
            "a live deferral was cleared")
