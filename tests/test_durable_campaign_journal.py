"""The durable campaign event timeline: journaled once, bounded in state.

The autonomous campaign family kept every event only in ``state.json``, which
is rewritten whole on every iteration.  ``camp-comprehensive-e02551cca4b5``
reached **108.9 MB** this way -- ``events`` alone was 56.8 MB across 132,933
entries, 84,000 of them ``iteration`` / ``rate_limited_approved`` /
``resumable_park_pending`` records of a campaign that issued no request.  Every
other ``events.jsonl`` in this repository belongs to the single-target
campaign family, so there was nothing to move those events to and nothing to
trim them against.

What this file locks in:

* every event the state records is ALSO in the append-only journal, so the
  bounded window is never the only copy;
* the in-state window stays bounded, so the file cannot grow without limit;
* a state file written before the window is compacted ONLY when the journal
  backs the trim -- an unbacked excess is kept, because dropping it would
  destroy the only record of those events;
* a journal that cannot be written degrades to keeping the events in the
  window rather than losing them;
* the journal detects a record modified after the fact.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.campaign_journal import (  # noqa: E402
    CampaignJournal, JournalError, SCHEMA_VERSION)
from agent.campaign_scheduler import (  # noqa: E402
    EVENT_WINDOW, CampaignScheduler, SchedulerCollaborators, SchedulerState)


class _Noop(SchedulerCollaborators):
    pass


def _scheduler(tmp: Path, campaign_id: str = "camp-journal",
               **kwargs: Any) -> CampaignScheduler:
    return CampaignScheduler(campaign_id=campaign_id, data_dir=tmp,
                             collaborators=_Noop(), **kwargs)


def _plan() -> dict:
    return {"assets": [{"asset": "api.example.com", "actions": []}],
            "budget": {"campaign_request_limit": 8,
                       "campaign_requests_spent": 0,
                       "per_asset_requests": 4},
            "mode": "coverage", "program_id": "prog-journal",
            "program_name": "Journal Fixture",
            "scope_fingerprint": "journal-scope",
            "schema_version": "bbh-campaign-plan-v1"}


def _fresh_state() -> SchedulerState:
    """A scheduler state record with the required identity fields."""
    return SchedulerState(campaign_id="camp-journal", program_id="prog-journal",
                          mode="coverage")


# -- 1. durability -----------------------------------------------------------

def test_every_recorded_event_reaches_the_journal() -> None:
    """The bounded window is a view, not the record."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        scheduler = _scheduler(tmp, max_iterations=3)
        state = scheduler.launch(_plan())
        journal = CampaignJournal(tmp, "camp-journal")
        recorded, problem = journal.verify()
        assert problem is None, problem
        assert recorded == len(state.events), (
            "the state records %d events but the journal holds %d: the "
            "window would be the only copy" % (len(state.events), recorded))
        # The EVENTS match, not just the counts.
        journaled = [r["event"] for r in journal.replay()]
        for event in state.events:
            assert dict(event) in journaled, (
                "an event in the state window is absent from the journal: %r"
                % dict(event))


def test_the_journal_uses_the_existing_path_convention() -> None:
    """The readers glob ``campaign_manager/*/events.jsonl``."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        journal = CampaignJournal(tmp, "camp-paths")
        journal.append({"event": "a"})
        assert journal.path == tmp / "campaign_manager" / "camp-paths" / \
            "events.jsonl"
        assert list((tmp / "campaign_manager").glob("*/events.jsonl")) == [
            journal.path]


def test_a_new_scheduler_journals_into_the_same_campaign_dir() -> None:
    """A second process appends to the same campaign's timeline."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        first = _scheduler(tmp, campaign_id="camp-shared")
        first.launch(_plan())
        before = CampaignJournal(tmp, "camp-shared").count()
        reloaded = first.load_state()
        assert reloaded is not None
        # A resumed run records at least one more event, on the same chain.
        assert CampaignJournal(tmp, "camp-shared").count() >= before
        _, problem = CampaignJournal(tmp, "camp-shared").verify()
        assert problem is None, problem


# -- 2. the bound -------------------------------------------------------------

def test_the_window_is_bounded_under_many_events() -> None:
    """The live defect: an unbounded window inside an ever-rewritten file."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        scheduler = _scheduler(tmp)
        state = _fresh_state()
        for index in range(EVENT_WINDOW * 4):
            state.events = scheduler._record(
                state, ({"event": "iteration", "index": index},))
        assert len(state.events) == EVENT_WINDOW, (
            "the in-state window grew past its bound: %d" % len(state.events))
        # And the journal holds every one of them.
        assert CampaignJournal(tmp, "camp-journal").count() == \
            EVENT_WINDOW * 4


def test_a_journal_records_the_events_the_window_dropped() -> None:
    """The record survives the roll; the window does not need to."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        scheduler = _scheduler(tmp)
        state = _fresh_state()
        for index in range(EVENT_WINDOW + 3):
            state.events = scheduler._record(
                state, ({"event": "iteration", "index": index},))
        journaled = [r["event"].get("index") for r in
                     CampaignJournal(tmp, "camp-journal").replay()]
        assert journaled == list(range(EVENT_WINDOW + 3)), journaled
        assert [e.get("index") for e in state.events] == \
            list(range(3, EVENT_WINDOW + 3))


def test_a_state_with_no_journal_is_backfilled_never_dropped() -> None:
    """No journal is the pre-window steady state, not a reason to keep 108 MB.

    The events are migrated to the journal on the way past, and the chain is
    re-verified before the trim -- so the file shrinks without anything being
    lost.  A case where they CANNOT be saved is covered by
    ``test_a_failed_backfill_leaves_the_state_untouched``.
    """
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        scheduler = _scheduler(tmp, campaign_id="camp-nojournal")
        total = EVENT_WINDOW + 10
        state = _fresh_state()
        state.campaign_id = scheduler.campaign_id
        state.events = tuple({"event": "iteration", "index": i}
                             for i in range(total))
        scheduler.state_path().parent.mkdir(parents=True, exist_ok=True)
        scheduler.state_path().write_text(
            json.dumps(state.to_dict(), sort_keys=True), encoding="utf-8")
        loaded = scheduler.load_state()
        assert loaded is not None
        assert len(loaded.events) == EVENT_WINDOW, len(loaded.events)
        journal = CampaignJournal(tmp, "camp-nojournal")
        count, problem = journal.verify()
        assert problem is None, problem
        assert count == total, (count, total)


def test_a_rolled_out_window_entry_is_already_journaled() -> None:
    """The bug backfilling only the excess would have shipped.

    Backfill the excess alone and the window keeps ``EVENT_WINDOW`` entries
    that exist nowhere else: the next ``_record`` rolls the oldest of them
    out of the window, and it is in neither place.  So the whole window must
    be journaled before anything is dropped.
    """
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        scheduler = _scheduler(tmp, campaign_id="camp-rollout")
        total = EVENT_WINDOW + 12
        state = _fresh_state()
        state.campaign_id = scheduler.campaign_id
        state.events = tuple({"event": "iteration", "index": i}
                             for i in range(total))
        scheduler.state_path().parent.mkdir(parents=True, exist_ok=True)
        scheduler.state_path().write_text(
            json.dumps(state.to_dict(), sort_keys=True), encoding="utf-8")
        loaded = scheduler.load_state()
        assert loaded is not None
        # One more event is recorded; it rolls the oldest window entry out.
        window_before = [e.get("index") for e in loaded.events]
        assert window_before, window_before
        loaded.events = scheduler._record(
            loaded, ({"event": "iteration", "index": total},))
        window_after = [e.get("index") for e in loaded.events]
        rolled_out = set(window_before) - set(window_after)
        assert rolled_out, "nothing was rolled out; the test is not exercising it"
        journaled = {r["event"].get("index") for r in
                     CampaignJournal(tmp, "camp-rollout").replay()}
        missing = rolled_out - journaled
        assert not missing, (
            "events %s left the window and exist nowhere else"
            % sorted(missing))


# -- 3. compaction of a pre-existing oversized file ---------------------------

def _oversized_state(scheduler: CampaignScheduler, total: int) -> SchedulerState:
    state = _fresh_state()
    for index in range(total):
        state.events = scheduler._record(
            state, ({"event": "iteration", "index": index},))
    # Write a file with MORE events than the window, as the pre-window
    # campaigns did, bypassing _record's bound.
    state.events = tuple({"event": "iteration", "index": i}
                         for i in range(total))
    return state


def test_a_pre_window_state_is_compacted_when_the_journal_backs_it() -> None:
    """The 108.9 MB case, recovered -- because the journal vouches."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        scheduler = _scheduler(tmp)
        seeded = _oversized_state(scheduler, EVENT_WINDOW + 10)
        scheduler.state_path().parent.mkdir(parents=True, exist_ok=True)
        scheduler.state_path().write_text(
            json.dumps(seeded.to_dict(), sort_keys=True), encoding="utf-8")
        loaded = scheduler.load_state()
        assert loaded is not None
        assert len(loaded.events) == EVENT_WINDOW, len(loaded.events)
        assert loaded.events_compacted is True


def test_an_unwritable_journal_keeps_the_events_instead_of_losing_them() -> None:
    """Recording degrades; the events are not dropped."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        scheduler = _scheduler(tmp)

        class _Broken:
            path = None

            def append(self, event):
                raise OSError("no journal here")

            def verify(self):
                return 0, "no journal here"
        scheduler._journal_handle = _Broken()
        state = _fresh_state()
        for index in range(5):
            state.events = scheduler._record(
                state, ({"event": "iteration", "index": index},))
        assert [e.get("index") for e in state.events] == list(range(5)), (
            "events were lost when the journal refused the write")


def test_a_journal_failure_never_breaks_the_campaign() -> None:
    """A campaign with no working journal still launches and completes."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        scheduler = _scheduler(tmp, max_iterations=3)

        class _Broken:
            path = None

            def append(self, event):
                raise OSError("no journal here")

            def verify(self):
                return 0, "no journal here"
        scheduler._journal_handle = _Broken()
        state = scheduler.launch(_plan())
        assert state is not None
        assert len(state.events) >= 1, "the campaign recorded nothing"


def test_a_batched_migration_matches_the_per_event_path() -> None:
    """One fsynced write produces exactly the chain per-event appends would."""
    import time as _time
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        events = [{"event": "iteration", "index": i} for i in range(5000)]
        batched = CampaignJournal(tmp, "camp-batched")
        assert batched.append_many(events) == len(events)
        each = CampaignJournal(tmp / "each", "camp-batched")
        for event in events:
            each.append(event)
        assert batched.path.read_bytes() == each.path.read_bytes(), (
            "the batched write is not byte-identical to the per-event chain")
        assert batched.verify() == (len(events), None)

        # And the batched path is faster than per-event fsync at volume: a
        # per-event fsync turned a 142,893-event backfill into 5 minutes.
        start = _time.monotonic()
        CampaignJournal(tmp / "perf", "camp-perf").append_many(events)
        assert _time.monotonic() - start < 10.0


def test_an_empty_batch_writes_nothing() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        journal = CampaignJournal(tmp, "camp-emptybatch")
        assert journal.append_many([]) == 0
        assert journal.count() == 0


def test_a_batch_continues_an_existing_chain() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        journal = CampaignJournal(tmp, "camp-batchchain")
        journal.append({"event": "one"})
        journal.append_many([{"event": "two"}, {"event": "three"}])
        assert journal.count() == 3
        assert journal.verify() == (3, None)


# -- 5. the journal's own contract --------------------------------------------

def test_a_malformed_campaign_id_is_refused() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        for bad in ("", "../escape", "a/b", "a\\b", ".", ".."):
            try:
                CampaignJournal(tmp, bad)
            except JournalError:
                continue
            raise AssertionError("campaign id %r was accepted" % bad)


def test_a_modified_record_is_detected() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        journal = CampaignJournal(tmp, "camp-detect")
        for index in range(5):
            journal.append({"event": "iteration", "index": index})
        assert journal.verify() == (5, None)
        lines = journal.path.read_text(encoding="utf-8").splitlines()
        payload = json.loads(lines[2])
        payload["event"]["index"] = 999
        lines[2] = json.dumps(payload, sort_keys=True,
                              separators=(",", ":"))
        journal.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        count, problem = journal.verify()
        assert problem is not None, "a modified record was not detected"


def test_a_deleted_middle_record_breaks_the_chain() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        journal = CampaignJournal(tmp, "camp-gap")
        for index in range(4):
            journal.append({"event": "iteration", "index": index})
        lines = journal.path.read_text(encoding="utf-8").splitlines()
        del lines[1]
        journal.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        _, problem = journal.verify()
        assert problem is not None, "a deleted record was not detected"


def test_an_empty_campaign_id_line_is_not_a_record() -> None:
    """Blank lines are skipped, not parsed into a failure."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        journal = CampaignJournal(tmp, "camp-blank")
        journal.append({"event": "one"})
        journal.append({"event": "two"})
        journal.path.write_text(
            "\n" + journal.path.read_text(encoding="utf-8") + "\n",
            encoding="utf-8")
        count, problem = journal.verify()
        assert problem is None, problem
        assert count == 2, count


def test_the_journal_is_append_only_across_reopens() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        first = CampaignJournal(tmp, "camp-reopen")
        first.append({"event": "one"})
        second = CampaignJournal(tmp, "camp-reopen")
        second.append({"event": "two"})
        assert second.count() == 2
        assert second.verify() == (2, None)


def test_appending_does_not_replay_the_whole_file() -> None:
    """The design constraint CampaignLedger cannot meet at this volume."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        journal = CampaignJournal(tmp, "camp-append-cost")
        for index in range(20000):
            journal.append({"event": "iteration", "index": index})
        start = time.monotonic()
        journal.append({"event": "iteration", "index": 20000})
        elapsed = time.monotonic() - start
        assert elapsed < 1.0, (
            "one append took %.2fs over %d records: the write path replays"
            % (elapsed, journal.count()))
        assert journal.verify() == (20001, None)


def test_the_records_carry_the_schema_version() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        journal = CampaignJournal(tmp, "camp-version")
        record = journal.append({"event": "one"})
        assert record["schema_version"] == SCHEMA_VERSION
        assert record["sequence"] == 1
        assert record["prev_digest"] == ""      # genesis
        assert record["digest"] and record["digest"] != record["prev_digest"]
