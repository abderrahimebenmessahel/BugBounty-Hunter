"""State-hygiene tests: bounded projection, spin collapse, and the breaker.

These do not assert that a large journal is "cleaned".  They assert the
opposite: the source file is byte-identical after every read, every record is
still counted, and an operator page costs only its own size.  The synthetic
journal is large enough that a full parse and a bounded page differ by an
order of magnitude in memory.
"""

from __future__ import annotations

import json
import sys
import tracemalloc
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.state_hygiene import (  # noqa: E402
    IncrementalFingerprintIndex, JournalProjection, NoProgressDetector,
    ProgressSnapshot, compress_spin_events, count_projected_records,
    dedupe_by_fingerprint, route_fingerprint, route_template,
    semantic_event_key, validate_state_hygiene_contract,
)


def _write_journal(path: Path, substantive: int, spin: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        for index in range(substantive):
            handle.write(json.dumps({
                "schema_version": "bbh-orchestration-events-v1",
                "campaign_id": "camp-hygiene",
                "event_id": "ev-%06d" % index,
                "timestamp_epoch": 1_794_000_000 + index,
                "bot": "recon",
                "event_type": "bot_result",
                "activity": "substantive observation %d" % index,
                "current_state": "running",
                "result": {"observation_id": "obs-%d" % index},
            }) + "\n")
        for index in range(spin):
            handle.write(json.dumps({
                "schema_version": "bbh-orchestration-events-v1",
                "campaign_id": "camp-hygiene",
                "event_id": "spin-%06d" % index,
                "timestamp_epoch": 1_794_100_000 + index,
                "bot": "recon",
                "event_type": "iteration",
                "activity": "iteration",
                "current_state": "running",
                "result": {},
            }) + "\n")


def test_a_page_is_bounded_and_the_source_file_is_unchanged(tmp_path):
    path = tmp_path / "camp.jsonl"
    _write_journal(path, substantive=2_000, spin=18_000)
    before = path.read_bytes()
    projection = JournalProjection(path)

    tracemalloc.start()
    page = projection.page(offset=0, limit=40)
    _, page_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert len(page.rows) == 40
    assert page.skipped_spin == 0          # the substantive rows come first
    assert page.has_more is True

    tracemalloc.start()
    full = [json.loads(line) for line in
            path.read_text(encoding="utf-8").splitlines() if line.strip()]
    _, full_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert len(full) == 20_000
    assert page_peak < full_peak / 4, (page_peak, full_peak)
    assert path.read_bytes() == before


def test_later_pages_skip_spin_events_and_continue_exactly(tmp_path):
    path = tmp_path / "camp.jsonl"
    _write_journal(path, substantive=120, spin=2_000)
    projection = JournalProjection(path)
    first = projection.page(offset=0, limit=100)
    second = projection.page(offset=first.next_offset, limit=100)
    assert len(first.rows) == 100
    assert len(second.rows) == 20
    assert second.skipped_spin == 2_000
    assert second.has_more is False
    ids = [row["event_id"] for row in first.rows + second.rows]
    assert len(ids) == len(set(ids)) == 120


def test_totals_count_every_record_including_spin(tmp_path):
    path = tmp_path / "camp.jsonl"
    _write_journal(path, substantive=7, spin=13)
    totals = JournalProjection(path).totals()
    assert totals["records"] == 20
    assert totals["substantive_records"] == 7
    assert totals["spin_records"] == 13
    assert totals["by_event_type"]["iteration"] == 13
    assert totals["malformed"] == 0


def test_a_torn_tail_is_counted_and_never_fatal(tmp_path):
    path = tmp_path / "camp.jsonl"
    path.write_text('{"event_type":"bot_result","event_id":"a"}\n'
                    '{"event_type": torn\n', encoding="utf-8")
    page = JournalProjection(path).page(limit=10)
    assert len(page.rows) == 1
    assert page.malformed == 1


def test_compression_collapses_only_consecutive_spin_runs():
    events = [
        {"event_type": "iteration", "timestamp_epoch": 1},
        {"event_type": "iteration", "timestamp_epoch": 2},
        {"event_type": "bot_result", "event_id": "keep"},
        {"event_type": "rate_limited", "timestamp_epoch": 3},
    ]
    compressed = compress_spin_events(events)
    assert len(compressed) == 3
    assert compressed[0] == {"event_type": "spin_summary",
                             "counts_by_type": {"iteration": 2},
                             "count": 2, "first_epoch": 1,
                             "last_epoch": 2}
    assert compressed[1]["event_id"] == "keep"
    assert compressed[2]["counts_by_type"] == {"rate_limited": 1}


def test_projected_record_count_streams_the_whole_journal(tmp_path):
    path = tmp_path / "camp.jsonl"
    _write_journal(path, substantive=10, spin=90)
    projected = count_projected_records(path)
    assert projected["records"] == 100
    assert projected["spin_records"] == 90
    assert projected["substantive_records"] == 10
    assert projected["spin_runs"] == 1
    assert projected["projected_records"] == 11
    assert projected["row_reduction"] == 0.89


def test_semantic_key_never_merges_two_substantive_events():
    first = {"event_type": "bot_result", "event_id": "ev-1"}
    second = {"event_type": "bot_result", "event_id": "ev-2"}
    assert semantic_event_key(first) != semantic_event_key(second)
    spin = {"event_type": "iteration", "campaign_id": "c", "event_id": "x"}
    assert semantic_event_key(spin) == semantic_event_key(
        {**spin, "event_id": "y"})
    # An unidentifiable substantive row has no dedupe key at all.
    assert semantic_event_key({"event_type": "bot_result"}) == ""
    kept = dedupe_by_fingerprint(
        [{"event_type": "bot_result", "x": 1},
         {"event_type": "bot_result", "x": 1}],
        semantic_event_key)
    assert len(kept.unique) == 2 and kept.duplicate_count == 0


def test_route_templates_are_identities_not_authorizations():
    first = route_template(
        "https://API.example.com:443/users/42/orders/"
        "550e8400-e29b-41d4-a716-446655440000?b=2&a=1#frag")
    assert first == ("https://api.example.com/users/{int}/orders/{uuid}"
                     "?a={value}&b={value}")
    assert route_fingerprint("https://a.example/x/1") == \
        route_fingerprint("https://a.example/x/2")
    assert route_template("https://a.example/Api/Settings") == \
        "https://a.example/Api/Settings"


def test_dedupe_keeps_protected_and_unidentified_records():
    records = [
        {"id": "a", "fingerprint": "f1"},
        {"id": "b", "fingerprint": "f1"},
        {"id": "c", "fingerprint": ""},
        {"id": "d", "fingerprint": "f2", "protected": True},
        {"id": "e", "fingerprint": "f2"},
    ]
    result = dedupe_by_fingerprint(
        records, lambda record: record["fingerprint"],
        protected=lambda record: record.get("protected", False))
    assert [record["id"] for record in result.unique] == ["a", "c", "d", "e"]
    assert result.duplicate_count == 1


def test_no_progress_breaker_trips_on_an_unchanged_state_and_resets():
    detector = NoProgressDetector(max_identical=5)
    verdict = None
    for index in range(1, 6):
        verdict = detector.observe(ProgressSnapshot(
            iteration=index, status="running", coverage_digest="same",
            evidence_count=10, pending_inputs=2, pending_approvals=0,
            requests_spent=4))
    assert verdict.stuck is True
    assert verdict.identical_passes == 5
    assert verdict.recommended_action == "stop_spin"
    assert "no new evidence" in verdict.reason
    reset = detector.observe(ProgressSnapshot(
        iteration=6, status="running", coverage_digest="same",
        evidence_count=11, pending_inputs=2, pending_approvals=0,
        requests_spent=4))
    assert reset.stuck is False
    assert reset.identical_passes == 1


def test_breaker_does_not_trip_when_only_the_budget_advances():
    detector = NoProgressDetector(max_identical=3)
    for index in range(1, 6):
        verdict = detector.observe(ProgressSnapshot(
            iteration=index, status="running", evidence_count=1,
            requests_spent=index))
        assert verdict.stuck is False


def test_incremental_index_is_durable_and_only_returns_new_anchors(tmp_path):
    path = tmp_path / "anchors.json"
    index = IncrementalFingerprintIndex(path, capacity=3)
    assert index.new_fingerprints(["a", "b", "a"]) == ("a", "b")
    index.commit(["a", "b"])
    reopened = IncrementalFingerprintIndex(path, capacity=3)
    assert reopened.new_fingerprints(["a", "b", "c"]) == ("c",)
    reopened.commit(["c"])
    assert len(reopened) == 3
    # Capacity eviction re-offers the oldest fingerprint rather than losing
    # it silently; re-derivation is idempotent, so this is the safe failure.
    reopened.commit(["d"])
    assert "a" in reopened.new_fingerprints(["a"])


def test_the_self_check_holds():
    assert validate_state_hygiene_contract() == ()
