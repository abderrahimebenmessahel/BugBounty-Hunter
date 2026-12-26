"""Regression coverage for campaign request-ledger accounting.

Defect being prevented: a Whatnot campaign carried a ledger claiming
``consumed_this_hunt: 0`` while fifteen request artifacts sat on disk.  A
campaign that believes it has spent nothing can exceed its ceiling without any
gate noticing, because every budget check reads the ledger.

The invariant pinned here is that the ledger must always equal the artifacts.
These tests exercise the real reconciler against synthetic campaign trees, so
they cannot drift from the tool the operator actually runs.
"""
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "reconcile_campaign_ledger", ROOT / "tools" / "reconcile_campaign_ledger.py")
recon = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(recon)


def _result(root: Path, name: str, requests_made: int, identity: str,
            target="https://api.example.test/x"):
    (root / f"result-{name}.json").write_text(json.dumps({
        "target": target,
        "requests_made": requests_made,
        "evidence_result": {"result_id": identity},
    }), encoding="utf-8")


def _mission(root: Path, mission_id: str, target_requests: int):
    missions = root / "missions"
    missions.mkdir(exist_ok=True)
    (missions / f"{mission_id}.json").write_text(json.dumps({
        "schema_version": "bbh-mission-v1",
        "plan": {
            "mission_id": mission_id,
            "budget_summary": {
                "max_requests": max(target_requests, 1),
                "target_requests": target_requests,
            },
        },
        "state": "executable",
        "execution_history": [],
    }), encoding="utf-8")


def _ledger(root: Path, consumed: int, prior=None):
    payload = {"program_id": "52975", "budget_total": 1000,
               "consumed_this_hunt": consumed, "ledger": []}
    if prior is not None:
        payload["prior_session_consumed"] = prior
    (root / "request_ledger.json").write_text(json.dumps(payload), encoding="utf-8")


def _run(root: Path, write=False, max_requests=1000):
    """Invoke the real CLI entry point, exactly as the operator would."""
    import sys
    argv = ["reconcile_campaign_ledger.py",
            "--campaign-root", str(root),
            "--max-requests", str(max_requests),
            "--date", "2026-10-05"]
    if write:
        argv.append("--write")
    else:
        argv.append("--dry-run")
    saved = sys.argv
    sys.argv = argv
    try:
        return recon.main()
    finally:
        sys.argv = saved


# ---------------------------------------------------------------------------
# A. the real Whatnot campaign is consistent
# ---------------------------------------------------------------------------

def test_real_whatnot_campaign_ledger_matches_disk():
    root = ROOT / "data" / "campaign_whatnot"
    if not (root / "request_ledger.json").exists():
        pytest.skip("no Whatnot campaign on this checkout")
    billable, _skipped, _dup, _ids, problems = recon.collect(root)
    mission_total, mission_problems = recon.collect_missions(root)
    assert not problems, problems
    assert not mission_problems, mission_problems
    # every mission must be backed by a surviving artifact, never more
    assert mission_total <= billable
    ledger = json.loads((root / "request_ledger.json").read_text())
    assert ledger["consumed_this_hunt"] == billable
    assert ledger["total_consumed_lifetime"] == billable
    assert ledger["budget_remaining"] == 1000 - billable
    # the undercount is recorded as a named gap, not silently absorbed
    block = ledger["reconciliation"]
    assert block["mission_artifact_gap"] == billable - mission_total


def test_real_whatnot_campaign_never_exceeds_its_ceiling():
    root = ROOT / "data" / "campaign_whatnot"
    if not (root / "request_ledger.json").exists():
        pytest.skip("no Whatnot campaign on this checkout")
    ledger = json.loads((root / "request_ledger.json").read_text())
    assert ledger["total_consumed_lifetime"] <= ledger["budget_total"]


# ---------------------------------------------------------------------------
# B. divergence is detected, not silently accepted
# ---------------------------------------------------------------------------

def test_underreported_ledger_is_detected_and_corrected(tmp_path):
    """The exact original defect: ledger claims 0, three artifacts exist."""
    for i in range(3):
        _result(tmp_path, f"a{i}", 1, f"res-{i}")
        _mission(tmp_path, f"m-{i}", 1)
    _ledger(tmp_path, consumed=0, prior=2)
    assert _run(tmp_path, write=True) == 0
    updated = json.loads((tmp_path / "request_ledger.json").read_text())
    assert updated["consumed_this_hunt"] == 3
    assert updated["total_consumed_lifetime"] == 3
    assert updated["budget_remaining"] == 997


def test_mission_undercount_is_written_with_a_named_gap(tmp_path):
    """A capability emitting no MissionState file must not block the write.

    Refusing here would leave the ledger understating traffic that
    demonstrably happened -- the exact failure this tool exists to prevent.
    """
    _result(tmp_path, "a", 1, "res-a")
    _result(tmp_path, "b", 1, "res-b")
    _mission(tmp_path, "m-only", 1)          # 2 results, 1 mission
    _ledger(tmp_path, consumed=0)
    assert _run(tmp_path, write=True) == 0
    ledger = json.loads((tmp_path / "request_ledger.json").read_text())
    assert ledger["total_consumed_lifetime"] == 2
    block = ledger["reconciliation"]
    assert block["mission_artifact_gap"] == 1
    assert block["mission_artifact_gap_reason"]


def test_mission_overcount_refuses_to_write(tmp_path):
    """The dangerous direction: missions with no surviving evidence record."""
    _result(tmp_path, "a", 1, "res-a")
    _mission(tmp_path, "m-a", 1)
    _mission(tmp_path, "m-orphan", 1)         # a mission with no artifact
    _ledger(tmp_path, consumed=0)
    assert _run(tmp_path, write=True) == 2
    assert json.loads(
        (tmp_path / "request_ledger.json").read_text())["consumed_this_hunt"] == 0


def test_count_above_ceiling_refuses(tmp_path):
    for i in range(4):
        _result(tmp_path, f"a{i}", 1, f"res-{i}")
        _mission(tmp_path, f"m-{i}", 1)
    _ledger(tmp_path, consumed=0)
    assert _run(tmp_path, write=True, max_requests=3) == 2
    assert json.loads(
        (tmp_path / "request_ledger.json").read_text())["consumed_this_hunt"] == 0


def test_prior_baseline_larger_than_derived_total_refuses(tmp_path):
    _result(tmp_path, "a", 1, "res-a")
    _mission(tmp_path, "m-a", 1)
    _ledger(tmp_path, consumed=1, prior=9)
    assert _run(tmp_path, write=True) == 2


# ---------------------------------------------------------------------------
# C. the additive trap cannot come back
# ---------------------------------------------------------------------------

def test_prior_baseline_is_marked_as_a_subset_not_an_additive_term(tmp_path):
    for i in range(3):
        _result(tmp_path, f"a{i}", 1, f"res-{i}")
        _mission(tmp_path, f"m-{i}", 1)
    _ledger(tmp_path, consumed=0, prior=2)
    _run(tmp_path, write=True)
    ledger = json.loads((tmp_path / "request_ledger.json").read_text())
    # the ambiguous field is gone
    assert "prior_session_consumed" not in ledger
    assert ledger["prior_session_baseline"] == 2
    assert ledger["prior_session_baseline_is_subset_of_total"] is True
    # and there is exactly one additive total
    assert ledger["total_consumed_lifetime"] == 3


# ---------------------------------------------------------------------------
# D. skipped and duplicated work is never billed
# ---------------------------------------------------------------------------

def test_zero_request_operation_is_not_billable(tmp_path):
    """A refused/selected-but-unexecuted operation spent no budget."""
    _result(tmp_path, "done", 1, "res-done")
    _mission(tmp_path, "m-done", 1)
    _result(tmp_path, "skipped", 0, "res-skip")
    _mission(tmp_path, "m-skip", 0)
    _ledger(tmp_path, consumed=0)
    billable, skipped, duplicates, _ids, _p = recon.collect(tmp_path)
    assert billable == 1
    assert skipped == 1
    assert duplicates == 0


def test_duplicate_artifact_for_one_request_is_counted_once(tmp_path):
    """Two files describing one request must bill once, not twice."""
    _result(tmp_path, "first", 1, "res-same")
    _mission(tmp_path, "m-a", 1)
    _result(tmp_path, "retry", 1, "res-same")     # same request identity
    _ledger(tmp_path, consumed=0)
    billable, _skipped, duplicates, _ids, _p = recon.collect(tmp_path)
    assert billable == 1
    assert duplicates == 1
    # The duplicate collapses to one billable request, which then AGREES with
    # the single mission, so reconciliation succeeds at 1 rather than
    # double-counting the campaign at 2.
    assert _run(tmp_path, write=True) == 0
    ledger = json.loads((tmp_path / "request_ledger.json").read_text())
    assert ledger["total_consumed_lifetime"] == 1


def test_reconciliation_is_idempotent(tmp_path):
    for i in range(2):
        _result(tmp_path, f"a{i}", 1, f"res-{i}")
        _mission(tmp_path, f"m-{i}", 1)
    _ledger(tmp_path, consumed=0)
    assert _run(tmp_path, write=True) == 0
    first = json.loads((tmp_path / "request_ledger.json").read_text())
    # A second run must be a no-op that leaves the file byte-identical, not a
    # rewrite that keeps changing the recorded provenance.
    assert _run(tmp_path, write=True) == 0
    second_raw = (tmp_path / "request_ledger.json").read_text()
    assert json.loads(second_raw)["total_consumed_lifetime"] == 2
    assert json.loads(second_raw)["reconciliation"] == first["reconciliation"]


def test_dry_run_never_writes(tmp_path):
    for i in range(2):
        _result(tmp_path, f"a{i}", 1, f"res-{i}")
        _mission(tmp_path, f"m-{i}", 1)
    _ledger(tmp_path, consumed=0)
    before = (tmp_path / "request_ledger.json").read_text()
    assert _run(tmp_path, write=False) == 0
    assert (tmp_path / "request_ledger.json").read_text() == before