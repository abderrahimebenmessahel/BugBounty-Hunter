"""The live view is bounded, and a bounded view never lies about itself.

The live ``camp-comprehensive-e02551cca4b5`` carries 22,569 candidate edges
(21.4 MB) beside a 53 MB ``report.json``, and ``campaign_state`` returned the
whole record: the Operator Console rendered it on EVERY refresh, so one
console view cost ~162 MB of decode and re-serialization for a dashboard that
shows a handful of counts.

What this file locks in:

* the live view caps each large collection, so a console refresh cannot cost
  a file's worth of decode;
* the TRUE totals are always reported, so a count never becomes a cap;
* every truncated collection is NAMED as bounded, so a truncated list is
  never mistaken for a complete one;
* the operator's actionable queues are never truncated -- a cap that hid a
  pending approval would silently stop the campaign's own progress;
* the campaign report is not embedded by default, and IS available when the
  caller asks for it explicitly.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.autonomous_launch import (  # noqa: E402
    BOUNDED_VIEW_COLLECTIONS, LIVE_VIEW_LIMIT, campaign_state)
from agent.campaign_scheduler import SCHEDULER_SCHEMA_VERSION  # noqa: E402

CAMPAIGN = "camp-bounded-view"
BIG = LIVE_VIEW_LIMIT + 40


def _state_payload(**overrides: Any) -> Dict[str, Any]:
    """A valid scheduler state carrying more entries than the view carries."""
    payload: Dict[str, Any] = {
        "schema_version": SCHEDULER_SCHEMA_VERSION,
        "campaign_id": CAMPAIGN, "program_id": "prog-bounded",
        "mode": "coverage", "status": "running",
        "plan": {"assets": [{"asset": "a.example.com"}]},
        "coverage": [{"asset": "a%d.example.com" % i, "state": "planned"}
                     for i in range(BIG)],
        "observations": [{"observation_id": "o%d" % i, "asset": "a"}
                         for i in range(BIG)],
        "hypotheses": [{"hypothesis_id": "h%d" % i} for i in range(BIG)],
        "chains": [{"chain_id": "c%d" % i} for i in range(BIG)],
        "candidate_edges": [{"edge_id": "e%d" % i} for i in range(BIG)],
        "edge_validations": [{"edge_id": "e%d" % i} for i in range(BIG)],
        "follow_up_proposals": [{"proposal_id": "f%d" % i}
                                for i in range(BIG)],
        "unresolved_transitions": [{"transition_id": "u%d" % i}
                                   for i in range(BIG)],
        "input_requests": [
            {"request_id": "ireq-%d" % i, "status": "pending"}
            for i in range(BIG)],
        "approvals": [
            {"fingerprint": "opfp-%d" % i, "status": "pending"}
            for i in range(BIG)],
        "budgets": {"campaign_request_limit": 100},
        "attempts": ["opid-%d" % i for i in range(BIG)],
        "parked": [{"opid": "opid-%d" % i} for i in range(BIG)],
        "iterations": BIG,
    }
    payload.update(overrides)
    return payload


def _write_state(tmp: Path, **overrides: Any) -> None:
    path = tmp / "autonomous_campaigns" / CAMPAIGN / "state.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_state_payload(**overrides), sort_keys=True),
                    encoding="utf-8")


def _view(tmp: Path, **kwargs: Any) -> Mapping[str, Any]:
    payload = campaign_state(tmp, CAMPAIGN, **kwargs)
    assert payload is not None
    return payload


# -- 1. the view is bounded ---------------------------------------------------

def test_every_collection_is_capped() -> None:
    """The console refresh no longer costs a file's worth of decode."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write_state(tmp)
        view = _view(tmp)
        for name in BOUNDED_VIEW_COLLECTIONS:
            assert len(view[name]) <= LIVE_VIEW_LIMIT, (
                "%s carries %d entries: the view is not bounded"
                % (name, len(view[name])))


def test_the_true_totals_are_reported_beside_the_cap() -> None:
    """A count never becomes a cap."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write_state(tmp)
        view = _view(tmp)
        totals = view["totals"]
        for name in BOUNDED_VIEW_COLLECTIONS:
            assert totals[name] == BIG, (name, totals[name])
        assert view["view_limit"] == LIVE_VIEW_LIMIT


def test_the_view_does_not_grow_with_the_record() -> None:
    """The measurable form of the acceptance criterion.

    A small state is legitimately SMALLER than its own view (the plan and the
    totals are not collections), so "the view is smaller" is the wrong test.
    The defect this bound fixes is that the view's cost scaled with the
    RECORD: a 108 MB state produced a 108 MB view.  So the view must stay the
    same size while the record grows.
    """
    sizes: List[int] = []
    records: List[int] = []
    for multiplier in (1, 8):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            _write_state(tmp, observations=[
                {"observation_id": "o%d" % i, "asset": "a"}
                for i in range(BIG * multiplier)])
            records.append(
                (tmp / "autonomous_campaigns" / CAMPAIGN /
                 "state.json").stat().st_size)
            sizes.append(len(json.dumps(
                _view(tmp), sort_keys=True, default=str).encode("utf-8")))
    assert records[1] > records[0] * 1.5, records
    assert sizes[1] <= sizes[0] * 1.5, (
        "the view grew %d -> %d bytes while the record grew %d -> %d: the "
        "bound does not hold" % (sizes[0], sizes[1], records[0], records[1]))


def test_an_explicit_limit_is_honored() -> None:
    """A caller may ask for a wider or narrower view."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write_state(tmp)
        assert len(_view(tmp, view_limit=8)["chains"]) == 8
        assert _view(tmp, view_limit=8)["bounded"], "no cap was reported"
        # A limit at or below zero is the explicit opt-out for a caller that
        # genuinely wants everything (an export, not a console refresh).  It
        # is deliberately NOT an empty view, which would be a silently
        # useless one.
        everything = _view(tmp, view_limit=0)
        for name in BOUNDED_VIEW_COLLECTIONS:
            assert len(everything[name]) == BIG, name
            assert name not in everything["bounded"], name


# -- 2. a truncated list is never mistaken for a complete one ----------------

def test_every_truncated_collection_is_named_as_bounded() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write_state(tmp)
        view = _view(tmp)
        assert sorted(view["bounded"]) == sorted(BOUNDED_VIEW_COLLECTIONS), (
            "a truncated collection was not reported as bounded: %r"
            % (view["bounded"],))


def test_an_uncapped_campaign_reports_nothing_bounded() -> None:
    """No false truncation claim when everything fits."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write_state(tmp, coverage=[{"asset": "a", "state": "planned"}])
        view = _view(tmp)
        assert "coverage" not in view["bounded"]
        assert view["bounded"], view["bounded"]
        assert view["totals"]["coverage"] == 1


def test_a_bound_marker_names_the_cap_that_produced_it() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write_state(tmp)
        view = _view(tmp, view_limit=10)
        for name in BOUNDED_VIEW_COLLECTIONS:
            assert len(view[name]) == 10, name
            assert name in view["bounded"], name
            assert view["totals"][name] == BIG, name


# -- 3. the actionable queues are never truncated ----------------------------

def test_a_pending_approval_is_never_capped_away() -> None:
    """Hiding a pending approval would silently stop the campaign."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write_state(tmp)
        view = _view(tmp, view_limit=4)
        assert len(view["approvals"]) == BIG, (
            "the approval queue was truncated to %d" % len(view["approvals"]))
        assert "approvals" not in view["bounded"]


def test_an_unanswered_input_request_is_never_capped_away() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write_state(tmp)
        view = _view(tmp, view_limit=4)
        assert len(view["input_requests"]) == BIG
        assert "input_requests" not in view["bounded"]
        pending = [r for r in view["input_requests"]
                   if r.get("status") == "pending"]
        assert len(pending) == BIG, (
            "a bounded view must still let the operator see what is waiting")


# -- 4. the report -----------------------------------------------------------

def test_the_report_is_not_embedded_by_default() -> None:
    """A console refresh must not decode 53 MB."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write_state(tmp)
        payload = _state_payload()
        (tmp / "autonomous_campaigns" / CAMPAIGN / "report.json").write_text(
            json.dumps({"findings": [], "huge": "x" * 4096}), encoding="utf-8")
        view = _view(tmp)
        assert view["report"] is None
        assert view["report_included"] is False
        assert view["report_available"] is True


def test_the_report_is_none_when_absent_and_marked_unavailable() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write_state(tmp)
        view = _view(tmp)
        assert view["report_available"] is False
        assert view["report"] is None


def test_an_explicit_ask_returns_the_whole_report() -> None:
    """The operator choosing to export is a different request."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write_state(tmp)
        report = {"findings": [{"id": "f1", "status": "confirmed"}]}
        (tmp / "autonomous_campaigns" / CAMPAIGN / "report.json").write_text(
            json.dumps(report, sort_keys=True), encoding="utf-8")
        view = _view(tmp, include_report=True)
        assert view["report"] == report
        assert view["report_included"] is True


# -- 5. nothing is invented --------------------------------------------------

def test_an_absent_campaign_yields_no_view() -> None:
    with tempfile.TemporaryDirectory() as raw:
        assert campaign_state(Path(raw), "camp-nope") is None


def test_the_plans_summary_and_budgets_survive_the_bound() -> None:
    """What the console actually reads every refresh is still complete."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write_state(tmp)
        view = _view(tmp)
        assert view["plan_summary"]
        assert view["budgets"]["campaign_request_limit"] == 100
        assert view["status"] == "running"
        assert view["iterations"] == BIG
