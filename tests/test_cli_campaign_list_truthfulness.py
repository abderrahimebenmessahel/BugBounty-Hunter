"""The operator console must see EVERY campaign store, not only the registry.

``bbh campaign launch`` and the GUI launch action create a campaign in
``data/autonomous_campaigns``.  ``bbh campaign start`` creates one in
``data/campaign_manager``.  ``list`` used to read only the second store, so a
launched campaign was invisible and the command printed "No campaigns found"
while a campaign was running -- a truthful-state defect, not a cosmetic one.

These tests prove:

* ``list`` reports both stores, each row labelled with its ``source``;
* ``list`` does not double-report a campaign id present in both;
* ``show`` resolves an autonomous campaign that ``list`` just printed, so the
  two commands cannot disagree;
* a genuinely empty tree still says so.

Offline, ``tmp_path`` only.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from bugbounty.cli.commands.campaign import (  # noqa: E402
    cmd_campaign_list, cmd_campaign_show)

CAMPAIGN_ID = "camp-coverage-abcdef123456"
PROGRAM_ID = "999999"


def _write_autonomous_state(data_dir: Path) -> None:
    root = data_dir / "autonomous_campaigns" / CAMPAIGN_ID
    root.mkdir(parents=True, exist_ok=True)
    (root / "state.json").write_text(json.dumps({
        "schema_version": "bbh-campaign-scheduler-v1",
        "campaign_id": CAMPAIGN_ID,
        "program_id": PROGRAM_ID,
        "mode": "coverage",
        "status": "awaiting_approval",
        "paused_by": "",
        "terminal_reason": "",
        "iterations": 7,
        "updated_utc": "2026-11-29T00:00:00Z",
        "input_requests": [
            {"request_id": "ireq-1", "question_kind": "credential_reference",
             "asset": "app.example.com",
             "capability_id": "controlled_public_surface_observation",
             "status": "pending"},
        ],
        "approvals": [
            {"fingerprint": "opfp-0123456789abcdef", "status": "pending"},
        ],
    }, indent=2), encoding="utf-8")


class Args:
    """The namespace ``cmd_campaign_list``/``cmd_campaign_show`` read."""

    def __init__(self, data_dir: Path, *, as_json: bool = True,
                 campaign_id: str = "") -> None:
        self.data_dir = str(data_dir)
        self.json = as_json
        self.config = None
        self.campaign_id = campaign_id


def test_list_reports_an_autonomous_campaign(tmp_path, capsys) -> None:
    _write_autonomous_state(tmp_path)

    code = cmd_campaign_list(Args(tmp_path))
    assert code == 0

    rows = json.loads(capsys.readouterr().out)
    autonomous = [r for r in rows if r["source"] == "autonomous_campaign"]
    assert len(autonomous) == 1, rows
    row = autonomous[0]
    assert row["campaign_id"] == CAMPAIGN_ID
    assert row["status"] == "awaiting_approval"
    assert row["program_id"] == PROGRAM_ID
    # The fields an operator needs to act on the row are present.
    assert row["iterations"] == 7
    assert len(row["pending_input_requests"]) == 1


def test_list_human_output_shows_the_autonomous_table(
        tmp_path, capsys) -> None:
    _write_autonomous_state(tmp_path)

    assert cmd_campaign_list(Args(tmp_path, as_json=False)) == 0
    out = capsys.readouterr().out
    assert "autonomous scheduler" in out
    assert CAMPAIGN_ID[:24] in out
    # The pending input count is surfaced, not hidden behind the status.
    assert "inputs" in out


def test_an_empty_tree_says_so_and_still_offers_both_entry_points(
        tmp_path, capsys) -> None:
    assert cmd_campaign_list(Args(tmp_path, as_json=False)) == 0
    out = capsys.readouterr().out
    assert "No campaigns found" in out
    assert "campaign start" in out and "campaign launch" in out


def test_a_campaign_in_both_stores_is_reported_once(tmp_path, capsys) -> None:
    """The manager row wins; the autonomous duplicate is skipped, not doubled."""
    _write_autonomous_state(tmp_path)
    registry = tmp_path / "campaign_manager" / CAMPAIGN_ID
    registry.mkdir(parents=True, exist_ok=True)
    (registry / "record.json").write_text(json.dumps({
        "campaign_id": CAMPAIGN_ID,
        "program_id": PROGRAM_ID,
        "capability_id": "controlled_public_surface_observation",
        "objective": "observe",
        "autonomy_level": 0,
        "state": "planned",
        "created_at": "2026-11-29T00:00:00Z",
        "updated_at": "2026-11-29T00:00:00Z",
    }), encoding="utf-8")

    assert cmd_campaign_list(Args(tmp_path)) == 0
    rows = json.loads(capsys.readouterr().out)
    matching = [r for r in rows if r["campaign_id"] == CAMPAIGN_ID]
    assert len(matching) == 1, matching
    assert matching[0]["source"] == "campaign_manager"


def test_show_resolves_what_list_printed(tmp_path, capsys) -> None:
    """``list`` must not print an id that ``show`` then refuses."""
    _write_autonomous_state(tmp_path)

    assert cmd_campaign_show(
        Args(tmp_path, campaign_id=CAMPAIGN_ID)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["campaign_id"] == CAMPAIGN_ID
    assert payload["source"] == "autonomous_campaign"
    assert payload["status"] == "awaiting_approval"


def test_show_still_refuses_an_id_in_neither_store(tmp_path, capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        cmd_campaign_show(Args(tmp_path, campaign_id="camp-does-not-exist"))
    assert exc.value.code == 1
    assert "not found" in capsys.readouterr().err.lower()
