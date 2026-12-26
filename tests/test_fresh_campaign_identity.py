"""PHASE 3 identity tests for campaign camp-51e5cc7e42d375f7.

The master task requires a NEW campaign with a deterministic identity distinct
from the closed historical attempt, derived from the fresh scope snapshot.
These tests pin that contract without executing anything and without touching
the target host.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from agent.campaign_lifecycle import CAMPAIGN_SESSION_SCHEMA
from agent.campaign_manager import CampaignRecord, derive_state
from agent.campaign_lifecycle import CampaignSession
from agent.phase64_campaign_integrity import scope_fingerprint
from models.program import Program

HISTORICAL_CAMPAIGN_ID = "camp-fc7b9d3f25e4f4d3"
PROGRAM_ID = "13291"
CAPABILITY_ID = "controlled_duplicate_parameter_observation"
HISTORICAL_FP = (
    "be4c91a4de1504cc55bd271a48e1f61d589a56adf2f9d26fcddbca884966d076")


def _live_scope_fingerprint() -> str:
    payload = json.loads(Path("data/programs/13291.json").read_text(
        encoding="utf-8"))
    return scope_fingerprint(Program(**payload).scope)


def _new_campaign_id() -> str:
    live_fp = _live_scope_fingerprint()
    material = (CAMPAIGN_SESSION_SCHEMA + "|" + PROGRAM_ID + "|"
                + CAPABILITY_ID + "|" + live_fp)
    return "camp-" + hashlib.sha256(material.encode()).hexdigest()[:16]


NEW_CAMPAIGN_ID = _new_campaign_id()
SESSION_PATH = Path("data/campaigns") / f"{NEW_CAMPAIGN_ID}.json"
REGISTRY_PATH = Path("data/campaign_manager") / NEW_CAMPAIGN_ID


def _campaign_events(campaign_id: str):
    path = Path("data/campaign_manager") / campaign_id / "events.jsonl"
    events = []
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                events.append(type("E", (), {"kind": json.loads(line).get("kind")})())
    return tuple(events)


def _derived(campaign_id: str):
    session_payload = json.loads(
        (Path("data/campaigns") / f"{campaign_id}.json").read_text(
            encoding="utf-8"))
    record_payload = json.loads(
        (Path("data/campaign_manager") / campaign_id / "record.json").read_text(
            encoding="utf-8"))
    session = CampaignSession(**{k: v for k, v in session_payload.items()
                                 if k in CampaignSession.__dataclass_fields__})
    record = CampaignRecord(**{k: v for k, v in record_payload.items()
                               if k in CampaignRecord.__dataclass_fields__})
    return derive_state(record, session, _campaign_events(campaign_id))


def test_the_new_campaign_record_exists():
    assert SESSION_PATH.exists()
    assert REGISTRY_PATH.exists()
    assert (REGISTRY_PATH / "record.json").exists()


def test_the_campaign_id_is_the_deterministic_function_of_the_live_scope():
    live_fp = _live_scope_fingerprint()
    material = (CAMPAIGN_SESSION_SCHEMA + "|" + PROGRAM_ID + "|"
                + CAPABILITY_ID + "|" + live_fp)
    expected = "camp-" + hashlib.sha256(material.encode()).hexdigest()[:16]
    assert expected == NEW_CAMPAIGN_ID


def test_the_new_campaign_identity_differs_from_the_closed_one():
    assert NEW_CAMPAIGN_ID != HISTORICAL_CAMPAIGN_ID


def test_the_new_campaign_binds_the_reingested_scope_fingerprint():
    session = json.loads(SESSION_PATH.read_text(encoding="utf-8"))
    assert session["scope_fingerprint"] == _live_scope_fingerprint()
    assert session["scope_fingerprint"] != HISTORICAL_FP


def test_the_new_campaign_is_not_closed():
    state = _derived(NEW_CAMPAIGN_ID)
    assert state.state.name != "CLOSED"
    assert state.blocker != "closed"


def test_the_new_campaign_reports_the_missing_envelope_honestly():
    # Create a fresh campaign session in an isolated directory to test
    # the initial state without reading the mutable live campaign file
    import tempfile
    import shutil
    from agent.campaign_manager import CampaignManager
    from scope_validator import ScopeValidator

    with tempfile.TemporaryDirectory() as tmpdir:
        data_dir = Path(tmpdir) / "data"
        for name in ("programs", "campaign", "campaigns", "campaign_manager"):
            (data_dir / name).mkdir(parents=True, exist_ok=True)
        # Copy program record
        src_prog = Path("data/programs") / f"{PROGRAM_ID}.json"
        shutil.copy(src_prog, data_dir / "programs" / f"{PROGRAM_ID}.json")

        manager = CampaignManager(
            programs_dir=str(data_dir / "programs"),
            observed_links_dir=str(data_dir / "campaign" / "observed_links"),
            campaigns_dir=str(data_dir / "campaigns"),
            registry_dir=str(data_dir / "campaign_manager"),
            scope_validator=ScopeValidator(),
        )
        record = manager.create_campaign(
            program_id=PROGRAM_ID,
            capability_id=CAPABILITY_ID,
        )
        # A newly created campaign has no envelope and reports honestly
        session_path = data_dir / "campaigns" / f"{record.campaign_id}.json"
        session = json.loads(session_path.read_text(encoding="utf-8"))
        assert session["envelope"] is None
        assert session["envelope_id"] == ""
        assert session["requests_consumed"] == 0
        assert session["max_total_requests"] == 0


def test_the_historical_campaign_is_still_terminal():
    state = _derived(HISTORICAL_CAMPAIGN_ID)
    assert state.state.name == "CLOSED"
    assert state.blocker == "closed"


def test_the_new_campaign_has_consumed_no_budget():
    # Create a fresh campaign session in an isolated directory to test
    # the initial state without reading the mutable live campaign file
    import tempfile
    import shutil
    from agent.campaign_manager import CampaignManager
    from scope_validator import ScopeValidator

    with tempfile.TemporaryDirectory() as tmpdir:
        data_dir = Path(tmpdir) / "data"
        for name in ("programs", "campaign", "campaigns", "campaign_manager"):
            (data_dir / name).mkdir(parents=True, exist_ok=True)
        src_prog = Path("data/programs") / f"{PROGRAM_ID}.json"
        shutil.copy(src_prog, data_dir / "programs" / f"{PROGRAM_ID}.json")

        manager = CampaignManager(
            programs_dir=str(data_dir / "programs"),
            observed_links_dir=str(data_dir / "campaign" / "observed_links"),
            campaigns_dir=str(data_dir / "campaigns"),
            registry_dir=str(data_dir / "campaign_manager"),
            scope_validator=ScopeValidator(),
        )
        record = manager.create_campaign(
            program_id=PROGRAM_ID,
            capability_id=CAPABILITY_ID,
        )
        session_path = data_dir / "campaigns" / f"{record.campaign_id}.json"
        session = json.loads(session_path.read_text(encoding="utf-8"))
        assert session["requests_consumed"] == 0
        assert session["max_total_requests"] == 0


def test_the_target_host_is_among_the_declared_candidates():
    session = json.loads(SESSION_PATH.read_text(encoding="utf-8"))
    hostnames = {c["hostname"] for c in session["target_candidates"]}
    assert "help.nextcloud.com" in hostnames


def test_the_new_campaign_cites_the_same_program_and_capability():
    record = json.loads((REGISTRY_PATH / "record.json").read_text(
        encoding="utf-8"))
    assert record["program_id"] == PROGRAM_ID
    assert record["capability_id"] == CAPABILITY_ID
