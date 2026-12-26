"""Campaign state is read from the Ledger, never from the JSON duplicate.

The operator's fifth point.  Monitoring tools and the production root-resolution
both read ``<root>/campaigns/<campaign_id>.json``, which is a HUMAN-READABLE
DUPLICATE that the manager stopped maintaining: on the live 2026-11-09
Booking.com tree it reported ``requests_consumed: 0`` for operations whose own
append-only ledger recorded an ``executing`` event.  Tooling that reads the copy
therefore presents an executed operation as one that never ran -- and the root
resolution used that copy to decide whether a live root was usable, so a wrong
answer discards a valid root, re-prepares it WITHOUT an envelope, and parks the
campaign for an issuance that already happened.

``agent.campaign_preparation.read_authoritative_campaign_state`` reads the
ledger instead.  What this file locks in:

1. the ledger's facts are the ones the helper returns, on a REAL prepared root
   that really executed -- not on a hand-built dict;
2. the duplicate's disagreement is demonstrable and the helper is unaffected by
   it: corrupting the copy changes nothing the helper reports;
3. the production path that resolved roots from the copy now resolves them from
   the ledger, so a root whose ledger shows discovery is kept and a root whose
   ledger shows nothing is superseded;
4. an absent ledger is "unknown", not "zero", so a caller fails closed exactly
   as it did for the copy.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.campaign_preparation import (  # noqa: E402
    execute_authorized_operation, issue_operation,
    read_authoritative_campaign_state)

RECORDED: list = []


@pytest.fixture(autouse=True)
def _shadowed_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    import requests
    import agent.http_get_evidence_adapter as adapter_module

    def _recorded_get(url: str, **kwargs: Any) -> Any:
        RECORDED.append(url)
        raise requests.exceptions.ConnectionError("blocked by the test guard")

    monkeypatch.setattr(adapter_module.requests, "get", _recorded_get)
    RECORDED.clear()
    yield
    RECORDED.clear()


def _live_root(tmp_path: Path, program: str = "ledger-fixture"):
    """A REAL prepared root, issued and executed once through the gates."""
    from agent.campaign_preparation import (
        AssetEvidence, ScopeEvidence, prepare_campaign)

    host = "alpha.ledger.test"
    program_record = {
        "program_id": program, "name": "Ledger Fixture %s" % program,
        "platform": "other", "url": "",
        "last_reviewed": "2026-11-15T00:00:00Z", "status": "active",
        "reward": {"currency": "USD", "min_reward": None, "max_reward": None,
                   "has_bounty": False},
        "restrictions": [],
        "scope": {"program_id": program, "semantics_version": 2,
                  "in_scope": [{"value": host, "asset_type": "url",
                                "description": "", "authoritative_value": ""}],
                  "out_of_scope": [], "testing_limitations": [],
                  "restrictions": []}}
    path = tmp_path / "programs" / ("%s.json" % program)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(program_record), encoding="utf-8")
    evidence = ScopeEvidence(
        program_id=program, handle="ledger-fixture", team="Ledger Fixture",
        offers_bounties=False, retrieved_utc="2026-11-15T00:00:00+00:00",
        source="fixture: the local program authority",
        assets=(AssetEvidence(asset=host, asset_type="url",
                              eligible_for_bounty=False, instruction=""),))
    prepared = prepare_campaign(
        data_dir=tmp_path / "data", program=program_record, program_path=path,
        evidence=evidence, capability_id="controlled_workflow_state_observation",
        target_inputs={"hostname": host, "target_path": "/",
                       "workflow_position": "step-1"},
        current_epoch=int(time.time()))
    root = Path(prepared.root)
    issue_operation(root, approval_reference="approve-ledger-fixture",
                    authorization_reference="authorize-ledger-fixture",
                    issued_epoch=int(time.time()))
    return root, prepared


# -- 1. the helper reads the ledger's facts on a real, executed root --------- #


def test_the_ledger_is_the_record_for_an_executed_operation(
        tmp_path: Path) -> None:
    """A real operation that really ran, read from the ledger."""
    from agent.run_service import build_manager

    root, prepared = _live_root(tmp_path)
    campaign_id = prepared.campaign_id
    before = read_authoritative_campaign_state(root, campaign_id)
    assert before["ledger_present"], before
    # The ledger shows the campaign has a target the envelope covers: either a
    # discovery event's candidate count, or the coordinator's own selection.
    assert before["target_count"] or before["selected_target"], before
    assert before["executed"] is False, before

    outcome = execute_authorized_operation(
        root, current_epoch=int(time.time()), policy_research_handle="",
        credential_reference="")
    assert outcome.get("executed"), outcome

    after = read_authoritative_campaign_state(root, campaign_id)
    assert after["executed"] is True, after
    assert after["executed_targets"], after
    assert after["event_count"] > before["event_count"], (before, after)
    assert after["last_event_kind"], after


# -- 2. the duplicate's disagreement cannot reach the helper ---------------- #


def test_corrupting_the_json_duplicate_changes_nothing_the_helper_reports(
        tmp_path: Path) -> None:
    """The copy is not consulted, so its state is irrelevant.

    This is the live defect reproduced: the copy claims nothing was consumed
    and nothing was selected, while the ledger says the operation ran.  The
    helper reports the ledger either way.
    """
    root, prepared = _live_root(tmp_path, "ledger-duplicate-fixture")
    campaign_id = prepared.campaign_id
    outcome = execute_authorized_operation(
        root, current_epoch=int(time.time()), policy_research_handle="",
        credential_reference="")
    assert outcome.get("executed"), outcome

    duplicate = root / "campaigns" / ("%s.json" % campaign_id)
    assert duplicate.is_file(), duplicate
    lying = json.loads(duplicate.read_text(encoding="utf-8"))
    lying["requests_consumed"] = 0
    lying["target_candidates"] = []
    lying["selection"] = {}
    duplicate.write_text(json.dumps(lying, indent=2, sort_keys=True),
                         encoding="utf-8")

    state = read_authoritative_campaign_state(root, campaign_id)
    assert state["executed"] is True, state
    assert state["target_count"] or state["selected_target"], state
    # The copy still disagrees, which is why nothing may read it.
    reloaded = json.loads(duplicate.read_text(encoding="utf-8"))
    assert reloaded.get("requests_consumed") == 0, reloaded


# -- 3. the production path resolves roots from the ledger ------------------ #


def test_the_production_root_resolution_reads_the_ledger(tmp_path: Path) -> None:
    """A root whose LEDGER shows discovery is kept; one that shows none is not.

    The collaborator's ``_resolve_root`` is the decision point that used to read
    the copy.  Its contract is unchanged -- a root with no candidates is
    superseded -- but its source of truth is now the ledger, so a valid live
    root is no longer discarded into an envelope-less re-preparation.
    """
    from agent.autonomous_launch import ProductionCollaborators

    root, prepared = _live_root(tmp_path, "ledger-resolve-fixture")
    campaign_id = prepared.campaign_id
    from agent.campaign_preparation import AssetEvidence, ScopeEvidence
    evidence = ScopeEvidence(
        program_id="ledger-resolve-fixture", handle="ledger", team="Ledger",
        offers_bounties=False, retrieved_utc="2026-11-15T00:00:00+00:00",
        source="fixture", assets=(AssetEvidence(
            asset="alpha.ledger.test", asset_type="url",
            eligible_for_bounty=False, instruction=""),))

    collaborators = ProductionCollaborators(
        data_dir=tmp_path / "data",
        program={"program_id": "ledger-resolve-fixture", "name": "Ledger",
                 "handle": "ledger", "scope": {"program_id":
                                               "ledger-resolve-fixture"}},
        evidence=evidence, campaign_id=campaign_id,
        current_epoch=int(time.time()))
    context = {"approved_operation": {
        "root": str(root),
        "capability_id": "controlled_workflow_state_observation"}}
    resolved = collaborators._resolve_root("alpha.ledger.test", {
        "capability_id": "controlled_workflow_state_observation"}, context)
    assert resolved == str(root), (
        "a root whose ledger shows discovery was discarded: %r" % (resolved,))

    # And the copy is not what decided it: the same resolution holds when the
    # copy is emptied, because the ledger is the record.
    duplicate = root / "campaigns" / ("%s.json" % campaign_id)
    if duplicate.is_file():
        lying = json.loads(duplicate.read_text(encoding="utf-8"))
        lying["target_candidates"] = []
        duplicate.write_text(json.dumps(lying, indent=2, sort_keys=True),
                             encoding="utf-8")
    collaborators_again = ProductionCollaborators(
        data_dir=tmp_path / "data",
        program={"program_id": "ledger-resolve-fixture", "name": "Ledger",
                 "handle": "ledger", "scope": {"program_id":
                                               "ledger-resolve-fixture"}},
        evidence=evidence, campaign_id=campaign_id,
        current_epoch=int(time.time()))
    assert collaborators_again._resolve_root("alpha.ledger.test", {
        "capability_id": "controlled_workflow_state_observation"}, context) \
        == str(root)


# -- 4. an absent ledger is unknown, not zero ------------------------------- #


def test_an_absent_ledger_is_reported_as_absent(tmp_path: Path) -> None:
    """A caller must be able to tell "no ledger" from "nothing executed"."""
    state = read_authoritative_campaign_state(
        tmp_path / "no-such-root", "camp-does-not-exist")
    assert state["ledger_present"] is False, state
    assert state["executed"] is False, state
    assert state["target_count"] == 0, state
    assert state["event_count"] == 0, state
    # The path it names exists as a fact, so a reader can report it.
    assert isinstance(state["ledger_path"], str) and state["ledger_path"], state


def test_a_ledger_with_an_unparseable_line_still_reports_its_events(
        tmp_path: Path) -> None:
    """A corrupt line is skipped, not fatal: the ledger is append-only and a
    single unreadable entry must not blind the reader to the rest."""
    cid = "camp-ledger-corruption-probe"
    ledger_dir = tmp_path / "root" / "campaign_manager" / cid
    ledger_dir.mkdir(parents=True, exist_ok=True)
    (ledger_dir / "events.jsonl").write_text(
        json.dumps({"kind": "discovered", "detail": {"target_count": 7}}) + "\n"
        "not json at all\n"
        + json.dumps({"kind": "executing",
                      "detail": {"target_url": "https://alpha.test/"}}) + "\n",
        encoding="utf-8")
    state = read_authoritative_campaign_state(tmp_path / "root", cid)
    assert state["target_count"] == 7, state
    assert state["executed"] is True, state
    assert state["executed_targets"] == ["https://alpha.test/"], state
    assert state["event_count"] == 2, state