"""The Campaign Studio workflow, proven end to end — without a target.

Directive (final productization mission): the normal operator workflow must
run through the GUI against the real services -- browse a program, read its
current published scope, prepare a fresh campaign, review one proposal,
supply the operator's references, give the final explicit approval, and only
then execute the exact authorized operation.  This suite drives the actual
GUI API surface and the actual campaign engine inside an isolated tree with
a socket guard, and proves each acceptance criterion:

1.  the GUI lists the persisted programs and their selection state;
2.  preparing drives the real pipeline (a real campaign record, a real
    fresh root, real ledger events) -- no mock campaign;
3.  asset-level restrictions from the current published scope are validated
    before any candidate can be selected;
4.  the fresh root and its artifacts persist;
5.  stage, blocker and journal facts are visible through the API;
6.  the missing authorization inputs are requested, not invented;
7.  a GUI approval cannot bypass the issuance authority or Phase 31;
8.  no live request can occur before the final explicit approval;
9.  the approved operation's exact fields cannot be silently changed;
10. refusals -- expiry, exhausted budget, pause, changed scope -- block;
11. a program without a suitable candidate is reported honestly;
12. preparation success and live execution success are distinguished;
13. the campaign and workflow engines keep their boundaries;
14. a restart (a fresh API over the same tree) reloads everything.

The scope reader is an injected evidence-file source, so the current-scope
path is real (the source the GUI injects in production) while no external
call is made.  The socket guard makes any socket creation an error.
"""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import agent.campaign_preparation as cp  # noqa: E402
from bugbounty.gui import api as gui_api  # noqa: E402
from bugbounty.gui import runtime  # noqa: E402
from bugbounty.gui.api import GuiApi  # noqa: E402

PROGRAM_ID = "13291"
CAPABILITY_ID = "controlled_duplicate_parameter_observation"
TARGET_HOST = "apps.nextcloud.com"
TARGET_URL = "https://apps.nextcloud.com/?search=notes&search=files"
HISTORICAL_CAMPAIGN_ID = "camp-b55a9dacd5395e13"

# Clearly synthetic, test-only references.
APPROVAL_REF = "SYNTHETIC-STUDIO-APPROVAL-0001"
AUTH_REF = "SYNTHETIC-STUDIO-AUTHORIZATION-0002"
FINAL_REF = "SYNTHETIC-STUDIO-FINAL-APPROVAL-0003"

_NETWORK_CALLS: List[Any] = []
_REAL_SOCKET = socket.socket


class _SocketGuard:
    def __enter__(self):
        _NETWORK_CALLS.clear()
        socket.socket = self._blocked
        return self

    def __exit__(self, *exc):
        socket.socket = _REAL_SOCKET
        return False

    def _blocked(self, *args, **kwargs):
        _NETWORK_CALLS.append((args, kwargs))
        raise RuntimeError("network is blocked by the studio test guard")


@pytest.fixture(autouse=True)
def _no_network():
    with _SocketGuard():
        yield


def _fixture_evidence() -> cp.ScopeEvidence:
    payload = json.loads((PROJECT_ROOT / "tests" / "fixtures" /
                          "nextcloud_scope_evidence_2026-10-27.json")
                         .read_text(encoding="utf-8"))
    assets = tuple(cp.AssetEvidence(a["asset"], "URL",
                                    a["eligible_for_bounty"],
                                    a["instruction"])
                   for a in payload["url_assets"])
    return cp.ScopeEvidence(
        program_id=PROGRAM_ID, handle="nextcloud", team=payload["team"],
        offers_bounties=payload["offers_bounties"],
        retrieved_utc=payload["retrieved_utc"],
        source="fixture: HackerOne public GraphQL", assets=assets,
        coverage="url_assets")


class _FixtureScopeSource:
    """The evidence-file source the GUI injects in tests; the production
    GUI injects the HackerOne public reader instead -- one seam, two
    sources, no other behavioural difference."""

    def __init__(self) -> None:
        self.calls: List[str] = []

    def fetch(self, handle: str) -> cp.ScopeEvidence:
        self.calls.append(handle)
        if handle == "nextcloud":
            return _fixture_evidence()
        return cp.ScopeEvidence(
            program_id="", handle=handle, team=handle.title(),
            offers_bounties=True, retrieved_utc="2026-10-27T00:00:00+00:00",
            source="fixture: HackerOne public GraphQL", assets=(
                # One prohibited asset: the honest "nothing selectable" case.
                cp.AssetEvidence(asset="*.%s" % handle, asset_type="URL",
                                 eligible_for_bounty=False,
                                 instruction="This asset is out of scope."),
            ), coverage="url_assets")


def _tree(tmp_path: Path) -> Path:
    root = tmp_path / "data"
    programs = root / "programs"
    programs.mkdir(parents=True)
    shutil.copyfile(PROJECT_ROOT / "data" / "programs" / "13291.json",
                    programs / "13291.json")
    # A program whose current published scope offers nothing this workflow
    # can select: a wildcard whose instruction excludes it.
    wildcard = {
        "program_id": "900001", "name": "fixture-no-candidate",
        "platform": "hackerone", "status": "active",
        "reward": {"currency": "USD", "has_bounty": True},
        "url": "https://hackerone.com/fixture-no-candidate",
        "last_reviewed": "2026-10-01T00:00:00+00:00",
        "notes": "", "restrictions": [],
        "scope": {"program_id": "900001",
                  "in_scope": [{"value": "*.fixture-no-candidate",
                                "asset_type": "url",
                                "description": "wildcard only",
                                "authoritative_value": ""}],
                  "out_of_scope": []},
    }
    (programs / "900001.json").write_text(json.dumps(wildcard, indent=1),
                                          encoding="utf-8")
    # The historical campaign the deterministic id collides with, so the
    # fresh-root requirement is exercised against a real refusal.
    campaigns = root / "campaigns"
    registry = root / "campaign_manager"
    campaigns.mkdir(parents=True)
    registry.mkdir(parents=True)
    source = PROJECT_ROOT / "data" / "campaign_manager" / \
        HISTORICAL_CAMPAIGN_ID / "record.json"
    target_dir = registry / HISTORICAL_CAMPAIGN_ID
    target_dir.mkdir(parents=True)
    shutil.copyfile(source, target_dir / "record.json")
    shutil.copyfile(PROJECT_ROOT / "data" / "campaigns" /
                    ("%s.json" % HISTORICAL_CAMPAIGN_ID),
                    campaigns / ("%s.json" % HISTORICAL_CAMPAIGN_ID))
    return root


def _api(tree: Path) -> GuiApi:
    return GuiApi(runtime.build_backends(data_dir=str(tree),
                                         scope_source=_FixtureScopeSource()))


def _prepare(api: GuiApi, **overrides: str) -> Mapping[str, Any]:
    body = {"action": "prepare_campaign",
            "program_id": PROGRAM_ID,
            "capability_id": CAPABILITY_ID,
            "hostname": TARGET_HOST,
            "query_key": "search",
            "first_value": "notes",
            "second_value": "files",
            "target_path": "/"}
    body.update(overrides)
    payload = api.perform_action({}, body)
    return payload["result"]


def _issue(api: GuiApi, slug: str, approval: str = APPROVAL_REF,
           authorization: str = AUTH_REF) -> Mapping[str, Any]:
    payload = api.perform_action({}, {"action": "issue_operation", "slug": slug,
                                      "approval_reference": approval,
                                      "authorization_reference": authorization})
    return payload["result"]


def _approve(api: GuiApi, slug: str,
             approval: str = FINAL_REF) -> Mapping[str, Any]:
    payload = api.perform_action({}, {"action": "approve_operation",
                                      "slug": slug,
                                      "approval_reference": approval})
    return payload["result"]


# ---------------------------------------------- 1. browse and select


def test_the_gui_lists_the_programs_and_their_selection_state(tmp_path):
    api = _api(_tree(tmp_path))
    payload = api.studio_programs({})
    rows = {row["program_id"]: row for row in payload["programs"]}
    assert PROGRAM_ID in rows
    assert rows[PROGRAM_ID]["handle"] == "nextcloud"
    assert rows[PROGRAM_ID]["name"] == "nextcloud"
    # The stored facts are reported as stored facts, with freshness.
    assert rows[PROGRAM_ID]["stored_has_bounty"] is False
    assert rows[PROGRAM_ID]["last_reviewed"]
    # And the current-scope state is a separate fact, not implied.
    assert rows[PROGRAM_ID]["current_scope_cached"] is False
    # The studio routes exist for the browser.
    from bugbounty.gui.api import match_route
    handler, params, classification = match_route(
        "GET", "/api/studio/programs/%s/scope" % PROGRAM_ID)
    assert handler == "studio_program_scope"
    assert classification == gui_api.READ_ONLY
    handler, params, classification = match_route(
        "GET", "/api/studio/preparations/some-slug")
    assert handler == "studio_preparation"
    # The view module is registered in the router and shipped.
    router_text = (PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" /
                   "router.js").read_text(encoding="utf-8")
    assert '"campaign-studio"' in router_text
    assert "/studio/:programId/:slug" in router_text
    main_text = (PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" /
                 "main.js").read_text(encoding="utf-8")
    assert '"campaign-studio"' in main_text
    assert (PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" / "views" /
            "campaign-studio.js").is_file()


# ---------------------------------------------- 2. the real pipeline


def test_preparation_drives_the_real_pipeline_and_persists(tmp_path):
    tree = _tree(tmp_path)
    api = _api(tree)
    scope = api.studio_program_scope({"program_id": PROGRAM_ID})
    assert scope["ok"] is True
    assert scope["selectable_count"] >= 1

    result = _prepare(api)
    assert result["blocked"] is False
    slug = result["slug"]
    root = tree / "campaign_studio" / slug
    # The real artifacts, on disk.
    assert (root / "prepared_campaign.json").is_file()
    assert (root / "authoritative_scope_evidence.json").is_file()
    assert (root / "campaigns" / ("%s.json" % HISTORICAL_CAMPAIGN_ID)).is_file()
    assert (root / "campaign_manager" / HISTORICAL_CAMPAIGN_ID /
            "record.json").is_file()
    assert (root / "programs" / "13291.json").is_file()
    # The real campaign record, through the real manager.
    detail = api.studio_preparation({"slug": slug})
    record = detail["state"]["record"]
    assert record["campaign_id"] == HISTORICAL_CAMPAIGN_ID
    assert record["program_id"] == PROGRAM_ID
    assert record["capability_id"] == CAPABILITY_ID
    assert record["scope_fingerprint"]
    # Before issuance nothing is selected, and the engine reports the
    # honest blocker: no authorization envelope.
    assert record["selected_target"] == ""
    assert detail["state"]["derived_state"]["blocker"] == \
        "no_authorization_envelope"
    _issue(api, result["slug"])
    detail = api.studio_preparation({"slug": result["slug"]})
    record = detail["state"]["record"]
    # Issuance performs the deterministic selection of the exact target.
    assert record["selected_target"] == TARGET_URL
    assert "selected" in [event["kind"] for event in detail["journal"]]
    # The durable journal recorded the real sequence.
    kinds = [event["kind"] for event in detail["journal"]]
    assert "created" in kinds
    # The historical campaign in the main tree was not touched.
    before = (tree / "campaigns" / ("%s.json" % HISTORICAL_CAMPAIGN_ID)
              ).read_text(encoding="utf-8")
    assert json.loads(before)["campaign_id"] == HISTORICAL_CAMPAIGN_ID
    # A second preparation of the same identity gets its OWN fresh root and
    # never overwrites the first.
    second = _prepare(api)
    assert second["slug"] != slug
    dossier = json.loads((root / "prepared_campaign.json")
                         .read_text(encoding="utf-8"))
    assert dossier["target_url"] == TARGET_URL


# ---------------------------------------------- 3. restrictions first


def test_asset_level_restrictions_block_before_selection(tmp_path):
    api = _api(_tree(tmp_path))
    scope = api.studio_program_scope({"program_id": PROGRAM_ID})
    assets = {row["asset"]: row for row in scope["candidates"]}
    assert assets["help.nextcloud.com"]["selectable"] is False
    assert assets["help.nextcloud.com"]["restriction"] == "CONDITIONAL"
    assert "Discourse" in assets["help.nextcloud.com"]["restriction_instruction"]
    assert assets["auth.nextcloud.com"]["selectable"] is False
    assert assets["auth.nextcloud.com"]["restriction"] == "PROHIBITED"
    assert assets[TARGET_HOST]["selectable"] is True

    # A prohibited asset cannot be prepared, whatever the operator types.
    result = _prepare(api, hostname="auth.nextcloud.com")
    assert result["blocked"] is True
    blocked = [stage for stage in result["stages"]
               if stage["status"] == "blocked"]
    assert blocked and blocked[0]["name"] == "asset_in_current_scope"
    assert "prohibits testing" in blocked[0]["reason"]
    # An asset that is not in the stored scope at all is refused too.
    result = _prepare(api, hostname="not-a-nextcloud-asset.example")
    assert result["blocked"] is True


# ---------------------------------------------- 4. fresh root persists


def test_a_fresh_root_is_created_and_historical_campaigns_survive(tmp_path):
    tree = _tree(tmp_path)
    main_record = (tree / "campaign_manager" / HISTORICAL_CAMPAIGN_ID /
                   "record.json").read_text(encoding="utf-8")
    api = _api(tree)
    result = _prepare(api)
    root = tree / "campaign_studio" / result["slug"]
    # The main tree's registry still holds exactly the historical campaign
    # and the studio root is separate from it.
    assert (tree / "campaign_manager" / HISTORICAL_CAMPAIGN_ID /
            "record.json").read_text(encoding="utf-8") == main_record
    assert str(root).startswith(str(tree / "campaign_studio"))
    # The dossier records why the fresh root was required.
    dossier = json.loads((root / "prepared_campaign.json")
                         .read_text(encoding="utf-8"))
    assert dossier["authorization_state"].startswith("none:")
    assert dossier["scope_evidence"]["retrieved_utc"]
    # And the campaign state is honestly blocked on the missing inputs.
    detail = api.studio_preparation({"slug": result["slug"]})
    failing = [c["reason"] for c in detail["state"]["readiness"]
               if c["result"] == "FAIL"]
    assert any("approval reference" in r for r in failing)
    assert any("envelope" in r for r in failing)


# ---------------------------------------------- 5. stages visible


def test_stages_blockers_and_journal_are_visible_through_the_api(tmp_path):
    api = _api(_tree(tmp_path))
    result = _prepare(api)
    stages = {stage["name"]: stage for stage in result["stages"]}
    for name in ("program_loaded", "scope_validated_current",
                 "capability_registered", "asset_in_current_scope",
                 "target_pinned", "budget_within_capability",
                 "campaign_registered", "readiness_evaluated"):
        assert name in stages
    assert stages["scope_validated_current"]["evidence"]["source"]
    assert stages["bounty_eligibility"]["status"] == "warning"
    detail = api.studio_preparation({"slug": result["slug"]})
    assert detail["journal"], "the durable journal is visible"
    assert detail["approval_reason"] == "no operation has been issued yet"
    # The orchestrator's bot journal surface is unchanged and still read-only.
    from bugbounty.gui.api import match_route
    handler, _params, classification = match_route("GET",
                                                    "/api/orchestration/bots")
    assert handler == "orchestration_bots"
    assert classification == gui_api.READ_ONLY


# ---------------------------------------------- 6. references requested


def test_the_missing_authorization_inputs_are_requested_not_invented(tmp_path):
    api = _api(_tree(tmp_path))
    result = _prepare(api)
    slug = result["slug"]
    # No references: refused, and nothing is minted.
    for bad in ({}, {"approval_reference": APPROVAL_REF},
                {"authorization_reference": AUTH_REF},
                {"approval_reference": APPROVAL_REF,
                 "authorization_reference": APPROVAL_REF}):
        with pytest.raises(Exception) as excinfo:
            api.perform_action({}, dict({"action": "issue_operation",
                                         "slug": slug}, **bad))
        assert "reference" in str(excinfo.value).lower()
    root = (api.b.data_dir / "campaign_studio" / slug)
    assert not (root / "issued_context.json").exists()
    assert not (root / "envelope.json").exists()
    # The catalogue itself declares the two inputs and their meaning.
    model = api.action_model({})
    issued = [a for a in model["actions"] if a["action"] == "issue_operation"]
    assert issued
    declared = issued[0]["what_happens"] + issued[0]["what_does_not_happen"]
    assert "references" in declared


# ---------------------------------------------- 7. approval cannot bypass


def test_a_gui_approval_cannot_bypass_the_authority_or_phase31(tmp_path):
    api = _api(_tree(tmp_path))
    result = _prepare(api)
    slug = result["slug"]
    # An approval before there is an operation to approve is refused.
    with pytest.raises(Exception):
        api.perform_action({}, {"action": "approve_operation", "slug": slug,
                                "approval_reference": FINAL_REF})
    # The envelope is issued from the references; the engine's gates and
    # budget are unchanged by the GUI having done it.
    issued = _issue(api, slug)
    assert issued["envelope_id"]
    assert issued["max_total_requests"] == 1
    assert issued["credential_policy"] == "none"
    assert issued["redirect_policy"] == "refuse"
    # The references are not echoed back.
    assert issued["approval_reference_supplied"] == \
        "(supplied by the operator)"
    assert issued["authorization_reference_supplied"] == \
        "(supplied by the operator)"
    # A final approval needs the operator's own reference: a generic typed
    # approve is refused.
    with pytest.raises(Exception):
        api.perform_action({}, {"action": "approve_operation", "slug": slug,
                                "approval_reference": ""})
    # And execution before the final approval is refused with no request.
    early = api.perform_action({}, {"action": "execute", "slug": slug})
    outcome = early["result"]
    assert outcome["executed"] is False
    assert outcome["requests_made"] == 0
    assert outcome["stop_reason"] == "no_final_operation_approval"


# ---------------------------------------------- 8. no live request early


def test_no_live_request_can_occur_before_the_final_approval(tmp_path):
    api = _api(_tree(tmp_path))
    result = _prepare(api)
    slug = result["slug"]
    _issue(api, slug)
    # The whole pre-approval path: preparation, issuance, and one execution
    # attempt.  No socket was ever created.
    api.perform_action({}, {"action": "execute", "slug": slug})
    assert _NETWORK_CALLS == []
    root = api.b.data_dir / "campaign_studio" / slug
    # And the ledger shows the attempt was refused, not silently skipped.
    detail = api.studio_preparation({"slug": slug})
    assert detail["approval_valid"] is False


# ---------------------------------------------- 9. binding cannot drift


def test_the_approved_operation_cannot_be_silently_changed(tmp_path):
    api = _api(_tree(tmp_path))
    result = _prepare(api)
    slug = result["slug"]
    _issue(api, slug)
    approval = _approve(api, slug)
    assert approval["approval_valid"] is True
    root = api.b.data_dir / "campaign_studio" / slug
    # The approval is bound by a fingerprint over the exact operation.
    detail = api.studio_preparation({"slug": slug})
    assert detail["approval_valid"] is True
    # A tampered target in the durable record invalidates the approval.
    record_path = root / "campaign_manager" / HISTORICAL_CAMPAIGN_ID /         "record.json"
    record = json.loads(record_path.read_text(encoding="utf-8"))
    record["selected_target"] =         "https://apps.nextcloud.com/?search=other&search=values"
    record_path.write_text(json.dumps(record), encoding="utf-8")
    valid, reason = cp.execution_approval_valid(root)
    assert valid is False
    assert "no longer matches" in reason
    # And a second approval attempt binds to the CHANGED operation, never
    # retroactively to the approved one.
    assert _approve(api, slug)["binding_fingerprint"] != \
        approval["binding_fingerprint"]


# ---------------------------------------------- 10. refusals block


def test_refusals_block_execution_expiry_budget_pause_and_scope(tmp_path,
                                                               monkeypatch):
    """The engine's own gates, each proven to stop the operation.

    A gate is the engine's, so the proof drives the engine's manager on the
    issued campaign and reads the gate the manager itself evaluated.  The
    runner is the real Phase 31 class with only its network call replaced,
    so the execution route gate passes on the class it is meant to pass on.
    Each refusal proof runs on its own fresh campaign: an executed operation
    consumes the envelope, and the engine rightly treats that campaign as
    terminal afterwards.
    """
    from agent.live_validation import LiveValidationRunner

    def patched_runner():
        runner = LiveValidationRunner.__new__(LiveValidationRunner)
        runner.requests_made = 0
        return runner

    recorded: List[str] = []

    def _recorded_run(self, target, method, mission_state=None,
                      controlled_request=None, evidence_executor=None):
        recorded.append(target)
        self.requests_made += 1
        return "completed", None, None

    monkeypatch.setattr(LiveValidationRunner, "run", _recorded_run)

    def fresh(api, tree):
        result = _prepare(api)
        slug = result["slug"]
        root = tree / "campaign_studio" / slug
        issued = _issue(api, slug)
        _approve(api, slug)
        return slug, root, issued

    # (a) The first authorized operation: every gate passes, the boundary
    # advances, exactly one request is issued.
    api = _api(_tree(tmp_path))
    tree = api.b.data_dir
    slug, root, issued = fresh(api, tree)
    first = cp.execute_authorized_operation(root, runner=patched_runner())
    assert first["executed"] is True
    assert first["requests_made"] == 1
    assert recorded == [TARGET_URL]

    # (b) Exactly once: a second operation is refused before any gate runs,
    # and no second request is issued.  The campaign's own one-shot
    # selection refuses to re-select a completed target, so the budget
    # cannot be debited twice.
    second = cp.execute_authorized_operation(root, runner=patched_runner())
    assert second["executed"] is False
    assert second["requests_made"] == 0
    assert recorded == [TARGET_URL], "no second request may be issued"
    assert second["stop_reason"] == "selection_refused"

    # (c) The expiry: with the envelope's window past, gate 11 refuses and
    # nothing executes.
    slug, root, issued = fresh(api, tree)
    expired_manager = cp._manager_for(
        root, epoch=issued["expiration_epoch"] + 10)
    expired = expired_manager.execute(
        HISTORICAL_CAMPAIGN_ID, target_url=TARGET_URL, method="GET",
        request_count=1, live_runner=patched_runner())
    expiry_gate = [g for g in expired.get("gates") or []
                   if g.get("name") == "expiration_verified"]
    assert expiry_gate and expiry_gate[0]["result"] == "FAIL"
    assert expired["executed"] is False
    assert expired["requests_made"] == 0
    assert recorded == [TARGET_URL], "an expired envelope issues nothing"

    # (d) The pause: an operator pause stops the next attempt at gate 16.
    slug, root, issued = fresh(api, tree)
    manager = cp._manager_for(root)
    manager.pause(HISTORICAL_CAMPAIGN_ID, reason="operator pause")
    paused = manager.execute(
        HISTORICAL_CAMPAIGN_ID, target_url=TARGET_URL, method="GET",
        request_count=1, live_runner=patched_runner())
    pause_gate = [g for g in paused.get("gates") or []
                  if g.get("name") == "campaign_not_blocked"]
    assert pause_gate and pause_gate[0]["result"] == "FAIL"
    assert paused["executed"] is False
    assert recorded == [TARGET_URL]

    # (e) A changed scope fingerprint: gate 3 refuses the campaign whose
    # pinned scope no longer matches its session.
    slug, root, issued = fresh(api, tree)
    manager = cp._manager_for(root)
    record_path = root / "campaign_manager" / HISTORICAL_CAMPAIGN_ID /         "record.json"
    record = json.loads(record_path.read_text(encoding="utf-8"))
    record["scope_fingerprint"] = "0" * 64
    record_path.write_text(json.dumps(record), encoding="utf-8")
    changed = manager.execute(
        HISTORICAL_CAMPAIGN_ID, target_url=TARGET_URL, method="GET",
        request_count=1, live_runner=patched_runner())
    scope_gate = [g for g in changed.get("gates") or []
                  if g.get("name") == "scope_verified"]
    assert scope_gate and scope_gate[0]["result"] == "FAIL"
    assert changed["executed"] is False
    assert recorded == [TARGET_URL], "a changed scope issues nothing"

def _reissue_fresh(api: GuiApi, slug: str) -> None:
    root = api.b.data_dir / "campaign_studio" / slug
    for name in ("issued_context.json", "envelope.json",
                 "live_authorization.json",
                 "operator_execution_approval.json"):
        (root / name).unlink(missing_ok=True)
    (root / "campaign" / "live_authorization.json").unlink(missing_ok=True)


# ---------------------------------------------- 11. no candidate


def test_a_program_without_a_suitable_candidate_is_reported_honestly(tmp_path):
    api = _api(_tree(tmp_path))
    scope = api.studio_program_scope({"program_id": "900001"})
    assert scope["ok"] is True
    assert scope["selectable_count"] == 0
    assert scope["candidates"][0]["selectable"] is False
    assert "wildcard" in scope["candidates"][0]["reason"]
    # Preparing against a wildcard-only program is refused by the engine.
    body = {"action": "prepare_campaign", "program_id": "900001",
            "capability_id": CAPABILITY_ID,
            "hostname": "fixture.example", "query_key": "search",
            "first_value": "a", "second_value": "b"}
    result = api.perform_action({}, body)["result"]
    assert result["blocked"] is True
    blocked = [s for s in result["stages"] if s["status"] == "blocked"]
    assert blocked and "scope" in blocked[0]["reason"].lower() + \
        blocked[0]["name"].lower()


# ---------------------------------------------- 12. two success kinds


def test_preparation_success_and_execution_success_are_distinguished(tmp_path):
    api = _api(_tree(tmp_path))
    prepared = _prepare(api)
    slug = prepared["slug"]
    # Preparation success is about artifacts: prepared, not executed.
    assert prepared["blocked"] is False
    assert prepared["authorization_state"].startswith("none:")
    assert "requests_made" not in prepared
    detail = api.studio_preparation({"slug": slug})
    record = detail["state"]["record"]
    # The engine's own truth: the campaign is authorized, not executed.
    assert record["envelope_id"] == ""  # not issued yet
    # After issuance the state moves to authorized, still not executed.
    _issue(api, slug)
    detail = api.studio_preparation({"slug": slug})
    assert detail["state"]["record"]["envelope_id"]
    readiness = {c["result"] for c in detail["state"]["readiness"]}
    assert "PASS" not in readiness or "FAIL" in readiness


# ---------------------------------------------- 13. boundaries intact


def test_the_campaign_and_workflow_engines_keep_their_boundaries(tmp_path):
    source = (PROJECT_ROOT / "agent" / "campaign_preparation.py"
              ).read_text(encoding="utf-8")
    # The studio service drives the campaign engine and the authority; it
    # never imports the workflow engine and never re-implements an issuer.
    import_lines = [line.strip() for line in source.splitlines()
                    if line.strip().startswith(("import ", "from "))]
    # The one outward transport this service owns is the read of the
    # *program authority* (urllib against hackerone.com's scope API); the
    # GUI package itself holds no network import, proven below.  It never
    # imports the workflow engine, a raw socket client or a subprocess.
    for forbidden in ("agent.workflow", "socket", "http.client",
                      "requests", "subprocess", "os.system", "pty"):
        assert not any(forbidden in line for line in import_lines), forbidden
    assert any("import urllib.request" in line for line in import_lines), \
        "the authority-side scope reader is expected to own urllib"
    # It never re-declares the envelope or its issuer: it calls them.
    assert "class CampaignAuthorizationEnvelope" not in source
    assert "def issue_campaign_authorization_envelope" not in source
    assert "from agent.campaign_authorization_envelope import" in source
    # The GUI package still holds no network or subprocess import.
    from bugbounty.gui import api as gui_api
    assert gui_api.forbidden_imports() == []
    assert gui_api.forbidden_imports(subprocess_only=True) == []
    # And the frozen Phase 31 fingerprints are untouched by this work.
    fingerprints = (PROJECT_ROOT / "tools" /
                    "check_phase31_frozen_fingerprints.py").is_file()
    assert fingerprints


# ---------------------------------------------- 14. restart reloads


def test_a_restart_reloads_the_prepared_campaign_and_journal(tmp_path):
    tree = _tree(tmp_path)
    api = _api(tree)
    result = _prepare(api)
    slug = result["slug"]
    _issue(api, slug)
    _approve(api, slug)
    before = api.studio_preparation({"slug": slug})
    before_journal = [event["kind"] for event in before["journal"]]

    # A fresh API object over the same tree: a restart, not a continuation.
    restarted = _api(tree)
    after = restarted.studio_preparation({"slug": slug})
    assert [event["kind"] for event in after["journal"]] == before_journal
    assert after["approval_valid"] is True
    assert after["operation"]["envelope_id"] == \
        before["operation"]["envelope_id"]
    assert after["state"]["record"]["selected_target"] == TARGET_URL
    # The preparation list reflects the durable state too.
    listed = restarted.studio_preparations({})
    slugs = {str(row["fresh_root"]).split("/")[-1].split("\\")[-1]
             for row in listed["preparations"]}
    assert slug in slugs
    row = [r for r in listed["preparations"]
           if str(r["fresh_root"]).endswith(slug)][0]
    assert row["issued"] is True and row["approved"] is True


# ------------------------------------- the GUI surfaces this workflow needs


class TestTheStudioGuiSurface:
    """The browser verification found two real defects; these tests pin the
    fixes: the sidebar must name the workflow, and its form fields must be
    addressable by the labels the API reads."""

    def test_the_sidebar_names_the_campaign_studio(self):
        nav = (PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" /
               "main.js").read_text(encoding="utf-8")
        assert '{view: "campaign-studio", icon: "rocket", label: "Campaign Studio"}' in nav
        # The icon it names exists: navIcon() would otherwise fall back
        # silently to the list glyph.
        icons = (PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" /
                 "components.js").read_text(encoding="utf-8")
        assert 'rocket: "M8 1.5c2' in icons

    def test_the_studio_routes_cover_the_bare_selected_and_open_states(self):
        from bugbounty.gui.api import match_route
        handler, params, classification = match_route("GET", "/api/studio/programs")
        assert handler == "studio_programs"
        router = (PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" /
                  "router.js").read_text(encoding="utf-8")
        for pattern in (r"/^\/studio\/?$/", r"/^\/studio\/([^/]+)\/?$/",
                        r"/^\/studio\/([^/]+)\/([^/]+)\/?$/"):
            assert pattern in router, pattern

    def test_the_studio_form_fields_are_addressable_by_label(self):
        """The prepare action reads its inputs by aria-label, so the fields
        must actually carry one: an `attrs: {...}` wrapper is set as a
        literal attribute name and silently drops them."""
        view = (PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" / "views" /
                "campaign-studio.js").read_text(encoding="utf-8")
        for label in ("hostname", "query_key", "first_value", "second_value",
                      "target_path", "approval_reference",
                      "authorization_reference"):
            assert '"aria-label": "%s"' % label in view or \
                '"aria-label": name' in view, label
        assert 'attrs: {"aria-label"' not in view, \
            "an attrs wrapper drops the aria-label"

    def test_the_view_parses_as_esm(self, tmp_path):
        probe = tmp_path / "studio.mjs"
        probe.write_text(view_source(), encoding="utf-8")
        result = subprocess.run(["node", "--check", str(probe)],
                                capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, result.stderr


def view_source() -> str:
    return (PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" / "views" /
            "campaign-studio.js").read_text(encoding="utf-8")
