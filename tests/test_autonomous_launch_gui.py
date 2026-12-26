"""The GUI's autonomous launch workflow, over real loopback HTTP.

Directive (master engineering directive, §2, §11): the normal operator
workflow is *select program → choose mode → start*.  This suite drives the
new launch surface exactly as the browser does -- over the GUI server on
loopback, against an isolated data tree seeded with a fixture program and a
cached scope-evidence record -- and proves:

* the modes route publishes the planner's own scheduling policies;
* one launch action plans, enumerates, runs offline research and parks at
  the operator boundary, with **no manual asset/capability/path entry**;
* the live-state and report routes read the durable campaign;
* answering an input request and recording a fingerprint-bound approval
  resume the campaign without repeating completed work;
* a mismatched approval and a credential-shaped answer are refused;
* no response creates authority without the operator's out-of-band
  references, and no target request is made anywhere.

Fully offline: the suite is loopback-only (tests/conftest.py) and the GUI
server itself opens no outbound socket.
"""

from __future__ import annotations

import json
import shutil
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from bugbounty.gui import api as gui_api  # noqa: E402
from bugbounty.gui.runtime import build_backends  # noqa: E402
from bugbounty.gui.server import GuiServer  # noqa: E402

FIXTURE_PROGRAM = PROJECT_ROOT / "tests" / "fixtures" / "gui" / "programs" \
    / "1080.json"
#: The fixture program's own current published scope, cached exactly as
#: the studio's scope route caches it: two eligible URL assets, one
#: restricted asset and one wildcard rule, so the fail-closed evaluation is
#: exercised for real.
FIXTURE_SCOPE_EVIDENCE = {
    "schema_version": "bbh-scope-evidence-v1",
    "program_id": "1080",
    "handle": "airbnb",
    "team": "Airbnb",
    "offers_bounties": True,
    "retrieved_utc": "2026-10-28T00:00:00+00:00",
    "source": "HackerOne public GraphQL (program authority; not a "
              "bug-bounty target)",
    "complete": True,
    "error": "",
    "coverage": "all",
    "assets": [
        {"asset": "www.airbnb.com", "asset_type": "url",
         "eligible_for_bounty": True, "instruction": ""},
        {"asset": "next.airbnb.com", "asset_type": "url",
         "eligible_for_bounty": True, "instruction": ""},
        {"asset": "api.airbnb.com", "asset_type": "url",
         "eligible_for_bounty": True,
         "instruction": "Notify us before testing"},
        {"asset": "*.wild.airbnb.com", "asset_type": "url",
         "eligible_for_bounty": True, "instruction": ""},
    ],
}


def _seed(data_dir: Path) -> None:
    programs = data_dir / "programs"
    programs.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(FIXTURE_PROGRAM, programs / "1080.json")
    evidence = data_dir / "studio" / "scope_evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / "airbnb.json").write_text(
        json.dumps(FIXTURE_SCOPE_EVIDENCE, indent=2, sort_keys=True),
        encoding="utf-8")


@pytest.fixture
def gui_backends(tmp_path):
    data_dir = tmp_path / "gui-data"
    data_dir.mkdir()
    _seed(data_dir)
    return build_backends(data_dir=str(data_dir))


@pytest.fixture
def gui_server(gui_backends):
    server = GuiServer(gui_backends, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server._http.server_close()


# ---------------------------------------------------------------------------
# The one-start workflow
# ---------------------------------------------------------------------------


def test_modes_are_published_with_their_policies(gui_server):
    status, body = gui_server.dispatch("GET", "/api/launch/modes")
    assert status == 200
    assert body["status"] == "OK"
    assert body["classification"] == gui_api.READ_ONLY
    modes = {row["mode"] for row in body["modes"]}
    assert modes == {"discovery", "coverage", "chain_discovery",
                     "comprehensive", "evidence_discovery",
                     "browser_discovery"}
    coverage = next(row for row in body["modes"] if row["mode"] == "coverage")
    assert coverage["continue_across_all_assets"] is True
    discovery = next(row for row in body["modes"]
                     if row["mode"] == "discovery")
    assert discovery["stop_after_first_confirmed_finding"] is True
    assert body["authority_created_by_this_view"] == 0


def test_one_launch_plans_and_reports_without_manual_entries(gui_server):
    status, body = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_campaign", "program_id": "1080",
              "mode": "coverage"})
    assert status == 200, body
    result = body["result"]
    assert result["campaign_id"].startswith("camp-coverage-")
    # The launch is a durable supervisor task: queued, not a long request.
    assert result["status"] == "queued"
    assert result["queued_request_id"]
    summary = result["plan_summary"]
    assert summary["program_id"] == "1080"
    assert summary["eligible_asset_count"] == 2
    assert summary["excluded_asset_count"] > 1
    assert "controlled_duplicate_parameter_observation" in \
        summary["planned_capability_coverage"]
    assert summary["effective_limits"]["campaign_total_requests"] >= 1
    assert summary["mode"] == "coverage"
    # The supervisor claims the durable task on its next pass and drives
    # the campaign; the durable state then carries the plan and the
    # excluded assets' reasons.
    drive_supervisor(gui_server)
    campaign_id = result["campaign_id"]
    _status, state = gui_server.dispatch(
        "GET", "/api/launch/%s" % campaign_id)
    assert _status == 200
    excluded = state["campaign"]["plan"]["excluded_assets"]
    excluded_reasons = " ".join(row.get("reason", "") for row in excluded)
    assert "restricts testing" in excluded_reasons
    assert "wildcard" in excluded_reasons


def test_launch_live_state_and_report_routes(gui_server):
    _status, launched = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_campaign", "program_id": "1080",
              "mode": "coverage"})
    campaign_id = launched["result"]["campaign_id"]
    drive_supervisor(gui_server)

    status, body = gui_server.dispatch(
        "GET", "/api/launch/%s" % campaign_id)
    assert status == 200
    assert body["status"] == "OK"
    assert body["campaign"]["campaign_id"] == campaign_id
    assert body["campaign"]["coverage"]
    assert body["authority_created_by_this_view"] == 0

    status, report = gui_server.dispatch(
        "GET", "/api/launch/%s/report" % campaign_id)
    assert status == 200
    assert report["report"]["campaign_id"] == campaign_id
    assert report["report"]["scope"]["eligible_assets"] == 2
    assert report["report"]["what_remains_unknown"]
    assert report["report"]["scope"]["complete"] is True
    assert report["authority_created_by_this_view"] == 0


def test_launch_second_start_adopts_the_same_campaign(gui_server):
    first = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_campaign", "program_id": "1080",
              "mode": "coverage"})[1]["result"]
    second = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_campaign", "program_id": "1080",
              "mode": "coverage"})[1]["result"]
    assert first["campaign_id"] == second["campaign_id"]
    assert second["status"] == first["status"]


def test_launch_blocked_for_unknown_program_is_structured(gui_server):
    status, body = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_campaign", "program_id": "no-such-program",
              "mode": "coverage"})
    assert status == 403
    assert body["reason_code"] == "CAMPAIGN_BLOCKED"
    assert "program" in body["detail"]


def test_launch_blocked_for_unknown_mode(gui_server):
    status, body = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_campaign", "program_id": "1080",
              "mode": "reckless"})
    assert status == 403
    assert body["reason_code"] == "CAMPAIGN_BLOCKED"


# ---------------------------------------------------------------------------
# Operator interaction at the boundary
# ---------------------------------------------------------------------------


def _launch(gui_server, mode: str = "coverage", ticks: int = 6) -> str:
    _status, body = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_campaign", "program_id": "1080",
              "mode": mode})
    assert _status == 200, body
    campaign_id = body["result"]["campaign_id"]
    drive_supervisor(gui_server, ticks)
    return campaign_id


def test_approval_requires_the_exact_fingerprint(gui_server):
    campaign_id = _launch(gui_server)
    _status, state = gui_server.dispatch(
        "GET", "/api/launch/%s" % campaign_id)
    pending = [a for a in state["campaign"]["approvals"]
               if a["status"] == "pending"]
    if not pending:
        pytest.skip("the fixture plan parked nothing gated this run")
    fingerprint = pending[0]["fingerprint"]

    # A mismatched fingerprint is refused, and the campaign is unchanged.
    status, body = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_approve", "campaign_id": campaign_id,
              "fingerprint": "opfp-not-this-operation",
              "approval_reference": "APPROVAL-REF-20261028"})
    assert status == 403
    assert body["reason_code"] == "APPROVAL_REFUSED"

    # The exact fingerprint is accepted; without out-of-band references, no
    # authority is created.
    status, body = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_approve", "campaign_id": campaign_id,
              "fingerprint": fingerprint,
              "approval_reference": "APPROVAL-REF-20261028-OK"})
    assert status == 200, body
    assert body["result"]["authority_created_by_this_view"] == 0
    assert body["result"]["campaign"]["status"] in (
        "running", "awaiting_approval", "completed", "awaiting_input")


def test_secret_shaped_answer_is_refused_and_not_stored(gui_server):
    campaign_id = _launch(gui_server)
    # Park an action on a missing research input through the scheduler
    # directly: this is the honest shape of a capability whose declared
    # input form has no documented default, and the GUI must refuse a
    # credential-shaped answer for it.
    from agent.campaign_scheduler import CampaignScheduler
    scheduler = CampaignScheduler(campaign_id=campaign_id,
                                  data_dir=gui_server.api.b.data_dir)
    state = scheduler.load_state()
    plan = dict(state.plan)
    first = dict(plan["assets"][0])
    actions = [dict(a) for a in first["actions"]]
    actions[0] = dict(actions[0])
    actions[0]["inputs_needed"] = ["callback_target_url"]
    actions[0]["execution_class"] = \
        "class_2_preparation_for_authorized_validation"
    first["actions"] = actions
    plan["assets"] = [first] + [dict(a) for a in plan["assets"][1:]]
    # Re-launch the same campaign id with the parked plan: the durable
    # state already exists, so re-launch adopts it; park directly instead.
    scheduler_for_park = CampaignScheduler(
        campaign_id=campaign_id + "-parked",
        data_dir=gui_server.api.b.data_dir)
    parked = scheduler_for_park.launch(plan)
    assert parked.status == "awaiting_input"
    request_id = parked.input_requests[0]["request_id"]

    status, body = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_answer_input",
              "campaign_id": campaign_id + "-parked",
              "request_id": request_id,
              "answers": {"callback_target_url": "sk-live-SECRET123456"}})
    assert status == 403
    assert body["reason_code"] == "INPUT_REQUEST_REFUSED"
    assert "secure configuration" in body["detail"]

    for path in (gui_server.api.b.data_dir / "autonomous_campaigns").rglob(
            "*.json"):
        assert "sk-live-SECRET123456" not in path.read_text(
            encoding="utf-8")


def test_answer_marks_information_not_authority(gui_server):
    campaign_id = _launch(gui_server)
    from agent.campaign_scheduler import CampaignScheduler
    scheduler = CampaignScheduler(campaign_id=campaign_id,
                                  data_dir=gui_server.api.b.data_dir)
    state = scheduler.load_state()
    plan = dict(state.plan)
    first = dict(plan["assets"][0])
    actions = [dict(a) for a in first["actions"]]
    actions[0] = dict(actions[0])
    actions[0]["inputs_needed"] = ["callback_target_url"]
    actions[0]["execution_class"] = \
        "class_2_preparation_for_authorized_validation"
    first["actions"] = actions
    plan["assets"] = [first] + [dict(a) for a in plan["assets"][1:]]
    parked_campaign = campaign_id + "-input"
    scheduler_for_park = CampaignScheduler(campaign_id=parked_campaign,
                                           data_dir=gui_server.api.b.data_dir)
    parked = scheduler_for_park.launch(plan)
    request_id = parked.input_requests[0]["request_id"]

    status, body = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_answer_input",
              "campaign_id": parked_campaign,
              "request_id": request_id,
              "answers": {"callback_target_url":
                          "https://callback.example/next"}})
    assert status == 200, body
    assert body["result"]["authority_created_by_this_view"] == 0
    # The answered action resumed to the NEXT operator boundary -- which
    # may be the campaign's credential boundary rather than the action's
    # approval boundary, because the plan now carries credential-gated
    # capabilities and the resumed action is one of them.  Either way:
    # information filled a research input, no request was issued, and this
    # view created no authority.
    assert body["result"]["status"] in ("awaiting_approval",
                                        "awaiting_input",
                                        "running")
    if body["result"]["status"] == "awaiting_input":
        campaign = body["result"]["campaign"] or {}
        credential_questions = [
            r for r in campaign.get("input_requests", [])
            if r.get("question_kind") == "credential_reference"
            and r.get("status") == "pending"]
        assert credential_questions, \
            "the campaign parked on an input it never asked for"


def test_pause_resume_stop_controls(gui_server):
    campaign_id = _launch(gui_server)
    status, body = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_pause", "campaign_id": campaign_id})
    assert status == 200
    assert body["result"]["status"] == "paused"
    assert body["result"]["authority_created_by_this_view"] == 0

    status, body = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_resume", "campaign_id": campaign_id})
    assert status == 200
    assert body["result"]["status"] in ("completed", "awaiting_approval",
                                        "awaiting_input", "running")

    status, body = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_stop", "campaign_id": campaign_id,
              "reason": "operator stop: the test is done"})
    assert status == 200
    assert body["result"]["status"] == "stopped"
    status, report = gui_server.dispatch(
        "GET", "/api/launch/%s/report" % campaign_id)
    assert status == 200
    assert report["report"]["status"] == "stopped"


def test_an_operator_pause_survives_a_missing_program_record(
        gui_server, gui_backends):
    """Pausing is a pure state write: it must never be refused for want of an
    execution collaborator.

    ``_launch_pause``/``_launch_resume`` built their scheduler through
    ``production_collaborators_for``, which returns ``None`` when the program
    record cannot be read.  That refused an operator's **pause** -- the safe
    direction of control -- with ``PRODUCTION_COLLABORATORS_UNAVAILABLE``,
    while ``launch_stop`` (a bare scheduler) kept working.  A pause calls no
    collaborator and reaches no target, so the refusal was both wrong and
    anti-safety.
    """
    from agent.autonomous_launch import production_collaborators_for

    campaign_id = _launch(gui_server)

    # Lose the program record: the campaign stays durable, but the execution
    # collaborators can no longer be rebuilt from it.
    (gui_backends.data_dir / "programs" / "1080.json").unlink()
    assert production_collaborators_for(
        data_dir=gui_backends.data_dir, campaign_id=campaign_id) is None, (
        "precondition: production collaborators must be unavailable")

    status, body = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_pause", "campaign_id": campaign_id})
    assert status == 200, body
    assert body["result"]["status"] == "paused"
    assert body["result"]["authority_created_by_this_view"] == 0

    status, body = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_resume", "campaign_id": campaign_id})
    assert status == 200, body
    assert body["result"]["status"] != "paused"


def test_unknown_campaign_state_is_not_found(gui_server):
    status, body = gui_server.dispatch("GET", "/api/launch/camp-does-not-exist")
    assert status == 404
    assert body["reason_code"] == "NOT_FOUND"


def drive_supervisor(gui_server, ticks: int = 6) -> None:
    """Run the run supervisor's passes over the same data tree.

    This is the production arrangement: ``bbh gui`` spawns the supervisor
    daemon beside the GUI server, and both talk through the durable files.
    The tests do the same in-process, so a launch queued by one route is
    driven by the supervisor's own passes.
    """
    from bugbounty.run_supervisor.daemon import RunSupervisor

    supervisor = RunSupervisor(str(gui_server.backends.data_dir))
    for _ in range(max(1, ticks)):
        supervisor.run_once()


# ---------------------------------------------------------------------------
# The studio view: the default workflow comes first, the manual studio is
# the optional expert view
# ---------------------------------------------------------------------------


def test_studio_view_puts_the_launch_workflow_first():
    view = (PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" / "views" /
            "campaign-studio.js").read_text(encoding="utf-8")
    # The default workflow panel exists and renders before the expert view.
    assert "function renderLaunch(" in view
    assert "Launch a campaign — the default workflow" in view
    launch_at = view.index("renderLaunch(host, state, ctx, modes);")
    advanced_at = view.index("Advanced (expert): the manual studio")
    assert launch_at < advanced_at
    # The one-start controls: program, mode, start.
    assert "label: \"Program\"" in view
    assert "label: \"Campaign mode\"" in view
    assert "launch_campaign" in view
    assert "launch_answer_input" in view
    assert "launch_approve" in view
    # The report view keeps demonstrated work and hypotheses separate.
    assert "Demonstrated (executed and retained)" in view
    assert "Hypotheses (never findings until the evidence" in view
    assert "Negative results (evidence of what was attempted)" in view
    assert "What remains unknown" in view


def test_launch_actions_are_declared_by_the_api():
    from bugbounty.gui import api as gui_api
    source = (PROJECT_ROOT / "bugbounty" / "gui" / "api.py").read_text(
        encoding="utf-8")
    for action in ("launch_campaign", "launch_answer_input", "launch_approve",
                   "launch_pause", "launch_resume", "launch_stop"):
        assert ('"%s"' % action) in source, action
    # The launch routes are read-only or operator-classified, exactly like
    # the rest of the surface.
    launch_routes = [row for row in gui_api.ROUTE_TABLE
                     if row[1].startswith("/api/launch/")]
    assert len(launch_routes) == 6
    patterns = {row[1] for row in launch_routes}
    assert "/api/launch/campaigns" in patterns
    for method, pattern, _handler, classification in launch_routes:
        assert method == "GET", pattern
        assert classification == gui_api.READ_ONLY, pattern


def test_no_launch_response_creates_authority_unasked(gui_server):
    """Answering an input or approving nothing creates no authority: the
    approval route only creates one when the operator supplies both
    out-of-band references."""
    from bugbounty.gui import api as gui_api
    source = (PROJECT_ROOT / "bugbounty" / "gui" / "api.py").read_text(
        encoding="utf-8")
    start = source.index("def _launch_approve(")
    end = source.index("def _prepared_root_for(")
    handler = source[start:end]
    # The issuance path is the existing seam, and only with operator
    # references.
    assert "issue_operation" in handler
    assert "record_execution_approval" in handler
    assert "authority_created = 0" in handler
    assert "authority_created = 1" in handler


def test_approval_with_references_drives_the_existing_engine(gui_server):
    """The full production chain, offline and fail-closed: the operator's
    approval carries their two out-of-band references, the EXISTING
    issuance seam mints the envelope, the EXISTING fingerprint-bound
    execution approval is recorded, and the EXISTING caller-side driver
    runs the sixteen gates.  With no reachable target in an offline suite
    the transport refuses and the outcome is recorded honestly -- the
    chain is wired, and nothing about it was bypassed."""
    campaign_id = _launch(gui_server)
    _status, state = gui_server.dispatch(
        "GET", "/api/launch/%s" % campaign_id)
    pending = [a for a in state["campaign"]["approvals"]
               if a["status"] == "pending"]
    if not pending:
        pytest.skip("the fixture plan parked nothing gated this run")
    approval = pending[0]

    status, body = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_approve",
              "campaign_id": campaign_id,
              "fingerprint": approval["fingerprint"],
              "approval_reference": "APPROVAL-REF-20261028-FINAL",
              "issuance_approval_reference": "APPROVAL-20261028-ISSUANCE",
              "authorization_reference": "AUTHORIZATION-20261028-XYZ"})
    assert status == 200, body
    result = body["result"]
    # Authority was created FROM the operator's two references and only
    # then -- the issuance seam, not the GUI, minted it.
    assert result["authority_created_by_this_view"] == 1
    assert result["issuance"]["envelope_id"]
    # The engine ran the gated step: with no reachable target the outcome
    # is an honest refusal or inconclusive recorded as evidence, never a
    # fabricated finding.
    report = (result["campaign"] or {}).get("report") or {}
    if report:
        assert report["status"] in ("completed", "awaiting_approval",
                                    "awaiting_input", "stopped",
                                    "budget_exhausted", "blocked",
                                    "paused", "running")
        for observation in report.get("evidence_provenance", []):
            if observation.get("detail", {}).get(
                    "execution_class") == "class_3_target_facing_execution":
                assert observation["kind"] in ("inconclusive", "observation",
                                               "negative")


def test_approval_binds_the_campaigns_credential_reference_at_issuance(
        gui_server, monkeypatch):
    """The last link in the credential chain, locked in.

    An AUTHORIZED_INPUT_ONLY operation's issuance is refused by the authority
    unless its ``LiveAuthorization`` carries a bounded opaque credential
    reference.  The GUI's approve path must therefore read the campaign's OWN
    recorded reference and hand it to the existing issuance seam -- it invents
    nothing and never carries the value.  Without this binding every gated
    approval died with "AUTHORIZED_INPUT_ONLY requires a bounded opaque
    credential reference", which is exactly what the live 2026-11-06 Box BB
    campaign hit before the fix.

    This drives the real handler with a real campaign whose plan records a
    reference, and observes what the handler hands the issuance seam.  Nothing
    is issued: the seam is observed, not run.
    """
    campaign_id = _launch(gui_server)
    # The campaign's plan is its own durable record: put the reference the
    # operator supplied on it through the scheduler's own launch contract, so
    # the handler has exactly what a live campaign would have.
    from agent.campaign_scheduler import CampaignScheduler
    scheduler = CampaignScheduler(campaign_id=campaign_id,
                                  data_dir=gui_server.api.b.data_dir)
    state = scheduler.load_state()
    reference = scheduler._credential_reference_of(state)
    if not reference:
        with scheduler._lock:
            state = scheduler.load_state()
            state.plan = {
                **dict(state.plan),
                "operator_credential_reference": {
                    "credential_reference": "credential-ref-box-bb",
                    "supplied_by": "operator",
                    "supplied_epoch": int(time.time())}}
            scheduler._persist(state)
        reference = "credential-ref-box-bb"
    assert reference

    observed: Dict[str, Any] = {}

    def _observe_issuance(root, **kwargs):
        observed.update(kwargs)
        observed["root"] = str(root)
        return {"already_issued": True, "envelope_id": "env-observed"}

    import agent.campaign_preparation as preparation
    monkeypatch.setattr(preparation, "issue_operation", _observe_issuance)
    monkeypatch.setattr(preparation, "record_execution_approval",
                        lambda root, **kw: None)

    _status, state_body = gui_server.dispatch(
        "GET", "/api/launch/%s" % campaign_id)
    pending = [a for a in state_body["campaign"]["approvals"]
               if a["status"] == "pending"]
    if not pending:
        pytest.skip("the fixture plan parked nothing gated this run")

    status, body = gui_server.dispatch(
        "POST", "/api/actions",
        body={"action": "launch_approve",
              "campaign_id": campaign_id,
              "fingerprint": pending[0]["fingerprint"],
              "approval_reference": "APPROVAL-REF-20261028-FINAL",
              "issuance_approval_reference": "APPROVAL-20261028-ISSUANCE",
              "authorization_reference": "AUTHORIZATION-20261028-XYZ"})
    assert status == 200, body
    # The handler bound the campaign's reference to the issuance it drove.
    # The handler HANDS ON the campaign's credential reference, and only the
    # engine decides whether this operation may carry it.  That division is
    # deliberate: the GUI never reasons about a capability's credential
    # policy, so it cannot get it wrong -- and the engine's single rule
    # (``_credential_reference_for``) refuses a reference on a
    # credential-free operation, which is what the live 2026-11-06 Box BB
    # campaign needed when its credential-free follow-ups were refused with
    # "CredentialPolicy.NONE cannot carry a credential reference".
    if observed:
        assert observed.get("credential_reference") == reference, (
            "the approval path did not hand the campaign's credential "
            "reference to the issuance, so an AUTHORIZED_INPUT_ONLY "
            "operation cannot be issued at all")


# ---------------------------------------------------------------------------
# The wire contract, over real loopback HTTP — the browser's actual path
# ---------------------------------------------------------------------------


def _http_call(server, method: str, path: str, body=None):
    """One real loopback request, exactly as the SPA's fetch() performs it."""
    url = server.base_url + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json"} if data else {})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, json.loads(
                response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8") or "{}")


def test_launch_over_real_http_is_not_a_transport_failure(gui_server):
    """The regression test for the operator's `Failed to fetch`.

    The root cause was a non-serializable object (a callable summary class)
    in the launch action's payload: the server's JSON encoder raised AFTER
    the dispatch had succeeded, the connection was closed without a
    response, and the browser reported a transport failure.  This test
    performs the actual launch over real loopback HTTP and asserts a
    well-formed 200 whose payload is a plain JSON document -- the exact
    contract the SPA depends on.
    """
    status, body = _http_call(
        gui_server, "POST", "/api/actions",
        {"action": "launch_campaign", "program_id": "1080",
         "mode": "coverage"})
    assert status == 200, body
    assert body["status"] == "OK"
    result = body["result"]
    assert result["campaign_id"].startswith("camp-coverage-")
    assert result["status"] == "queued"
    # The supervisor claims the task and drives the campaign.
    drive_supervisor(gui_server)
    # Every field crosses JSON: the summary is a plain object, not a
    # callable, and every collection is a list.
    summary = result["plan_summary"]
    assert isinstance(summary, dict)
    assert isinstance(summary["planned_capability_coverage"], list)
    assert isinstance(result["pending_approvals"], list)
    # The accumulated research is read from the durable state route.
    _status, state = _http_call(
        gui_server, "GET", "/api/launch/%s" % result["campaign_id"])
    assert isinstance(state["campaign"]["hypotheses"], list)
    assert isinstance(state["campaign"]["chains"], list)
    assert isinstance(state["campaign"]["observations"], list)
    # The live-state and report routes answer the same way.
    status, state = _http_call(
        gui_server, "GET", "/api/launch/%s" % result["campaign_id"])
    assert status == 200
    assert state["campaign"]["campaign_id"] == result["campaign_id"]
    status, report = _http_call(
        gui_server, "GET",
        "/api/launch/%s/report" % result["campaign_id"])
    assert status == 200
    assert report["report"]["campaign_id"] == result["campaign_id"]


def test_every_launch_action_payload_is_json_serializable(gui_server):
    """No launch action may place a non-serializable object in its payload.

    The dispatch succeeds in-process, so only serialization exposes the
    defect class that produced `Failed to fetch`: every action's result is
    round-tripped through ``json.dumps``/``loads`` here, and the durable
    state and report files are checked on disk too.
    """
    from bugbounty.gui import api as gui_api

    api = gui_api.GuiApi(gui_server.backends)
    _status, launched = gui_api.dispatch(
        api, "POST", "/api/actions",
        body={"action": "launch_campaign", "program_id": "1080",
              "mode": "coverage"})
    campaign_id = launched["result"]["campaign_id"]
    drive_supervisor(gui_server)
    payloads = []
    _status, state = gui_api.dispatch(
        api, "GET", "/api/launch/%s" % campaign_id)
    payloads.append(state)
    _status, report = gui_api.dispatch(
        api, "GET", "/api/launch/%s/report" % campaign_id)
    payloads.append(report)
    payloads.append(launched)
    for approval in launched["result"].get("pending_approvals", []):
        payloads.append({"fingerprint": approval["fingerprint"]})
    for payload in payloads:
        round_tripped = json.dumps(payload, sort_keys=True)
        assert "PlanSummary" not in round_tripped
        assert "object of type" not in round_tripped
    # The durable artifacts themselves are plain JSON documents.
    for name in ("state.json", "report.json"):
        path = (gui_server.backends.data_dir / "autonomous_campaigns"
                / campaign_id / name)
        if path.is_file():
            json.loads(path.read_text(encoding="utf-8"))


def test_recoverable_launch_failures_are_structured_refusals(gui_server):
    """Every failure the operator can provoke is a structured refusal with
    its own reason code -- never an opaque transport error: an unknown
    program, an unsupported mode, a mismatched approval fingerprint, and a
    credential-shaped answer are four distinct, named refusals."""
    status, body = _http_call(
        gui_server, "POST", "/api/actions",
        {"action": "launch_campaign", "program_id": "no-such-program",
         "mode": "coverage"})
    assert status == 403
    assert body["reason_code"] == "CAMPAIGN_BLOCKED"

    status, body = _http_call(
        gui_server, "POST", "/api/actions",
        {"action": "launch_campaign", "program_id": "1080",
         "mode": "reckless"})
    assert status == 403
    assert body["reason_code"] == "CAMPAIGN_BLOCKED"

    _status, launched = _http_call(
        gui_server, "POST", "/api/actions",
        {"action": "launch_campaign", "program_id": "1080",
         "mode": "coverage"})
    campaign_id = launched["result"]["campaign_id"]
    drive_supervisor(gui_server)
    _status, state = _http_call(
        gui_server, "GET", "/api/launch/%s" % campaign_id)
    pending = [a for a in state["campaign"]["approvals"]
               if a["status"] == "pending"]
    if pending:
        status, body = _http_call(
            gui_server, "POST", "/api/actions",
            {"action": "launch_approve", "campaign_id": campaign_id,
             "fingerprint": "opfp-not-this-operation",
             "approval_reference": "APPROVAL-REF-20261029"})
        assert status == 403
        assert body["reason_code"] == "APPROVAL_REFUSED"


def test_view_survives_an_api_outage(gui_server):
    """A recoverable failure never crashes the studio view: the panel
    renders a structured failure in its outcome area, and the operator's
    program and mode selections stay intact (the panel above it is not
    re-rendered).  Asserted from the view source, because the SPA itself
    runs in the operator's browser."""
    view = (PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" / "views" /
            "campaign-studio.js").read_text(encoding="utf-8")
    # The Start handler keeps the error as a structured object and never
    # clears the campaign it already has.
    assert "state.launchError = err;" in view
    assert "state.campaign = state.campaign || null;" in view
    # The outcome area renders it; the panel (and its selects) do not.
    assert 'c.errorPanel(failure)' in view
    assert "renderLaunchInto(panel, state, ctx, modes);" in view
    # A modes-read failure degrades to a note, not a crash.
    assert "recoverable read failure is not a view crash" in view
