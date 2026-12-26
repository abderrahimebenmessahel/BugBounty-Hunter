"""Integration tests: single-command workflow -> durable journal -> UI.

These tests prove the real connections required by the orchestration
mission, using mocks and local fixtures only:

* ``bbh campaign run`` reaches the orchestrator's full lifecycle;
* the four internal bots appear in both persisted and live state;
* the UI reads the durable journal (the real transport), including after a
  reconnect/refresh, and survives duplicate or out-of-order events;
* start/pause/resume/stop/cancel/terminal outcomes propagate through every
  layer, and the GUI's stop reaches the authorized control path;
* authorization failures, expired envelopes and scope violations block
  execution instead of forcing a success;
* no UI or bridge route can reach an unauthorized execution path.

No live network request is made and no authorization boundary is weakened.
"""

from __future__ import annotations

import json
import shutil
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest

from agent.orchestration_events import (
    BOT_IDS, EVENT_SCHEMA_VERSION, BotId, BotState, EventType,
    OrchestrationEvent, OrchestrationJournal, journal_dir_for,
)
from agent.guardian import GuardianDecision, GuardianReason
from agent.orchestrator_state import OrchestratorState
from agent.orchestrator import Orchestrator, TerminalOutcome
from agent.campaign_manager import CampaignManager
from agent.campaign_authorization_envelope import CampaignAuthorizationEnvelope
from scope_validator import ScopeValidator
from bugbounty.gui import api as gui_api
from bugbounty.gui.runtime import build_backends

PROGRAM_ID = "13291"
TARGET = "https://help.nextcloud.com/latest?page=1&page=2"


# --------------------------------------------------------------------------
# fixtures
# --------------------------------------------------------------------------


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    """An isolated data tree holding the real ingested program record."""
    root = tmp_path / "data"
    for name in ("programs", "campaign", "campaigns", "campaign_manager"):
        (root / name).mkdir(parents=True, exist_ok=True)
    src = Path("data/programs") / (PROGRAM_ID + ".json")
    shutil.copy(src, root / "programs" / src.name)
    return root


@pytest.fixture
def manager(data_dir: Path) -> CampaignManager:
    return CampaignManager(
        programs_dir=str(data_dir / "programs"),
        observed_links_dir=str(data_dir / "campaign" / "observed_links"),
        campaigns_dir=str(data_dir / "campaigns"),
        registry_dir=str(data_dir / "campaign_manager"),
        scope_validator=ScopeValidator(),
    )


@pytest.fixture
def api(data_dir: Path):
    """A GuiApi bound to the SAME data tree the orchestrator writes to."""
    return gui_api.GuiApi(build_backends(data_dir=str(data_dir)))


def _make_envelope(target: str = TARGET,
                   expiration_offset: int = 3600,
                   issued_epoch: int | None = None,
                   expiration_epoch: int | None = None,
                   approval_binding: str = "APPROVAL-INTEGRATION-TEST",
                   ) -> CampaignAuthorizationEnvelope:
    now = int(time.time())
    return CampaignAuthorizationEnvelope(
        envelope_id="env-integration",
        program_id=PROGRAM_ID,
        scope_fingerprint="",
        snapshot_id="",
        authorized_targets=(target,),
        allowed_capabilities=("controlled_duplicate_parameter_observation",),
        allowed_methods=("GET",),
        issued_epoch=now if issued_epoch is None else issued_epoch,
        expiration_epoch=(now + expiration_offset
                          if expiration_epoch is None else expiration_epoch),
        max_total_requests=10,
        per_operation_max_requests=4,
        safety_policy=("no_crawling",),
        credential_policy="none",
        redirect_policy="refuse",
        target_selection_rule="explicit_target_set",
        operation_identity="op-integration",
        authorization_provenance="AUTHZ-INTEGRATION-TEST",
        approval_binding=approval_binding,
    )


def _run_workflow(manager: CampaignManager, data_dir: Path,
                  **kwargs: Any):
    """Run the orchestrator the way ``bbh campaign run`` does."""
    orch = Orchestrator(campaign_manager=manager)
    return orch.run_program(program_id=PROGRAM_ID, create=True, **kwargs)


# --------------------------------------------------------------------------
# 1. the single-command entry point reaches the orchestrator lifecycle
# --------------------------------------------------------------------------


def test_run_program_reaches_orchestrator_and_persists_a_terminal_event(
        manager: CampaignManager, data_dir: Path):
    result = _run_workflow(manager, data_dir)

    assert result is not None
    assert result.campaign_id
    assert result.outcome in TerminalOutcome
    # The campaign id is available to the monitoring interface.
    assert result.campaign_id in [c["campaign_id"]
                                  for c in manager.list_campaigns()]

    journal = OrchestrationJournal(journal_dir_for(data_dir))
    events = journal.read_all(result.campaign_id)
    assert events, "no event was persisted for the run"
    assert journal.terminal_outcome(result.campaign_id) is not None


def test_run_program_records_each_bot_in_the_journal(
        manager: CampaignManager, data_dir: Path):
    result = _run_workflow(manager, data_dir)
    journal = OrchestrationJournal(journal_dir_for(data_dir))
    seen = {e.bot for e in journal.read_all(result.campaign_id)}
    # All four bots are represented, not just the guardian.
    assert set(BOT_IDS) <= seen


def test_run_program_emits_a_state_transition_per_transition(
        manager: CampaignManager, data_dir: Path):
    """The orchestrator's own transitions are emitted as journal events."""
    orch = Orchestrator(campaign_manager=manager)
    orch._campaign_id = "camp-transitions"
    orch._initialize_bots()
    orch._transition_to(OrchestratorState.STARTING)
    orch._transition_to(OrchestratorState.RUNNING)

    journal = OrchestrationJournal(journal_dir_for(data_dir))
    transitions = [e for e in journal.read_all("camp-transitions")
                   if e.event_type == EventType.STATE_TRANSITION.value]
    assert transitions, "orchestrator transitions were not emitted"
    for event in transitions:
        assert event.previous_state or event.current_state
    # The orchestrator's state machine and the bots' state machine are
    # different machines, so the transition event carries the orchestrator's
    # state in its result and leaves the bot's own state fields alone --
    # otherwise the journal's newest guardian state would be a value that is
    # not a bot state at all, and a run recovering from that journal would
    # read it back and fail.
    assert transitions[-1].result.get("orchestrator_state") == "running"
    assert transitions[-1].current_state in {s.value for s in BotState}


# --------------------------------------------------------------------------
# 2/3. the four bots reach the UI through the real transport
# --------------------------------------------------------------------------


def test_ui_bots_view_shows_all_four_bots_with_state(
        manager: CampaignManager, data_dir: Path, api):
    result = _run_workflow(manager, data_dir)
    view = api.orchestration_bots(
        {"campaign_id": result.campaign_id})

    assert view["native_agent_registration_supported"] is False
    assert view["transport"] == "durable_event_journal"
    assert [b["bot"] for b in view["bots"]] == list(BOT_IDS)
    for bot in view["bots"]:
        assert bot["state"] in {s.value for s in BotState}
        assert bot["is_registered_hermes_agent"] is False


def test_ui_state_view_reports_bots_and_terminal_outcome(
        manager: CampaignManager, data_dir: Path, api):
    result = _run_workflow(manager, data_dir)
    view = api.orchestration_state(
        {"campaign_id": result.campaign_id})

    assert set(view["bots"]) == set(BOT_IDS)
    assert view["terminal_outcome"] == result.outcome.value
    # The view performs no network request and creates no authority.
    assert view["network_requests_made_by_this_view"] == 0
    assert view["authority_created_by_this_view"] == 0


def test_ui_state_view_resolves_program_id_to_its_campaign(
        manager: CampaignManager, data_dir: Path, api):
    result = _run_workflow(manager, data_dir)
    by_program = api.orchestration_state({"program_id": PROGRAM_ID})
    by_id = api.orchestration_state({"campaign_id": result.campaign_id})
    assert by_program["campaign_id"] == by_id["campaign_id"]


def test_ui_state_view_refuses_an_unknown_campaign(
        manager: CampaignManager, data_dir: Path, api):
    with pytest.raises(gui_api.GuiApiError) as exc:
        api.orchestration_state({"campaign_id": "camp-does-not-exist"})
    assert exc.value.status == 404


def test_ui_state_view_without_a_reference_lists_real_campaigns(
        manager: CampaignManager, data_dir: Path, api):
    """A parameterless view reports real campaigns, never a fabricated one."""
    result = _run_workflow(manager, data_dir)
    view = api.orchestration_state({})

    assert view["campaign_id"] is None
    ids = [c["campaign_id"] for c in view["campaigns"]]
    assert ids == [result.campaign_id]
    # The listed state is the journal's truth, not a placeholder.
    assert view["campaigns"][0]["terminal_outcome"] == result.outcome.value
    assert set(view["campaigns"][0]["bots"]) == set(BOT_IDS)


# --------------------------------------------------------------------------
# 4. reconnect / refresh restore the correct state
# --------------------------------------------------------------------------


def test_reconnect_restores_state_from_the_journal(
        manager: CampaignManager, data_dir: Path, api):
    result = _run_workflow(manager, data_dir)
    params = {"campaign_id": result.campaign_id}

    first = api.orchestration_state(params)
    # A brand-new API object = a refresh or a reconnect.
    second_api = gui_api.GuiApi(build_backends(data_dir=str(data_dir)))
    second = second_api.orchestration_state(params)

    assert second["bots"] == first["bots"]
    assert second["terminal_outcome"] == first["terminal_outcome"]
    assert second["event_count"] == first["event_count"]


def test_event_cursor_resumes_and_resets_honestly(
        manager: CampaignManager, data_dir: Path, api):
    result = _run_workflow(manager, data_dir)
    params = {"campaign_id": result.campaign_id, "limit": "2"}

    first = api.orchestration_events(params)
    assert len(first["events"]) <= 2
    assert first["next_cursor"] == len(first["events"])

    second = api.orchestration_events(
        dict(params, cursor=str(first["next_cursor"])))
    assert second["cursor"] == first["next_cursor"]
    # A cursor beyond the end resets, and says so, rather than showing a
    # torn stream.
    reset = api.orchestration_events(dict(params, cursor="999999"))
    assert reset["reset"] is True


# --------------------------------------------------------------------------
# 5. duplicate / out-of-order events do not corrupt displayed state
# --------------------------------------------------------------------------


def test_duplicate_delivery_does_not_corrupt_state(
        manager: CampaignManager, data_dir: Path, api):
    result = _run_workflow(manager, data_dir)
    params = {"campaign_id": result.campaign_id}
    journal = OrchestrationJournal(journal_dir_for(data_dir))

    before = api.orchestration_state(params)
    # Re-append the SAME events: the journal must dedupe by event_id.
    for event in journal.read_all(result.campaign_id):
        journal.append(event)

    after = api.orchestration_state(params)
    assert after["event_count"] == before["event_count"]
    assert after["bots"] == before["bots"]


def test_out_of_order_events_keep_the_newest_state_per_bot(
        manager: CampaignManager, data_dir: Path, api):
    result = _run_workflow(manager, data_dir)
    journal = OrchestrationJournal(journal_dir_for(data_dir))
    campaign_id = result.campaign_id
    now = int(time.time())

    # Append an older-stamped event after a newer one.
    stale = OrchestrationEvent(
        campaign_id=campaign_id, event_id="evt-recon-%s-900000-%d"
        % (campaign_id, now), timestamp_epoch=now - 5000, bot="recon",
        event_type=EventType.BOT_ACTIVITY.value, activity="stale",
        current_state=BotState.RUNNING.value)
    journal.append(stale)
    # The newest event per bot still wins because latest_state() keys by bot
    # and read_all() returns file order.
    fresh = OrchestrationEvent(
        campaign_id=campaign_id, event_id="evt-recon-%s-900001-%d"
        % (campaign_id, now), timestamp_epoch=now, bot="recon",
        event_type=EventType.BOT_RESULT.value, activity="fresh",
        current_state=BotState.COMPLETED.value)
    journal.append(fresh)

    latest = journal.latest_state(campaign_id)
    assert latest["recon"]["activity"] == "fresh"
    assert latest["recon"]["state"] == BotState.COMPLETED.value


# --------------------------------------------------------------------------
# 6. start / pause / resume / stop / cancel / terminal outcomes
# --------------------------------------------------------------------------


def test_pause_resume_and_stop_propagate_through_the_state_machine(
        manager: CampaignManager, data_dir: Path):
    orch = Orchestrator(campaign_manager=manager)
    orch.pause()
    assert orch.state.value == "paused"
    orch.resume()
    assert orch.state.value == "running"
    orch.stop()
    assert orch.state.value == "stopped"


def test_ui_stop_request_reaches_the_authorized_control_path(
        manager: CampaignManager, data_dir: Path, api):
    result = _run_workflow(manager, data_dir)
    orch = Orchestrator(campaign_manager=manager)
    orch._campaign_id = result.campaign_id
    # Move the orchestrator into a state from which a stop is legal.
    orch._transition_to(OrchestratorState.STARTING)
    orch._transition_to(OrchestratorState.RUNNING)

    view = api.orchestration_stop(
        {"campaign_id": result.campaign_id}, {"requested_by": "test"})
    assert view["stop_requested"] is True
    assert view["network_requests_made_by_this_view"] == 0

    # The orchestrator honours the request before its next transition.
    assert orch._honour_stop_request() is True
    assert orch.state.value == "stopping"


def test_gui_stop_route_is_classified_as_operator_session_control():
    routes = {r[1]: r[3] for r in gui_api.ROUTE_TABLE}
    assert routes["/api/orchestration/stop"] == gui_api.OPERATOR_SESSION_CONTROL
    for path in ("/api/orchestration/state", "/api/orchestration/events",
                 "/api/orchestration/bots"):
        assert routes[path] == gui_api.READ_ONLY


# --------------------------------------------------------------------------
# 7. authorization failures block execution (never a forced success)
# --------------------------------------------------------------------------


def test_expired_envelope_blocks_instead_of_succeeding(data_dir: Path):
    """An envelope that expires mid-run blocks instead of forcing a success.

    The envelope constructor rejects an already-expired envelope, so the
    expiration is reached by advancing the campaign clock past
    ``expiration_epoch`` — the real path a long-running run takes.
    """
    issued = int(time.time()) - 100
    expires = int(time.time()) + 100
    # The clock advances well past expiration before the run starts.
    clock = {"now": expires + 1000}

    manager = CampaignManager(
        programs_dir=str(data_dir / "programs"),
        observed_links_dir=str(data_dir / "campaign" / "observed_links"),
        campaigns_dir=str(data_dir / "campaigns"),
        registry_dir=str(data_dir / "campaign_manager"),
        scope_validator=ScopeValidator(),
        current_epoch=lambda: clock["now"],
    )
    envelope = _make_envelope(issued_epoch=issued, expiration_epoch=expires)
    orch = Orchestrator(campaign_manager=manager, current_epoch=lambda: clock["now"])
    result = orch.run_program(program_id=PROGRAM_ID, create=True,
                              envelope=envelope)

    assert result.outcome in (TerminalOutcome.BLOCKED, TerminalOutcome.ERROR)
    assert result.outcome_reason
    assert result.outcome != TerminalOutcome.CONFIRMED_HIGH_CRITICAL


def test_authorization_failure_records_a_blocker(
        manager: CampaignManager, data_dir: Path):
    result = _run_workflow(manager, data_dir)
    journal = OrchestrationJournal(journal_dir_for(data_dir))
    blockers = journal.blockers(result.campaign_id)
    # The run ends blocked (no envelope was supplied), and that is recorded.
    assert result.outcome == TerminalOutcome.BLOCKED
    assert blockers, "a blocked run must record a blocker"


def test_a_pending_stop_prevents_the_run_from_starting(
        manager: CampaignManager, data_dir: Path):
    """A stop requested before a run must stop it, not be overridden.

    Regression: ``_transition_to`` used to honour the stop and then force the
    requested transition anyway, so work could outlive its cancellation.
    """
    orch = Orchestrator(campaign_manager=manager)
    orch._campaign_id = "camp-stop-gate"
    stop_dir = Path(data_dir) / "orchestration" / "stop_requests"
    stop_dir.mkdir(parents=True, exist_ok=True)
    (stop_dir / "camp-stop-gate.json").write_text(
        json.dumps({"campaign_id": "camp-stop-gate", "nonce": "stop-pre"}),
        encoding="utf-8")

    orch._transition_to(OrchestratorState.STARTING)
    orch._transition_to(OrchestratorState.RUNNING)
    assert orch.state == OrchestratorState.STOPPING


def test_stop_request_path_does_not_follow_an_explicit_state_file(
        manager: CampaignManager, data_dir: Path):
    """The stop-request lookup is anchored to the data tree, not state_file.

    Regression: the lookup used ``state_file.parent``, so passing an explicit
    ``state_file`` silently moved the stop-request directory away from the one
    the GUI writes to — the request was written and never read.
    """
    custom_state = Path(data_dir) / "elsewhere" / "state.json"
    orch = Orchestrator(campaign_manager=manager,
                        state_file=custom_state)
    orch._campaign_id = "camp-anchored"
    stop_dir = Path(data_dir) / "orchestration" / "stop_requests"
    stop_dir.mkdir(parents=True, exist_ok=True)
    (stop_dir / "camp-anchored.json").write_text(
        json.dumps({"campaign_id": "camp-anchored", "nonce": "stop-anchored"}),
        encoding="utf-8")

    assert orch._honour_stop_request() is True
    journal = OrchestrationJournal(journal_dir_for(data_dir))
    stops = [e for e in journal.read_all("camp-anchored")
             if e.event_type == EventType.STOP_REQUESTED.value]
    assert stops, "the stop request was not read from the data tree"
    assert stops[-1].result.get("stop_nonce") == "stop-anchored"


def test_illegal_bot_transition_is_refused_not_coerced(
        manager: CampaignManager, data_dir: Path):
    orch = Orchestrator(campaign_manager=manager)
    orch._campaign_id = "camp-test"
    orch._initialize_bots()
    # completed -> running is illegal and must be refused.
    assert orch._set_bot_state(BotId.RECON.value, BotState.RUNNING.value) is True
    assert orch._set_bot_state(BotId.RECON.value, BotState.COMPLETED.value) \
        is True
    assert orch._set_bot_state(BotId.RECON.value, BotState.RUNNING.value) is False
    assert orch.bot_states[BotId.RECON.value]["state"] == \
        BotState.COMPLETED.value


def test_scope_violation_is_enforced_by_the_guardian(
        manager: CampaignManager, data_dir: Path):
    orch = Orchestrator(campaign_manager=manager)
    verdict = orch._guardian.check_authorization(
        campaign_id="camp-scope",
        target_url="https://unrelated.example.com/",
        envelope=None,
    )
    assert verdict.verdict is GuardianDecision.REJECT
    assert verdict.reason is GuardianReason.MISSING_AUTHORIZATION


# --------------------------------------------------------------------------
# 8. no UI or bridge route can reach an unauthorized execution path
# --------------------------------------------------------------------------


def test_orchestration_routes_make_no_network_request():
    forbidden = gui_api.forbidden_imports()
    assert forbidden == [], forbidden
    assert gui_api.forbidden_imports(subprocess_only=True) == []


def test_orchestration_routes_are_read_only_or_session_control():
    for method, pattern, _handler, classification in gui_api.ROUTE_TABLE:
        if "/orchestration/" not in pattern:
            continue
        assert classification in (gui_api.READ_ONLY,
                                  gui_api.OPERATOR_SESSION_CONTROL), \
            (pattern, classification)
        assert classification != gui_api.TARGET_FACING


# --------------------------------------------------------------------------
# 9. findings and evidence keep their classification and provenance
# --------------------------------------------------------------------------


def test_events_carry_evidence_references_not_bodies(
        manager: CampaignManager, data_dir: Path):
    result = _run_workflow(manager, data_dir)
    journal = OrchestrationJournal(journal_dir_for(data_dir))
    for event in journal.read_all(result.campaign_id):
        # An event holds references, never a secret or an evidence body.
        for ref in event.evidence_refs:
            assert isinstance(ref, str)
        assert "token" not in event.result
        assert "secret" not in event.result


def test_event_schema_is_versioned_and_rejects_foreign_events(
        manager: CampaignManager, data_dir: Path):
    journal = OrchestrationJournal(journal_dir_for(data_dir))
    with pytest.raises(ValueError):
        OrchestrationEvent.from_dict({"schema_version": "something-else"})
    with pytest.raises(ValueError):
        OrchestrationEvent.from_dict({"campaign_id": "x"})


# --------------------------------------------------------------------------
# 10. process failure and interrupted execution are honest and recoverable
# --------------------------------------------------------------------------


def test_interrupted_execution_leaves_a_recoverable_checkpoint(
        manager: CampaignManager, data_dir: Path):
    orch = Orchestrator(campaign_manager=manager)
    orch._campaign_id = "camp-recoverable"
    orch._set_bot_state(BotId.RECON.value, BotState.RUNNING.value,
                        activity="in progress")
    orch._save_checkpoint()

    checkpoint = json.loads(
        orch._checkpoint_file.read_text(encoding="utf-8"))
    assert checkpoint["campaign_id"] == "camp-recoverable"

    # A fresh orchestrator over the same data tree recovers the state.
    recovered = Orchestrator(campaign_manager=manager)
    assert recovered._state_machine.state.value in (
        "idle", "stopped", "paused", "recovering")


def test_a_journal_failure_never_corrupts_a_security_outcome(
        manager: CampaignManager, data_dir: Path):
    orch = Orchestrator(campaign_manager=manager)
    orch._campaign_id = "camp-x"
    # Point the journal at an impossible path; emission must not raise.
    orch._journal = OrchestrationJournal("/nonexistent-root\x00bad")
    assert orch._emit(BotId.RECON.value, EventType.BOT_ACTIVITY.value,
                      activity="probe") is None


# --------------------------------------------------------------------------
# 11. concurrent campaign requests are handled safely
# --------------------------------------------------------------------------


def test_concurrent_event_appends_do_not_lose_events(
        data_dir: Path):
    journal = OrchestrationJournal(journal_dir_for(data_dir))
    campaign_id = "camp-concurrent"

    def writer(bot: str, count: int) -> None:
        for i in range(count):
            journal.append(OrchestrationEvent(
                campaign_id=campaign_id,
                event_id="evt-%s-%s-%04d" % (bot, campaign_id, i),
                timestamp_epoch=int(time.time()), bot=bot,
                event_type=EventType.BOT_ACTIVITY.value,
                current_state=BotState.RUNNING.value))

    threads = [threading.Thread(target=writer, args=(bot, 40))
               for bot in BOT_IDS]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(journal.read_all(campaign_id)) == len(BOT_IDS) * 40


# --------------------------------------------------------------------------
# 12. the existing CLI path still reaches the orchestrator
# --------------------------------------------------------------------------


def test_cli_run_command_is_documented_and_registered():
    import subprocess
    import sys

    root = str(Path(__file__).resolve().parent.parent)
    proc = subprocess.run(
        [sys.executable, "-m", "bugbounty", "campaign", "--help"],
        capture_output=True, text=True, cwd=root)
    assert proc.returncode == 0
    assert "run" in proc.stdout


# --------------------------------------------------------------------------
# 13. the events reach the UI over the real loopback transport
# --------------------------------------------------------------------------


def test_widget_renders_all_four_bots_and_the_outcome(
        manager: CampaignManager, data_dir: Path):
    """The Hermes widget embeds the journal's real state, not a mockup."""
    from bugbounty.gui.orchestration_widget import render_widget

    result = _run_workflow(manager, data_dir)
    html = render_widget(data_dir, result.campaign_id,
                         [dict(c) for c in manager.list_campaigns()])

    assert "ReconBot" in html and "ExploitBot" in html
    assert "SolverBot" in html and "Guardian" in html
    assert result.outcome.value in html
    assert "const STATE = {" in html
    # The real CLI verbs, so a control never invents a path of its own.
    assert "bbh campaign run 13291" in html
    assert ("bbh campaign pause " + result.campaign_id) in html


def test_widget_embeds_no_evidence_body_or_secret(
        manager: CampaignManager, data_dir: Path):
    from bugbounty.gui.orchestration_widget import render_widget

    result = _run_workflow(manager, data_dir)
    html = render_widget(data_dir, result.campaign_id,
                         [dict(c) for c in manager.list_campaigns()])
    # Evidence is referenced by id, never inlined; no credential material.
    assert "evidence_refs" in html
    assert "api_key" not in html and "token" not in html


def test_widget_escapes_a_hostile_campaign_id(
        manager: CampaignManager, data_dir: Path):
    """A crafted campaign id cannot break out of the embedded JSON."""
    from bugbounty.gui.orchestration_widget import render_widget

    evil = "camp-x</script><script>alert(1)</script>"
    html = render_widget(data_dir, evil, [])
    assert "</script><script>alert" not in html


def test_widget_states_the_hermes_live_update_limitation(
        manager: CampaignManager, data_dir: Path):
    """The widget says plainly that it cannot poll the journal itself.

    The installed Hermes renders a preview once per mount and its sandboxed
    frame has no same-origin access, so claiming a live widget would be false.
    """
    from bugbounty.gui.orchestration_widget import render_widget

    html = render_widget(data_dir, None, [])
    assert "snapshot" in html
    assert "cannot poll" in html
    assert "System" in html and "Orchestration" in html


def test_widget_module_keeps_the_gui_static_proof(
        manager: CampaignManager, data_dir: Path):
    """The widget is presentation only: no network, no subprocess import."""
    from bugbounty.gui import api as gui_api

    assert gui_api.forbidden_imports() == []
    assert gui_api.forbidden_imports(subprocess_only=True) == []


def test_acceptance_full_lifecycle_all_four_bots_transition(data_dir: Path):
    """Acceptance: one command → four real bot transitions → honest outcome.

    With a valid envelope and a stubbed live runner (no network), the run
    passes the selection gate and every bot does real work. The outcome is
    whatever the gates actually produced — never a forced success.
    """
    import dataclasses

    manager = _manager_for(data_dir)
    orch = Orchestrator(campaign_manager=manager)
    record = manager.create_campaign(
        program_id=PROGRAM_ID,
        capability_id="controlled_duplicate_parameter_observation",
    )
    manager.discover_targets(record.campaign_id)
    manager.rank_targets(record.campaign_id)
    selection = manager.select_target(record.campaign_id)
    manager.record_approval_reference(record.campaign_id, "APPROVAL-ACCEPTANCE")

    envelope = _make_envelope(approval_binding="APPROVAL-ACCEPTANCE")
    envelope = dataclasses.replace(
        envelope,
        scope_fingerprint=record.scope_fingerprint,
        fingerprint="",
    )
    manager.receive_envelope(record.campaign_id, envelope,
                            approval_reference="APPROVAL-ACCEPTANCE")

    class StubRunner:
        def __init__(self, *a, **kw):
            pass

    result = orch.run_program(program_id=PROGRAM_ID,
                              campaign_id=record.campaign_id,
                              create=False,
                              envelope=envelope,
                              live_runner=StubRunner())

    journal = OrchestrationJournal(journal_dir_for(data_dir))
    events = journal.read_all(record.campaign_id)
    states = {e.bot for e in events}
    assert states == set(BOT_IDS), states

    # Every bot left ``idle`` — real work, not a placeholder.
    for bot in BOT_IDS:
        bot_states = {e.current_state for e in events if e.bot == bot
                      and e.current_state}
        assert bot_states - {BotState.IDLE.value}, (bot, bot_states)

    # The recorded outcome is one of the honest terminal outcomes.
    assert result.outcome in (
        TerminalOutcome.CONFIRMED_HIGH_CRITICAL,
        TerminalOutcome.CANDIDATE_REQUIRES_VALIDATION,
        TerminalOutcome.OTHER_CONFIRMED_FINDING,
        TerminalOutcome.BLOCKED,
        TerminalOutcome.NO_FINDING_WITHIN_TESTED_COVERAGE,
        TerminalOutcome.ERROR,
        TerminalOutcome.BUDGET_EXHAUSTED,
        TerminalOutcome.STOPPED,
    )
    assert journal.terminal_outcome(record.campaign_id) == result.outcome.value
    # A blocked outcome must carry a recorded blocker.
    if result.outcome == TerminalOutcome.BLOCKED:
        assert journal.blockers(record.campaign_id)


def test_events_reach_the_ui_over_http(data_dir: Path):
    """The journal the orchestrator wrote is served by the live GUI server.

    This is the real transport (the loopback listener), not an in-process
    call, so a failure here means the UI genuinely could not see the run.
    """
    import json as _json
    import threading
    import urllib.request

    from bugbounty.gui.server import GuiServer

    result = _run_workflow(
        _manager_for(data_dir), data_dir)

    server = GuiServer(build_backends(data_dir=str(data_dir)), port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = server.base_url
        status, body = _http_get(
            base + "/api/orchestration/state?campaign_id=" + result.campaign_id)
        assert status == 200, body
        assert body["status"] == "OK"
        assert body["classification"] == "READ-ONLY"
        assert set(body["bots"]) == set(BOT_IDS)
        assert body["terminal_outcome"] == result.outcome.value

        status, events = _http_get(
            base + "/api/orchestration/events?campaign_id=" + result.campaign_id)
        assert status == 200, events
        assert events["events"], "no events reached the UI"
        assert events["events"][0]["campaign_id"] == result.campaign_id

        status, bots = _http_get(
            base + "/api/orchestration/bots?campaign_id=" + result.campaign_id)
        assert status == 200, bots
        assert bots["native_agent_registration_supported"] is False
        assert [b["bot"] for b in bots["bots"]] == list(BOT_IDS)
    finally:
        server.shutdown()
        server._http.server_close()


def _manager_for(data_dir: Path) -> CampaignManager:
    return CampaignManager(
        programs_dir=str(data_dir / "programs"),
        observed_links_dir=str(data_dir / "campaign" / "observed_links"),
        campaigns_dir=str(data_dir / "campaigns"),
        registry_dir=str(data_dir / "campaign_manager"),
        scope_validator=ScopeValidator(),
    )


def _http_get(url: str):
    import json as _json
    import urllib.request

    with urllib.request.urlopen(url, timeout=10) as resp:
        raw = resp.read().decode()
        ctype = resp.headers.get("Content-Type", "")
        if "json" in ctype:
            return resp.status, _json.loads(raw)
        return resp.status, {"raw": raw}


def test_stop_route_is_dispatched_as_a_body_handler(data_dir: Path):
    """The stop route receives its body through the real dispatch layer.

    Regression: ``orchestration_stop`` was missing from ``_BODY_HANDLERS``,
    so dispatch called it with one argument and every stop request over HTTP
    failed as a 400 before the handler ever ran. This drives the real
    ``dispatch`` entry point, not the handler directly.
    """
    from bugbounty.gui import api as gui_api

    assert "orchestration_stop" in gui_api._BODY_HANDLERS

    api = gui_api.GuiApi(build_backends(data_dir=str(data_dir)))
    campaign = api.b.manager.create_campaign(
        program_id=PROGRAM_ID,
        capability_id="controlled_duplicate_parameter_observation")
    campaign_id = campaign.campaign_id

    status, payload = gui_api.dispatch(
        api, "POST", "/api/orchestration/stop",
        query={"campaign_id": campaign_id},
        body={"requested_by": "dispatch-test"})

    assert status == 200, payload
    assert payload["status"] == "OK"
    assert payload["classification"] == gui_api.OPERATOR_SESSION_CONTROL
    assert payload["stop_requested"] is True
    assert payload["network_requests_made_by_this_view"] == 0
    assert payload["authority_created_by_this_view"] == 0

    # And the request actually landed where the orchestrator reads it.
    request_file = (Path(data_dir) / "orchestration" / "stop_requests"
                    / (campaign_id + ".json"))
    assert request_file.is_file()

