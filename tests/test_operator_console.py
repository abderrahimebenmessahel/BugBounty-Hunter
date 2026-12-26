"""The operator console, proven: one truthful view from durable state.

Directive (operator-ready release, §5-§8): the operator must see the real
health and activity of the enabled components, the durable task queue, the
bots as the journal recorded them, the pending inputs by category, the
recovery and repair history, and which controls actually exist — and none of
it may be fabricated.

These tests drive the real service and the real GUI route over an isolated
tree, and prove:

1.  a service that is not started reads as offline, with its prerequisite;
2.  the task queue rows come from the durable run records, including the
    retry and repair counters that survive a restart;
3.  an idle bot reads idle, and a journaled bot reads its real state;
4.  pending inputs are grouped by the category that explains why each is
    asked for, and a secret-reference request's answer is never echoed;
5.  the recovery and repair history is what was recorded, not reconstructed;
6.  the controls list names what exists and marks the one target-facing
    control;
7.  the console writes nothing and fabricates no activity;
8.  the GUI route answers over HTTP with the same payload shape.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.operator_console import build_console  # noqa: E402
from agent.operator_input_requests import (  # noqa: E402
    InputSensitivity, InputStatus, InputType, OperatorInputStore,
    category_of)
from agent.orchestration_events import (  # noqa: E402
    BotState, EventType, OrchestrationEvent, OrchestrationJournal,
    journal_dir_for, new_event_id)
from agent.run_lifecycle import RunRecord, RunStage, RunStatus, RunStore  # noqa: E402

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
        raise RuntimeError("network is blocked by the console test guard")


@pytest.fixture(autouse=True)
def _no_network():
    with _SocketGuard():
        yield


def _tree(tmp_path: Path):
    runs = RunStore(tmp_path / "orchestration" / "runs")
    inputs = OperatorInputStore(tmp_path / "orchestration" / "input_requests")
    journal = OrchestrationJournal(journal_dir_for(tmp_path))
    return runs, inputs, journal


def _console(tmp_path, runs, inputs, journal, supervisor=None):
    return build_console(
        data_dir=tmp_path,
        run_store=runs,
        input_store=inputs,
        journal=journal,
        supervisor_reader=supervisor or (lambda _d: {"ui_status": "offline"}))


# ---------------------------------------------- 1. services read truthfully


def test_a_service_that_is_not_started_reads_offline_with_its_prerequisite(
        tmp_path):
    runs, inputs, journal = _tree(tmp_path)
    console = _console(tmp_path, runs, inputs, journal)
    services = {row["service"]: row for row in console["services"]}
    # The GUI itself is the server of this view: it is running.
    assert services["operator_gui"]["state"] == "running"
    # Nobody started a supervisor: offline, with what would change it.
    supervisor = services["run_supervisor"]
    assert supervisor["state"] == "offline"
    assert supervisor["requires"]
    # Hermes is optional and unconfigured: offline, with its prerequisite.
    hermes = services["hermes_bridge"]
    assert hermes["state"] == "offline"
    assert "Hermes" in hermes["requires"] or "session" in hermes["requires"]
    # Model advisory stays off by default and is reported as disabled.
    assert services["model_advisory"]["state"] == "disabled"


def test_a_live_supervisor_heartbeat_reads_online(tmp_path):
    runs, inputs, journal = _tree(tmp_path)
    console = _console(tmp_path, runs, inputs, journal,
                       supervisor=lambda _d: {"ui_status": "online",
                                              "heartbeat_age_seconds": 3})
    services = {row["service"]: row for row in console["services"]}
    assert services["run_supervisor"]["state"] == "online"
    assert "heartbeat" in services["run_supervisor"]["detail"]


def test_a_failing_status_reader_reports_a_state_not_a_crash(tmp_path):
    runs, inputs, journal = _tree(tmp_path)

    def boom(_d):
        raise OSError("the status file is unreadable")

    console = _console(tmp_path, runs, inputs, journal, supervisor=boom)
    services = {row["service"]: row for row in console["services"]}
    assert services["run_supervisor"]["state"] == "offline"


# ---------------------------------------------- 2. the durable queue


def test_the_queue_rows_are_the_durable_records_with_their_counters(
        tmp_path):
    runs, inputs, journal = _tree(tmp_path)
    runs.save(RunRecord(run_id="run-a", status=RunStatus.RUNNING.value,
                        stage=RunStage.CAMPAIGN.value, program_id="13291",
                        program_name="nextcloud", campaign_id="camp-a",
                        capability_id="controlled_duplicate_parameter_"
                                      "observation",
                        selected_candidate={"target_url":
                                            "https://apps.nextcloud.com/"
                                            "?search=notes&search=files"},
                        retry_attempts=2, repair_attempts=1,
                        requests_consumed=0, gates_passed=16,
                        created_epoch=1000))
    runs.save(RunRecord(run_id="run-b",
                        status=RunStatus.BLOCKED.value,
                        blocker="no_authorization_envelope",
                        created_epoch=2000))
    console = _console(tmp_path, runs, inputs, journal)
    queue = console["queue"]
    assert queue["counts"] == {"blocked": 1, "running": 1}
    by_id = {row["run_id"]: row for row in queue["runs"]}
    # The counters are the durable ones: a bound that resets on restart is
    # not a bound, so the console reads the record, not a process.
    assert by_id["run-a"]["retry_attempts"] == 2
    assert by_id["run-a"]["repair_attempts"] == 1
    assert by_id["run-a"]["gates_passed"] == 16
    assert by_id["run-a"]["selected_target"].endswith("search=files")
    assert by_id["run-b"]["blocker"] == "no_authorization_envelope"


# ---------------------------------------------- 3. bots from the journal


def test_an_idle_bot_reads_idle_and_a_journaled_bot_reads_its_state(
        tmp_path):
    runs, inputs, journal = _tree(tmp_path)
    runs.save(RunRecord(run_id="run-a", campaign_id="camp-a",
                        status=RunStatus.RUNNING.value))
    console = _console(tmp_path, runs, inputs, journal)
    bots = {row["bot"]: row for row in console["bots"]}
    # No journal events: every registered bot reads idle, and the console
    # says why rather than showing four busy bots.
    for bot in ("recon", "exploit", "solver", "guardian"):
        assert bots[bot]["state"] == BotState.IDLE.value
        assert bots[bot]["stage_invoked"] is False
        assert bots[bot]["activity"] == "no active run" or \
            bots[bot]["activity"] == ""

    journal.append(OrchestrationEvent(
        campaign_id="camp-a",
        event_id=new_event_id("camp-a", "recon", 1, 1000, nonce="t"),
        timestamp_epoch=1000, bot="recon",
        event_type=EventType.STAGE_CHANGED.value,
        activity="scope evaluation", current_state=BotState.RUNNING.value))
    console = _console(tmp_path, runs, inputs, journal)
    bots = {row["bot"]: row for row in console["bots"]}
    assert bots["recon"]["state"] == BotState.RUNNING.value
    assert bots["recon"]["activity"] == "scope evaluation"
    assert bots["solver"]["state"] == BotState.IDLE.value


def test_the_recent_events_are_the_journal_events_redacted(tmp_path):
    runs, inputs, journal = _tree(tmp_path)
    runs.save(RunRecord(run_id="run-a", campaign_id="camp-a",
                        status=RunStatus.RUNNING.value))
    journal.append(OrchestrationEvent(
        campaign_id="camp-a",
        event_id=new_event_id("camp-a", "solver", 1, 1000, nonce="t"),
        timestamp_epoch=1000, bot="solver",
        event_type=EventType.STAGE_CHANGED.value,
        activity="analysing evidence",
        blocker="api_key=SuperSecretToken123 leaked into the reason"))
    console = _console(tmp_path, runs, inputs, journal)
    events = console["events"]
    assert events, "the journal event must be visible"
    first = events[0]
    assert first["bot"] == "solver"
    assert first["activity"] == "analysing evidence"
    # A secret-shaped blocker is redacted where it is surfaced.
    assert "SuperSecretToken123" not in first["blocker"]


# ---------------------------------------------- 4. the inbox by category


def test_pending_inputs_are_grouped_by_what_they_are(tmp_path):
    runs, inputs, journal = _tree(tmp_path)
    inputs.create(run_id="run-a", component="supervisor", stage="config",
                  question="which HackerOne handle?", reason="not configured",
                  input_type=InputType.CONFIG_VALUE)
    inputs.create(run_id="run-a", component="supervisor", stage="cred",
                  question="where is the NVIDIA credential stored?",
                  reason="the role needs one",
                  input_type=InputType.CREDENTIAL_REFERENCE,
                  sensitivity=InputSensitivity.SECRET_REFERENCE)
    inputs.create(run_id="run-a", component="supervisor", stage="approval",
                  question="your approval reference?", reason="required",
                  input_type=InputType.APPROVAL_REFERENCE)
    console = _console(tmp_path, runs, inputs, journal)
    inbox = console["inbox"]
    assert inbox["pending_total"] == 3
    assert list(inbox["categories"]) == ["configuration", "credential",
                                        "decision", "final_approval",
                                        "repair_review", "unresolvable"]
    assert len(inbox["pending"]["configuration"]) == 1
    assert len(inbox["pending"]["credential"]) == 1
    assert len(inbox["pending"]["final_approval"]) == 1
    # The category is a projection, not new semantics.
    assert category_of("credential_reference") == "credential"
    assert category_of("approval_reference") == "final_approval"
    assert category_of("decision") == "decision"


def test_duplicate_questions_are_one_actionable_group(tmp_path):
    runs, inputs, journal = _tree(tmp_path)
    for run_id in ("run-a", "run-b"):
        inputs.create(run_id=run_id, component="supervisor", stage="config",
                      question="which HackerOne handle?",
                      reason="not configured",
                      input_type=InputType.CONFIG_VALUE)
    console = _console(tmp_path, runs, inputs, journal)
    groups = console["inbox"]["groups"]
    matching = [g for g in groups
                if g["question"] == "which HackerOne handle?"]
    assert len(matching) == 1, groups
    group = matching[0]
    assert group["count"] == 2
    assert sorted(group["assets"] or []) == []
    assert len(group["request_ids"]) == 2
    assert console["inbox"]["actionable_total"] == len(groups)


def test_a_secret_reference_answer_is_never_echoed_back(tmp_path):
    runs, inputs, journal = _tree(tmp_path)
    request = inputs.create(
        run_id="run-a", component="supervisor", stage="cred",
        question="where is the credential stored?",
        reason="the role needs one",
        input_type=InputType.CREDENTIAL_REFERENCE,
        sensitivity=InputSensitivity.SECRET_REFERENCE)
    # A secret-reference answer must NAME the configuration entry that
    # holds the credential — an identifier shape, never the credential.
    inputs.answer(request.request_id, "NVIDIA_NIM_SOLVER_API_KEY",
                 run_id="run-a")
    console = _console(tmp_path, runs, inputs, journal)
    # Once answered it is no longer pending, and the console's pending view
    # never carries the answer text.
    assert console["inbox"]["pending_total"] == 0
    pending_rows = [row for rows in console["inbox"]["pending"].values()
                    for row in rows]
    assert not any("NVIDIA_NIM_SOLVER_API_KEY" in json.dumps(row)
                   for row in pending_rows)


# ---------------------------------------------- 5. recovery history


def test_the_recovery_history_is_what_was_recorded(tmp_path):
    runs, inputs, journal = _tree(tmp_path)
    runs.save(RunRecord(run_id="run-a", campaign_id="camp-a",
                        status=RunStatus.FAILED.value, retry_attempts=1))
    entry = {"event": "self_repair", "repair_type": "resume_campaign",
             "applied": True, "verified": True,
             "authority_unchanged": True, "epoch": 5000,
             "reason": "the campaign was resumed from its completed stages"}
    runs.update("run-a", history=(entry,))
    console = _console(tmp_path, runs, inputs, journal)
    recovery = console["recovery"]
    assert recovery, "a recorded repair must be visible"
    row = recovery[0]
    assert row["event"] == "self_repair"
    assert row["detail"]["verified"] is True
    assert row["detail"]["authority_unchanged"] is True


# ---------------------------------------------- 6-7. controls and honesty


def test_the_controls_name_what_exists_and_mark_the_target_facing_one(
        tmp_path):
    runs, inputs, journal = _tree(tmp_path)
    console = _console(tmp_path, runs, inputs, journal)
    controls = {row["control"]: row for row in console["controls"]}
    assert "execute" in controls
    assert controls["execute"]["target_facing"] is True
    for name in ("run_start", "run_input", "orchestration_stop",
                 "campaign_pause", "prepare_campaign", "issue_operation",
                 "approve_operation"):
        assert controls[name]["target_facing"] is False
        assert controls[name]["effect"]


def test_the_console_declares_zero_writes_and_zero_requests(tmp_path):
    runs, inputs, journal = _tree(tmp_path)
    console = _console(tmp_path, runs, inputs, journal)
    assert console["network_requests_made_by_this_view"] == 0
    assert console["authority_created_by_this_view"] == 0
    # And nothing was written: no new files in the tree.
    before = sorted(str(p) for p in tmp_path.rglob("*"))
    _console(tmp_path, runs, inputs, journal)
    after = sorted(str(p) for p in tmp_path.rglob("*"))
    assert before == after
    assert _NETWORK_CALLS == []


# ---------------------------------------------- 8. the GUI route


def test_the_gui_route_answers_the_console_over_http(tmp_path):
    from bugbounty.gui import runtime
    from bugbounty.gui.api import GuiApi, match_route
    handler, params, classification = match_route("GET", "/api/console")
    assert handler == "operator_console"
    assert classification == "READ-ONLY"
    tree = tmp_path / "data"
    (tree / "programs").mkdir(parents=True)
    api = GuiApi(runtime.build_backends(data_dir=str(tree)))
    payload = api.operator_console({})
    assert payload["view"] == "operator_console"
    assert payload["services"]
    assert payload["controls"]
    # The console is a read surface: its own numbers attest to that.
    assert payload["network_requests_made_by_this_view"] == 0


def test_the_console_view_is_registered_and_parses(tmp_path):
    nav = (PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" /
           "main.js").read_text(encoding="utf-8")
    assert '"console"' in nav
    router = (PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" /
              "router.js").read_text(encoding="utf-8")
    assert '"console"' in router
    probe = tmp_path / "console.mjs"
    probe.write_text((PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" /
                      "views" / "console.js").read_text(encoding="utf-8"),
                     encoding="utf-8")
    result = subprocess.run(["node", "--check", str(probe)],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
