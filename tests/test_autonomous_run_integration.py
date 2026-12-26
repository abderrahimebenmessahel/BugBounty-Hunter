"""End-to-end tests for the one-click autonomous run.

These tests exercise the *real* integrated path: the GUI's start route, the
run supervisor, the candidate selection, the orchestrator's staged lifecycle,
the operator-input store, the durable event journal and the campaign
manager's own gates.  Nothing here is a mock of the run: the supervisor
really selects a program, the orchestrator really runs its stages, and the
journal really records what happened.

Every test is offline.  A socket guard proves that no test issues a network
call, and the live request path is additionally refused by the campaign
manager's own gates, so the "no live target requests" claim is enforced
mechanically rather than asserted.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import time
from pathlib import Path

import pytest

from models.program import Program, RewardInfo
from models.scope import AssetType, Scope, ScopeAsset

from agent.orchestration_events import (
    BOT_IDS, BotState, OrchestrationJournal,
)
from agent.operator_input_requests import (
    InputCorrelationError, InputStatus, OperatorInputStore,
)
from agent.orchestrator import TerminalOutcome
from agent.program_candidate_selection import (
    rank_program_candidates, select_program_candidate,
)
from agent.run_lifecycle import RunStatus, RunStore

from bugbounty.run_supervisor.daemon import RunSupervisor
from bugbounty.run_supervisor.state import (
    StartRequest, read_supervisor_status, write_start_request,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


_NETWORK_CALLS = []
_REAL_SOCKET = socket.socket


class _SocketGuard:
    """Record and block every socket creation for the duration of a test."""

    def __enter__(self):
        _NETWORK_CALLS.clear()
        socket.socket = self._blocked
        return self

    def __exit__(self, *exc):
        socket.socket = _REAL_SOCKET
        return False

    def _blocked(self, *args, **kwargs):
        _NETWORK_CALLS.append((args, kwargs))
        raise RuntimeError("network is blocked by the test socket guard")


@pytest.fixture(autouse=True)
def _no_network():
    with _SocketGuard():
        yield


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _write_program(programs_dir: Path, program_id: str, name: str, *,
                   assets=("alpha.example.com",),
                   status: str = "active",
                   has_bounty: bool = False,
                   platform: str = "hackerone",
                   with_scope: bool = True) -> None:
    """Persist one program record in the project's own shape."""
    scope = None
    if with_scope:
        scope = Scope(
            program_id=program_id,
            in_scope=tuple(ScopeAsset(a, AssetType.DOMAIN) for a in assets),
            out_of_scope=(),
            allowed_types=(),
            restrictions=(),
            testing_limitations=(),
            notes="",
            source="test",
            last_validated="",
            semantics_version=2,
        )
    program = Program(
        program_id=program_id,
        name=name,
        platform=platform,
        status=status,
        reward=RewardInfo(currency="USD", has_bounty=has_bounty),
        url="https://example.test/%s" % program_id,
        last_reviewed="",
        notes="",
        scope=scope,
        restrictions=(),
    )
    programs_dir.mkdir(parents=True, exist_ok=True)
    (programs_dir / ("%s.json" % program_id)).write_text(
        json.dumps(program.to_dict(), indent=2, sort_keys=True),
        encoding="utf-8")


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    """A data tree with one clearly eligible program and four ineligible ones."""
    root = tmp_path / "data"
    programs = root / "programs"
    # Eligible, and it offers a bounty, so it outranks the other eligible one.
    _write_program(programs, "1001", "Bounty Co",
                   assets=("alpha.example.com", "beta.example.com"),
                   has_bounty=True)
    # Eligible, but no bounty and fewer assets.
    _write_program(programs, "1002", "Plain Co", assets=("gamma.example.com",))
    # Ineligible: no scope at all.
    _write_program(programs, "1003", "No Scope Co", with_scope=False)
    # Ineligible: only a wildcard, which the engine refuses to expand.
    _write_program(programs, "1004", "Wildcard Co", assets=("*.example.net",))
    # Ineligible: the program is closed.
    _write_program(programs, "1005", "Closed Co", status="closed")
    return root


def _supervisor(data_dir: Path) -> RunSupervisor:
    return RunSupervisor(str(data_dir))


def _run_store(data_dir: Path) -> RunStore:
    return RunStore(data_dir / "orchestration" / "runs")


def _input_store(data_dir: Path) -> OperatorInputStore:
    return OperatorInputStore(data_dir / "orchestration" / "input_requests")


# ---------------------------------------------------------------------------
# Candidate selection
# ---------------------------------------------------------------------------


class TestCandidateSelection:
    """The selection is deterministic, explainable and excludes the ineligible."""

    def test_selection_is_deterministic(self, data_dir: Path):
        from agent.run_service import select_run_candidate
        first = select_run_candidate(data_dir)
        second = select_run_candidate(data_dir)
        assert first["selected"]["program_id"] == second["selected"]["program_id"]
        assert first["selected"]["score"] == second["selected"]["score"]

    def test_ineligible_candidates_are_excluded_with_a_reason(self, data_dir: Path):
        from agent.run_service import select_run_candidate
        report = select_run_candidate(data_dir)
        by_id = {c["program_id"]: c for c in report["candidates"]}
        assert by_id["1001"]["eligible"] is True
        assert by_id["1002"]["eligible"] is True
        for program_id, criterion in (("1003", "scope_present"),
                                      ("1004", "has_concrete_in_scope_asset"),
                                      ("1005", "program_not_closed")):
            assert by_id[program_id]["eligible"] is False
            failed = [c["name"] for c in by_id[program_id]["criteria"]
                      if c["hard"] and not c["satisfied"]]
            assert criterion in failed
            assert by_id[program_id]["missing_prerequisites"]

    def test_the_bounty_program_is_selected(self, data_dir: Path):
        from agent.run_service import select_run_candidate
        report = select_run_candidate(data_dir)
        assert report["selected"]["program_id"] == "1001"
        assert report["selected"]["has_bounty"] is True

    def test_a_previously_blocked_program_is_deprioritised(self, data_dir: Path):
        from agent.run_service import select_run_candidate
        history = [{"program_id": "1001", "outcome": "blocked",
                    "run_id": "run-old", "status": "blocked", "epoch": 1}]
        report = select_run_candidate(data_dir, history=history)
        assert report["selected"]["program_id"] == "1002"
        criteria = {c["name"]: c for c in report["selected"]["criteria"]}
        assert criteria["not_previously_blocked"]["satisfied"] is True

    def test_a_legacy_program_record_is_readable(self, tmp_path: Path):
        """The legacy HackerOne serialization is mapped, not skipped."""
        programs = tmp_path / "programs"
        programs.mkdir(parents=True)
        (programs / "legacy.json").write_text(json.dumps({
            "program_id": "legacy",
            "name": "Legacy Co",
            "platform": "hackerone",
            "status": "active",
            "reward": True,
            "url": "",
            "last_reviewed": "",
            "notes": "",
            "in_scope": [{"asset": "legacy.example.com", "asset_type": "domain"}],
        }), encoding="utf-8")
        from state.program_repository import ProgramRepository
        programs_loaded = ProgramRepository(programs).list()
        assert len(programs_loaded) == 1
        loaded = programs_loaded[0]
        assert loaded.reward.has_bounty is True
        assert loaded.scope is not None
        assert loaded.scope.in_scope[0].value == "legacy.example.com"


# ---------------------------------------------------------------------------
# The run lifecycle
# ---------------------------------------------------------------------------


class TestRunLifecycle:
    """The supervisor really runs the orchestrator's staged lifecycle."""

    def test_one_request_creates_one_run_that_selects_a_real_candidate(
            self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        records = _run_store(data_dir).list_all()
        assert len(records) == 1
        record = records[0]
        assert record.program_id == "1001"
        assert record.selected_candidate["program_id"] == "1001"
        assert record.campaign_id

    def test_a_run_records_all_four_bots(self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        journal = OrchestrationJournal(data_dir / "orchestration" / "events")
        latest = journal.latest_state(record.campaign_id)
        assert set(latest) == {"recon", "exploit", "solver", "guardian"}
        # The bots that ran say so; the ones that were not reached stay idle.
        assert latest["recon"]["state"] == BotState.COMPLETED.value
        assert latest["solver"]["state"] == BotState.COMPLETED.value

    def test_a_run_pauses_for_operator_input(self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        assert record.status == RunStatus.AWAITING_INPUT.value
        assert record.stage == "approval"
        assert record.pending_input_request_id
        request = _input_store(data_dir).get(record.pending_input_request_id)
        assert request is not None
        assert request.status == InputStatus.PENDING.value
        assert request.run_id == record.run_id
        assert request.question
        assert request.reason
        assert request.input_type == "approval_reference"
        assert request.validation

    def test_an_invalid_answer_is_refused_and_the_request_stays_pending(
            self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        request = _input_store(data_dir).get(record.pending_input_request_id)
        outcome = _input_store(data_dir).answer(request.request_id, "no",
                                                run_id=record.run_id)
        assert outcome.accepted is False
        assert outcome.error
        still = _input_store(data_dir).get(request.request_id)
        assert still.status == InputStatus.PENDING.value
        assert still.attempts == 1
        assert still.last_error

    def test_a_valid_answer_resumes_the_same_run_from_its_checkpoint(
            self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        run_id = record.run_id
        campaign_id = record.campaign_id
        request = _input_store(data_dir).get(record.pending_input_request_id)
        outcome = _input_store(data_dir).answer(
            request.request_id, "APPROVAL-H1-2026-0001", run_id=run_id)
        assert outcome.accepted is True

        _supervisor(data_dir).run_once()

        records = _run_store(data_dir).list_all()
        assert len(records) == 1, "the resume must not create a second run"
        finished = records[0]
        assert finished.run_id == run_id
        assert finished.campaign_id == campaign_id
        assert finished.status == RunStatus.BLOCKED.value
        assert finished.terminal_outcome == TerminalOutcome.BLOCKED.value
        # The stages the first pass completed are still recorded.
        assert "discovery" in finished.completed_stages
        assert "approval" in finished.completed_stages

    def test_the_approval_answer_does_not_authorize_execution(
            self, data_dir: Path):
        """An operator answer is information; it authorises nothing."""
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        request = _input_store(data_dir).get(record.pending_input_request_id)
        _input_store(data_dir).answer(request.request_id,
                                      "APPROVAL-H1-2026-0001",
                                      run_id=record.run_id)
        _supervisor(data_dir).run_once()
        finished = _run_store(data_dir).latest()
        assert finished.status == RunStatus.BLOCKED.value
        assert "missing_authorization" in finished.terminal_reason
        assert finished.requests_consumed == 0

    def test_a_bot_completing_its_stage_does_not_create_a_finding(
            self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        request = _input_store(data_dir).get(record.pending_input_request_id)
        _input_store(data_dir).answer(request.request_id,
                                      "APPROVAL-H1-2026-0001",
                                      run_id=record.run_id)
        _supervisor(data_dir).run_once()
        finished = _run_store(data_dir).latest()
        # No outcome may claim a confirmed finding, and the evidence count
        # must be zero because nothing was ever requested.
        assert finished.terminal_outcome not in (
            TerminalOutcome.CONFIRMED_HIGH_CRITICAL.value,
            TerminalOutcome.OTHER_CONFIRMED_FINDING.value,
            TerminalOutcome.CANDIDATE_REQUIRES_VALIDATION.value)
        assert finished.evidence_refs == ()

    def test_duplicate_start_requests_do_not_create_duplicate_runs(
            self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        supervisor = _supervisor(data_dir)
        supervisor.run_once()
        # The same request id is written again: it is a new file, but the
        # supervisor is already running the first run, and the second request
        # must not produce a second concurrent run.
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        supervisor.run_once()
        records = _run_store(data_dir).list_all()
        assert len(records) == 1
        assert records[0].status == RunStatus.AWAITING_INPUT.value

    def test_a_second_request_is_deferred_while_a_run_is_in_flight(
            self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        write_start_request(data_dir, StartRequest(request_id="start-2"))
        _supervisor(data_dir).run_once()
        records = _run_store(data_dir).list_all()
        assert len(records) == 1
        assert records[0].status == RunStatus.AWAITING_INPUT.value

    def test_restart_recovery_continues_the_same_run(self, data_dir: Path):
        """A fresh supervisor recovers the run a crash left behind."""
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        original = _run_store(data_dir).latest()
        assert original.status == RunStatus.AWAITING_INPUT.value

        # A brand-new supervisor instance: the process was restarted.
        recovered = _supervisor(data_dir)
        recovered.run_once()
        records = _run_store(data_dir).list_all()
        assert len(records) == 1
        assert records[0].run_id == original.run_id
        assert records[0].campaign_id == original.campaign_id

    def test_the_journal_records_the_truthful_event_trail(self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        journal = OrchestrationJournal(data_dir / "orchestration" / "events")
        events = journal.read_all(record.campaign_id)
        kinds = [e.event_type for e in events]
        assert "run_started" in kinds
        assert "input_requested" in kinds
        assert "stage_changed" in kinds
        # The bot that asked for input says so.
        waiting = [e for e in events if e.event_type == "input_requested"]
        assert waiting and waiting[0].current_state == BotState.INPUT_WAITING.value

    def test_no_live_target_request_was_made(self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        request = _input_store(data_dir).get(record.pending_input_request_id)
        _input_store(data_dir).answer(request.request_id,
                                      "APPROVAL-H1-2026-0001",
                                      run_id=record.run_id)
        _supervisor(data_dir).run_once()
        assert _NETWORK_CALLS == []
        finished = _run_store(data_dir).latest()
        assert finished.requests_consumed == 0

    def test_a_blocked_gate_cannot_be_bypassed_by_the_gui_or_a_bot(
            self, data_dir: Path):
        """Nothing may turn the blocked run into an executed one."""
        from agent.exploit_bot import ExploitBot
        from agent.guardian import Guardian
        from agent.run_service import build_manager

        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        request = _input_store(data_dir).get(record.pending_input_request_id)
        _input_store(data_dir).answer(request.request_id,
                                      "APPROVAL-H1-2026-0001",
                                      run_id=record.run_id)
        _supervisor(data_dir).run_once()
        finished = _run_store(data_dir).latest()
        assert finished.status == RunStatus.BLOCKED.value
        campaign_id = finished.campaign_id

        # 1. The Guardian refuses: there is no envelope.
        verdict = Guardian().check_authorization(
            campaign_id, target_url="https://alpha.example.com/",
            program_id=finished.program_id)
        assert verdict.verdict == "reject"

        # 2. The ExploitBot refuses: it cannot even plan a candidate for a
        #    campaign with no selected target, and it refuses a candidate
        #    that is handed to it directly.
        from agent.exploit_bot import TestCandidate
        manager = build_manager(str(data_dir))
        bot = ExploitBot(manager)
        plan = bot.generate_test_plan(campaign_id)
        assert plan.candidates == (), \
            "no target was authorized, so no candidate may be planned"
        assert plan.is_executable is False
        candidate = TestCandidate(
            candidate_id="cand-manual",
            target_url="https://alpha.example.com/",
            capability_id="controlled_duplicate_parameter_observation",
            method="GET",
            description="a candidate the operator supplied by hand",
            evidence_source="none",
            confidence="high",
        )
        accepted, reason = bot.validate_candidate(campaign_id, candidate)
        assert accepted is False
        assert "envelope" in reason.lower()
        outcome = bot.execute_candidate(campaign_id, candidate)
        assert outcome.get("executed") is False

        # 3. The GUI's own execute action fails closed at the gates. The
        #    route answers 200 because the *attempt* was handled; the
        #    refusal is inside the result, and nothing was executed.
        from bugbounty.gui import api as gui_api
        from bugbounty.gui import runtime
        api = gui_api.GuiApi(runtime.build_backends(data_dir=str(data_dir)))
        status, payload = gui_api.dispatch(
            api, "POST", "/api/actions", {},
            {"action": "execute", "campaign_id": campaign_id,
             "target": "https://alpha.example.com/"})
        assert status == 200
        result = payload["result"]
        assert result.get("executed") is False
        assert "gate" in str(result.get("stop_reason", ""))
        assert result.get("requests_made") == 0
        assert payload["authority_created_by_this_view"] == 0

        # 4. The run is still blocked and still consumed nothing.
        still = _run_store(data_dir).latest()
        assert still.status == RunStatus.BLOCKED.value
        assert still.requests_consumed == 0
        assert still.evidence_refs == ()


# ---------------------------------------------------------------------------
# Operator input correlation
# ---------------------------------------------------------------------------


class TestOperatorInputCorrelation:
    """An answer can never resume the wrong run."""

    def test_an_answer_with_the_wrong_run_id_is_refused(self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        request = _input_store(data_dir).get(record.pending_input_request_id)
        with pytest.raises(InputCorrelationError):
            _input_store(data_dir).answer(request.request_id,
                                          "APPROVAL-H1-2026-0001",
                                          run_id="run-somebody-else")

    def test_two_pending_requests_stay_separate(self, data_dir: Path):
        store = _input_store(data_dir)
        first = store.create(run_id="run-a", component="guardian",
                             stage="approval", question="first?",
                             reason="because", campaign_id="camp-a")
        second = store.create(run_id="run-b", component="guardian",
                              stage="approval", question="second?",
                              reason="because", campaign_id="camp-b")
        assert first.request_id != second.request_id
        pending = store.list_pending()
        assert len(pending) == 2
        assert store.pending_for("run-a").request_id == first.request_id
        assert store.pending_for("run-b").request_id == second.request_id

        store.answer(second.request_id, "APPROVAL-H1-2026-0002", run_id="run-b")
        assert store.get(first.request_id).status == InputStatus.PENDING.value
        assert store.get(second.request_id).status == InputStatus.ANSWERED.value
        assert store.answered_for("run-a") is None
        assert store.answered_for("run-b").request_id == second.request_id

    def test_a_secret_shaped_answer_is_refused(self, data_dir: Path):
        store = _input_store(data_dir)
        request = store.create(run_id="run-a", component="solver",
                               stage="clarification", question="a token?",
                               reason="because")
        outcome = store.answer(request.request_id, "ghp_ABCDEFGHIJKLMNOP",
                               run_id="run-a")
        assert outcome.accepted is False
        assert "secret" in outcome.error.lower()
        assert store.get(request.request_id).response == ""

    def test_a_secret_reference_request_stores_only_the_reference(
            self, data_dir: Path):
        from agent.operator_input_requests import (
            InputSensitivity, InputType,
        )
        store = _input_store(data_dir)
        request = store.create(run_id="run-a", component="solver",
                               stage="clarification", question="which?",
                               reason="because",
                               input_type=InputType.CONFIG_VALUE,
                               sensitivity=InputSensitivity.SECRET_REFERENCE)
        outcome = store.answer(request.request_id, "operator_token_name",
                               run_id="run-a")
        assert outcome.accepted is True
        public = store.get(request.request_id).to_public_dict()
        assert public["response"] == ""
        assert public["response_redacted"] is True


# ---------------------------------------------------------------------------
# Candidate selection on odd stored records
# ---------------------------------------------------------------------------


def _write_raw_program(programs_dir: Path, payload) -> str:
    """Write one program record exactly as given, bypassing the model."""
    programs_dir.mkdir(parents=True, exist_ok=True)
    name = "%s.json" % (payload.get("program_id")
                        if isinstance(payload, dict) else "broken")
    (programs_dir / name).write_text(
        payload if isinstance(payload, str) else json.dumps(payload),
        encoding="utf-8")
    return name


class TestCandidateSelectionOnOddRecords:
    """Misleading, incomplete, legacy-shaped and contradictory records."""

    def test_a_misleading_record_is_not_eligible(self, data_dir: Path):
        """A record that claims a bounty and an active status, but whose
        scope is nothing but a wildcard, cannot be worked on."""
        from agent.run_service import select_run_candidate
        programs = data_dir / "programs"
        _write_raw_program(programs, {
            "program_id": "2001", "name": "Glossy Co", "platform": "hackerone",
            "status": "active", "reward": {"currency": "usd",
                                            "has_bounty": True},
            "url": "", "last_reviewed": None, "notes": "", "restrictions": [],
            "scope": {
                "program_id": "2001",
                "in_scope": [{"value": "*.glossy.example",
                              "asset_type": "domain"}],
                "out_of_scope": [], "allowed_types": [], "restrictions": [],
                "testing_limitations": [], "notes": "", "source": "test",
                "last_validated": None, "semantics_version": 2,
            },
        })
        report = select_run_candidate(data_dir)
        by_id = {c["program_id"]: c for c in report["candidates"]}
        candidate = by_id["2001"]
        assert candidate["eligible"] is False
        assert candidate["has_bounty"] is True
        failed = [c["name"] for c in candidate["criteria"]
                  if c["hard"] and not c["satisfied"]]
        assert "has_concrete_in_scope_asset" in failed
        # A high score never means the program is ready to test.
        assert candidate["live_execution_ready"] is False
        assert candidate["eligible_for_selection"] is False

    def test_an_incomplete_record_is_not_eligible(self, data_dir: Path):
        from agent.run_service import select_run_candidate
        programs = data_dir / "programs"
        _write_raw_program(programs, {
            "program_id": "2002", "name": "Half Co", "platform": "hackerone",
            "status": "active", "reward": {"currency": "usd",
                                            "has_bounty": True},
            "url": "", "last_reviewed": None, "notes": "",
            "scope": None, "restrictions": [],
        })
        report = select_run_candidate(data_dir)
        candidate = {c["program_id"]: c
                     for c in report["candidates"]}["2002"]
        assert candidate["eligible"] is False
        failed = [c["name"] for c in candidate["criteria"]
                  if c["hard"] and not c["satisfied"]]
        assert "scope_present" in failed
        assert candidate["missing_prerequisites"]

    def test_a_legacy_shaped_record_is_usable(self, data_dir: Path):
        """The legacy HackerOne serialization is mapped, not skipped."""
        from agent.run_service import select_run_candidate
        programs = data_dir / "programs"
        _write_raw_program(programs, {
            "program_id": "2003", "name": "Legacy Co", "platform": "hackerone",
            "status": "active", "reward": True, "url": "",
            "last_reviewed": None, "notes": "",
            "in_scope": [{"asset": "legacy.example", "asset_type": "domain"}],
        })
        report = select_run_candidate(data_dir)
        candidate = {c["program_id"]: c
                     for c in report["candidates"]}["2003"]
        assert candidate["eligible"] is True
        assert candidate["has_bounty"] is True
        assert candidate["concrete_asset_count"] == 1
        assert candidate["target_preview"] == ["https://legacy.example/"]

    def test_a_contradictory_scope_is_refused(self, data_dir: Path):
        """A scope that names a different program is not this program's
        scope, and the engine refuses it."""
        from agent.run_service import select_run_candidate
        programs = data_dir / "programs"
        _write_raw_program(programs, {
            "program_id": "2004", "name": "Confused Co", "platform": "hackerone",
            "status": "active", "reward": {"currency": "usd",
                                            "has_bounty": True},
            "url": "", "last_reviewed": None, "notes": "", "restrictions": [],
            "scope": {
                # The scope belongs to a different program.
                "program_id": "9999",
                "in_scope": [{"value": "confused.example",
                              "asset_type": "domain"}],
                "out_of_scope": [], "allowed_types": [], "restrictions": [],
                "testing_limitations": [], "notes": "", "source": "test",
                "last_validated": None, "semantics_version": 2,
            },
        })
        report = select_run_candidate(data_dir)
        candidate = {c["program_id"]: c
                     for c in report["candidates"]}["2004"]
        assert candidate["eligible"] is False
        failed = [c["name"] for c in candidate["criteria"]
                  if c["hard"] and not c["satisfied"]]
        assert "has_concrete_in_scope_asset" in failed

    def test_an_unreadable_record_does_not_hide_the_others(
            self, data_dir: Path):
        from agent.run_service import select_run_candidate
        programs = data_dir / "programs"
        (programs / "broken.json").write_text("{not json at all",
                                               encoding="utf-8")
        report = select_run_candidate(data_dir)
        # The other candidates are still considered...
        assert report["eligible_count"] >= 2
        assert report["selected"] is not None
        # ... and the unreadable one is reported, not silently dropped.
        unreadable = report["unreadable_records"]
        assert len(unreadable) == 1
        assert unreadable[0]["record"] == "broken"
        assert unreadable[0]["reason"]

    def test_a_high_score_never_means_ready_for_live_execution(
            self, data_dir: Path):
        from agent.run_service import select_run_candidate
        report = select_run_candidate(data_dir)
        for candidate in report["candidates"]:
            assert candidate["live_execution_ready"] is False
            assert candidate["authorization_state"] == \
                "not_evaluated_by_selection"
            assert candidate["live_execution_blocker"]
        assert report["selected"]["live_execution_ready"] is False
        assert report["next_legitimate_step"]

    def test_the_demotion_reason_is_persisted_with_the_run(
            self, data_dir: Path):
        """A previously blocked program is demoted, and the reason is on the
        run record -- not just in memory."""
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        first = _run_store(data_dir).latest()
        # Make the first run look like a blocked run of program 1001, so the
        # selection history really contains a blocking outcome.
        store = _run_store(data_dir)
        store.update(first.run_id, program_id="1001",
                     status=RunStatus.BLOCKED.value,
                     terminal_outcome="blocked")
        history = [{"program_id": "1001", "outcome": "blocked",
                    "run_id": "run-old", "status": "blocked", "epoch": 1}]
        from agent.run_service import select_run_candidate
        report = select_run_candidate(data_dir, history=history)
        assert report["selected"]["program_id"] == "1002"
        demoted = [c for c in report["candidates"] if c["demoted"]]
        assert demoted, "the previously blocked program must be demoted"
        assert demoted[0]["program_id"] == "1001"
        assert demoted[0]["demotion_reason"]

        # The supervisor records the ranking, demotion included.
        write_start_request(data_dir, StartRequest(request_id="start-2"))
        _supervisor(data_dir).run_once()
        second = [r for r in _run_store(data_dir).list_all()
                  if r.program_id == "1002"]
        assert second, "the second run must have selected the other program"
        ranking = {r["program_id"]: r for r in second[0].selection_ranking}
        assert "1001" in ranking
        assert ranking["1001"]["demoted"] is True
        assert ranking["1001"]["demotion_reason"]

    def test_when_nothing_is_eligible_the_report_names_the_next_step(
            self, tmp_path: Path):
        from agent.run_service import select_run_candidate
        root = tmp_path / "empty"
        (root / "programs").mkdir(parents=True)
        _write_raw_program(root / "programs", {
            "program_id": "3001", "name": "Nothing Co", "platform": "hackerone",
            "status": "active", "reward": {"currency": "usd",
                                            "has_bounty": True},
            "url": "", "last_reviewed": None, "notes": "",
            "scope": None, "restrictions": [],
        })
        report = select_run_candidate(root)
        assert report["selected"] is None
        assert report["eligible_count"] == 0
        assert report["no_eligible_candidate_reason"]
        step = report["next_legitimate_step"]
        assert "approval" in step
        assert "envelope" in step


# ---------------------------------------------------------------------------
# Supervisor restart and recovery
# ---------------------------------------------------------------------------


class _SimulatedCrash(BaseException):
    """A process death that is not an ordinary error.

    It derives from ``BaseException`` on purpose: the supervisor and the
    orchestrator both catch ``Exception``, so this escapes them exactly as a
    killed process would.
    """


class TestSupervisorRestartAndRecovery:
    """The run's lifecycle across a supervisor restart.

    Each test stops the supervisor at one point and starts a *new* one, so
    the recovery path is the real one: a fresh process reading the same
    durable stores.
    """

    def _authorized_start_request(self, data_dir: Path):
        """A start request that carries a real envelope and approval.

        The envelope is issued through the project's own issuance path over
        a fixture program, so the run really reaches its execution stage.
        """
        from agent.campaign_authorization_envelope import (
            envelope_issuance_authority, issue_campaign_authorization_envelope,
        )
        from agent.run_service import build_manager
        manager = build_manager(str(data_dir))
        record = manager.create_campaign(
            program_id="1001",
            capability_id="controlled_duplicate_parameter_observation")
        manager.discover_targets(record.campaign_id)
        manager.rank_targets(record.campaign_id)
        manager.record_approval_reference(record.campaign_id, "APPROVAL-A")
        scope_fp = manager.inspect_campaign(record.campaign_id)["record"][
            "scope_fingerprint"]
        authority = envelope_issuance_authority(
            authorization_reference="USER-TEST-AUTH-001",
            approval_binding="APPROVAL-A", issued_by="operator")
        envelope = issue_campaign_authorization_envelope(
            authority=authority, program_id="1001",
            scope_fingerprint=scope_fp, snapshot_id="",
            authorized_targets=("https://alpha.example.com/",
                                "https://beta.example.com/"),
            allowed_capabilities=("controlled_duplicate_parameter_observation",),
            max_total_requests=2, per_operation_max_requests=1,
            expiration_epoch=int(time.time()) + 3600,
            issued_epoch=int(time.time()),
            safety_policy=("no_scope_expansion",))
        return StartRequest(
            request_id="start-authorized",
            requested_by="test",
            program_id="1001",
            capability_id="controlled_duplicate_parameter_observation",
            approval_reference="APPROVAL-A",
            envelope=envelope.to_dict()), record.campaign_id

    # -- 1. a start request that has not been consumed ------------------

    def test_1_an_unconsumed_start_request_survives_a_restart(
            self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        # The supervisor dies before it takes the request.
        crash = _supervisor(data_dir)
        with pytest.raises(_SimulatedCrash):
            crash._manager.create_campaign  # touch, do not call
            raise _SimulatedCrash("the supervisor died before claiming")
        # A new supervisor picks the request up: the intent is not lost.
        _supervisor(data_dir).run_once()
        records = _run_store(data_dir).list_all()
        assert len(records) == 1
        assert records[0].program_id == "1001"
        from bugbounty.run_supervisor.state import list_start_requests
        assert list_start_requests(data_dir) == (), \
            "a consumed request must not be offered again"

    # -- 2. a run in progress --------------------------------------------

    def test_2_a_run_in_progress_is_resumed_by_the_same_run(
            self, data_dir: Path):
        """The supervisor dies while a run is in flight."""
        request, _campaign_id = self._authorized_start_request(data_dir)
        write_start_request(data_dir, request)

        supervisor = _supervisor(data_dir)
        manager = supervisor._manager
        original = manager.select_target

        def crash_during_selection(*args, **kwargs):
            raise _SimulatedCrash("the process died mid-run")

        manager.select_target = crash_during_selection
        with pytest.raises(_SimulatedCrash):
            supervisor.run_once()
        manager.select_target = original

        record = _run_store(data_dir).latest()
        assert record is not None
        assert record.status == RunStatus.RUNNING.value, \
            "a crashed run must not look finished"
        run_id = record.run_id
        campaign_id = record.campaign_id

        # A new supervisor recovers the same run.
        _supervisor(data_dir).run_once()
        recovered = _run_store(data_dir).get(run_id)
        assert recovered is not None
        assert recovered.run_id == run_id
        assert recovered.campaign_id == campaign_id
        assert recovered.status == RunStatus.BLOCKED.value
        assert len(_run_store(data_dir).list_all()) == 1

    def test_recovery_does_not_duplicate_stages_or_journal_events(
            self, data_dir: Path):
        request, _campaign_id = self._authorized_start_request(data_dir)
        write_start_request(data_dir, request)
        supervisor = _supervisor(data_dir)
        manager = supervisor._manager
        original = manager.select_target

        def crash_during_selection(*args, **kwargs):
            raise _SimulatedCrash("died mid-run")

        manager.select_target = crash_during_selection
        with pytest.raises(_SimulatedCrash):
            supervisor.run_once()
        manager.select_target = original
        record = _run_store(data_dir).latest()
        journal = OrchestrationJournal(data_dir / "orchestration" / "events")
        before = journal.read_all(record.campaign_id)

        _supervisor(data_dir).run_once()
        after = journal.read_all(record.campaign_id)
        # Every event id is unique: nothing was appended twice.
        ids = [e.event_id for e in after]
        assert len(ids) == len(set(ids))
        # The stages that had completed are not run again. The stage that
        # was interrupted IS run again -- that is what a checkpoint is for --
        # and it is recorded as a distinct event, not a duplicate.
        after_stages = [e.activity for e in after
                        if e.event_type == "stage_changed"]
        for stage in ("stage discovery", "stage classification",
                      "stage approval", "stage authorization"):
            assert after_stages.count(stage) == 1, (stage, after_stages)
        assert after_stages.count("stage selection") == 2, after_stages
        # The journal is keyed by campaign id, and the campaign id is only
        # known once the campaign exists, so the campaign stage's own event
        # is structurally unrecordable. The run record does carry it.
        finished = _run_store(data_dir).get(record.run_id)
        assert "campaign" in finished.completed_stages
        # And the run record's completed stages do not repeat.
        stages = finished.completed_stages
        assert len(stages) == len(set(stages)), stages
        assert len(before) < len(after)

    def test_the_budget_is_debited_exactly_once_across_a_recovery(
            self, data_dir: Path):
        """The one debit that matters: a crash after the debit.

        The supervisor holds no live runner, so it never reaches the debit
        -- the budget is debited on the *caller's* path, where a Phase 31
        runner is supplied.  This test therefore drives that path directly,
        with the same arguments the supervisor's recovery uses.
        """
        from agent.orchestrator import Orchestrator
        from agent.run_service import build_manager, build_orchestrator
        from agent.run_lifecycle import RunRecord, RunStore as _Store

        request, campaign_id = self._authorized_start_request(data_dir)
        manager = build_manager(str(data_dir))
        from agent.campaign_authorization_envelope import (
            CampaignAuthorizationEnvelope,
        )
        envelope = CampaignAuthorizationEnvelope.from_dict(request.envelope)

        store = _Store(data_dir / "orchestration" / "runs")
        run_id = "run-recovery-budget"
        store.save(RunRecord(run_id=run_id, status=RunStatus.RUNNING.value,
                              program_id="1001",
                              capability_id=request.capability_id,
                              campaign_id=campaign_id))

        runner = _live_runner("1001", "alpha.example.com")
        original = manager._coordinator.execute_authorized_campaign

        def crash_after_debit(*args, **kwargs):
            outcome = original(*args, **kwargs)
            raise _SimulatedCrash("the process died after the debit")

        manager._coordinator.execute_authorized_campaign = crash_after_debit
        orchestrator = build_orchestrator(manager, data_dir=data_dir,
                                          run_id=run_id)
        with pytest.raises(_SimulatedCrash):
            orchestrator.run_program(
                program_id="1001", campaign_id=campaign_id,
                create=False, envelope=envelope,
                approval_reference="APPROVAL-A", live_runner=runner,
                run_id=run_id)
        manager._coordinator.execute_authorized_campaign = original

        assert _envelope_consumed(manager, campaign_id) == 1
        assert store.get(run_id).status == RunStatus.RUNNING.value

        # The recovery: the same run, from its recorded checkpoint.
        record = store.get(run_id)
        recovered = build_orchestrator(manager, data_dir=data_dir,
                                        run_id=run_id)
        result = recovered.run_program(
            program_id="1001", campaign_id=campaign_id, create=False,
            envelope=envelope, approval_reference="APPROVAL-A",
            live_runner=runner, run_id=run_id,
            completed_stages=record.completed_stages)
        # The budget was neither restored nor consumed a second time.
        assert _envelope_consumed(manager, campaign_id) == 1
        executing = [e for e in manager._ledger(campaign_id).replay()
                     if e.kind == "executing"]
        assert len(executing) == 1, executing
        # And the run says plainly that the repeat was refused.
        assert result.outcome == TerminalOutcome.BLOCKED.value
        assert "one-shot" in result.outcome_reason
        assert result.requests_consumed == 0

    # -- 3. a run waiting for operator input ---------------------------

    def test_3_a_run_waiting_for_operator_input_survives_a_restart(
            self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        assert record.status == RunStatus.AWAITING_INPUT.value
        request = _input_store(data_dir).get(record.pending_input_request_id)

        # A brand-new supervisor: the process restarted while waiting.
        _supervisor(data_dir).run_once()
        still = _run_store(data_dir).get(record.run_id)
        assert still.status == RunStatus.AWAITING_INPUT.value
        assert still.pending_input_request_id == request.request_id
        assert _input_store(data_dir).get(request.request_id).status == \
            InputStatus.PENDING.value
        assert len(_run_store(data_dir).list_all()) == 1

        # The answer still resumes that same run.
        _input_store(data_dir).answer(request.request_id,
                                      "APPROVAL-H1-2026-0001",
                                      run_id=record.run_id)
        _supervisor(data_dir).run_once()
        finished = _run_store(data_dir).get(record.run_id)
        assert finished.status == RunStatus.BLOCKED.value
        assert "missing_authorization" in finished.terminal_reason
        assert len(_run_store(data_dir).list_all()) == 1

    # -- 4. a pending stop request ---------------------------------------

    def test_4_a_pending_stop_request_is_honoured_after_a_restart(
            self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        assert record.status == RunStatus.AWAITING_INPUT.value
        request = _input_store(data_dir).get(record.pending_input_request_id)

        stop_dir = data_dir / "orchestration" / "stop_requests"
        stop_dir.mkdir(parents=True, exist_ok=True)
        (stop_dir / ("%s.json" % record.campaign_id)).write_text(
            json.dumps({"campaign_id": record.campaign_id,
                        "nonce": "stop-1", "requested_at_epoch": 0,
                        "requested_by": "test"}), encoding="utf-8")

        # A brand-new supervisor honours the stop.
        _supervisor(data_dir).run_once()
        stopped = _run_store(data_dir).get(record.run_id)
        assert stopped.status == RunStatus.STOPPED.value
        assert stopped.terminal_outcome == TerminalOutcome.STOPPED.value
        assert _input_store(data_dir).get(request.request_id).status == \
            InputStatus.CANCELLED.value
        assert len(_run_store(data_dir).list_all()) == 1

    # -- 5. a terminal result the GUI has not seen -----------------------

    def test_5_a_terminal_result_is_recovered_by_a_fresh_gui(
            self, data_dir: Path):
        from bugbounty.gui import api as gui_api
        from bugbounty.gui import runtime
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        request = _input_store(data_dir).get(record.pending_input_request_id)
        _input_store(data_dir).answer(request.request_id,
                                      "APPROVAL-H1-2026-0001",
                                      run_id=record.run_id)
        _supervisor(data_dir).run_once()
        finished = _run_store(data_dir).latest()
        assert finished.status == RunStatus.BLOCKED.value

        # A GUI that had never seen the run reads the same terminal state
        # and the same history.
        api = gui_api.GuiApi(runtime.build_backends(data_dir=str(data_dir)))
        _s, view = gui_api.dispatch(api, "GET", "/api/run/current", {}, None)
        assert view["run"]["run_id"] == finished.run_id
        assert view["run_status"] == RunStatus.BLOCKED.value
        assert view["run"]["terminal_outcome"] == TerminalOutcome.BLOCKED.value
        assert view["run"]["campaign_id"] == finished.campaign_id
        _s, events = gui_api.dispatch(
            api, "GET", "/api/orchestration/events",
            {"campaign_id": finished.campaign_id}, None)
        assert events["events"]
        _s, state = gui_api.dispatch(
            api, "GET", "/api/orchestration/state",
            {"campaign_id": finished.campaign_id}, None)
        assert state["event_count"] == len(
            OrchestrationJournal(data_dir / "orchestration" / "events")
            .read_all(finished.campaign_id))


def _envelope_consumed(manager, campaign_id) -> int:
    """The consumed count of the campaign's bound envelope."""
    session = manager._coordinator.resume_campaign(campaign_id)
    return int((session.envelope or {}).get("requests_consumed") or 0)


# ---------------------------------------------------------------------------
# Operator input, recovery and correlation
# ---------------------------------------------------------------------------


class TestOperatorInputAndRecovery:
    """The input-request lifecycle, end to end."""

    def _start_and_pause(self, data_dir: Path, request_id: str = "start-1"):
        write_start_request(data_dir, StartRequest(request_id=request_id))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        assert record.status == RunStatus.AWAITING_INPUT.value
        return record

    def test_two_runs_hold_two_distinct_pending_requests(self, data_dir: Path):
        """Two runs' requests are separate, and each is bound to its run."""
        store = _input_store(data_dir)
        first = store.create(run_id="run-a", component="guardian",
                             stage="approval", question="first?",
                             reason="because", campaign_id="camp-a")
        second = store.create(run_id="run-b", component="guardian",
                              stage="approval", question="second?",
                              reason="because", campaign_id="camp-b")
        assert first.request_id != second.request_id
        pending = {r.request_id: r for r in store.list_pending()}
        assert set(pending) == {first.request_id, second.request_id}
        assert pending[first.request_id].run_id == "run-a"
        assert pending[second.request_id].run_id == "run-b"

        # Answering one leaves the other pending and untouched.
        store.answer(second.request_id, "APPROVAL-H1-2026-0002", run_id="run-b")
        assert store.get(first.request_id).status == InputStatus.PENDING.value
        assert store.get(second.request_id).status == InputStatus.ANSWERED.value
        assert store.answered_for("run-a") is None
        assert store.answered_for("run-b").request_id == second.request_id

    def test_an_answer_reaches_the_requester_it_belongs_to(
            self, data_dir: Path):
        """The answer is applied to the campaign that asked, not another."""
        record = self._start_and_pause(data_dir)
        request = _input_store(data_dir).get(record.pending_input_request_id)
        assert request.component == "guardian"
        assert request.stage == "approval"
        _input_store(data_dir).answer(request.request_id,
                                      "APPROVAL-H1-2026-0001",
                                      run_id=record.run_id)
        _supervisor(data_dir).run_once()
        finished = _run_store(data_dir).latest()
        # The approval the operator gave is now bound to this campaign, and
        # the run moved past the approval stage.
        assert finished.campaign_id == record.campaign_id
        assert "approval" in finished.completed_stages
        assert finished.status == RunStatus.BLOCKED.value

    def test_a_duplicate_answer_is_idempotent(self, data_dir: Path):
        record = self._start_and_pause(data_dir)
        request = _input_store(data_dir).get(record.pending_input_request_id)
        store = _input_store(data_dir)
        first = store.answer(request.request_id, "APPROVAL-H1-2026-0001",
                             run_id=record.run_id)
        assert first.accepted is True
        second = store.answer(request.request_id, "APPROVAL-H1-2026-9999",
                              run_id=record.run_id)
        assert second.accepted is True
        assert second.value == "APPROVAL-H1-2026-0001", \
            "a second answer must not overwrite the first"
        assert store.get(request.request_id).response == "APPROVAL-H1-2026-0001"

    def test_a_duplicate_start_click_does_not_create_a_second_run(
            self, data_dir: Path):
        from bugbounty.gui import api as gui_api
        from bugbounty.gui import runtime
        api = gui_api.GuiApi(runtime.build_backends(data_dir=str(data_dir)))
        _s, first = gui_api.dispatch(api, "POST", "/api/run/start", {},
                                    {"request_id": "click-1"})
        assert first["requested"] is True
        _supervisor(data_dir).run_once()
        assert len(_run_store(data_dir).list_all()) == 1

        # A second click while the first run is in flight is refused, and
        # says which run is in flight.
        status, refused = gui_api.dispatch(api, "POST", "/api/run/start", {},
                                           {"request_id": "click-2"})
        assert status == 409
        assert refused["reason_code"] == "RUN_ALREADY_IN_FLIGHT"
        assert "in flight" in refused["detail"]
        _supervisor(data_dir).run_once()
        assert len(_run_store(data_dir).list_all()) == 1

    def test_a_restart_while_waiting_keeps_the_same_run_and_question(
            self, data_dir: Path):
        record = self._start_and_pause(data_dir)
        request = _input_store(data_dir).get(record.pending_input_request_id)

        # A brand-new supervisor and a brand-new store: the process was
        # restarted while the run was waiting.
        supervisor = _supervisor(data_dir)
        supervisor.run_once()
        store = _run_store(data_dir)
        after = store.get(record.run_id)
        assert after is not None
        assert after.status == RunStatus.AWAITING_INPUT.value
        assert after.pending_input_request_id == request.request_id
        assert _input_store(data_dir).get(request.request_id).status == \
            InputStatus.PENDING.value
        assert len(store.list_all()) == 1

    def test_cancelling_while_waiting_ends_the_run(self, data_dir: Path):
        """A stop request closes a parked run and cancels its question."""
        record = self._start_and_pause(data_dir)
        request = _input_store(data_dir).get(record.pending_input_request_id)
        stop_dir = data_dir / "orchestration" / "stop_requests"
        stop_dir.mkdir(parents=True, exist_ok=True)
        (stop_dir / ("%s.json" % record.campaign_id)).write_text(
            json.dumps({"campaign_id": record.campaign_id,
                        "nonce": "stop-1", "requested_at_epoch": 0,
                        "requested_by": "test"}), encoding="utf-8")
        _supervisor(data_dir).run_once()
        finished = _run_store(data_dir).get(record.run_id)
        assert finished.status == RunStatus.STOPPED.value
        assert finished.terminal_outcome == TerminalOutcome.STOPPED.value
        # The question was cancelled, not left pending forever.
        assert _input_store(data_dir).get(request.request_id).status == \
            InputStatus.CANCELLED.value

    def test_resume_does_not_duplicate_stages_or_journal_events(
            self, data_dir: Path):
        """The resume continues the run; it does not replay it."""
        record = self._start_and_pause(data_dir)
        request = _input_store(data_dir).get(record.pending_input_request_id)
        journal = OrchestrationJournal(data_dir / "orchestration" / "events")
        before = journal.read_all(record.campaign_id)
        before_stages = [e.activity for e in before
                         if e.event_type == "stage_changed"]

        _input_store(data_dir).answer(request.request_id,
                                      "APPROVAL-H1-2026-0001",
                                      run_id=record.run_id)
        _supervisor(data_dir).run_once()

        after = journal.read_all(record.campaign_id)
        after_stages = [e.activity for e in after
                        if e.event_type == "stage_changed"]
        # The stages that were already done are not run a second time.
        for stage in ("stage discovery", "stage classification"):
            assert after_stages.count(stage) == 1, stage
        assert before_stages == after_stages[:len(before_stages)]
        # Every event id is unique: nothing was appended twice.
        ids = [e.event_id for e in after]
        assert len(ids) == len(set(ids))
        finished = _run_store(data_dir).latest()
        stages = finished.completed_stages
        assert len(stages) == len(set(stages)), stages

    def test_asking_a_question_never_grants_authorization(
            self, data_dir: Path):
        """The answer is information; the gates still refuse."""
        record = self._start_and_pause(data_dir)
        request = _input_store(data_dir).get(record.pending_input_request_id)
        _input_store(data_dir).answer(request.request_id,
                                      "APPROVAL-H1-2026-0001",
                                      run_id=record.run_id)
        _supervisor(data_dir).run_once()
        finished = _run_store(data_dir).latest()
        assert finished.status == RunStatus.BLOCKED.value
        assert "missing_authorization" in finished.terminal_reason
        assert finished.requests_consumed == 0
        # No envelope was ever bound to the campaign.
        from agent.run_service import build_manager
        manager = build_manager(str(data_dir))
        session = manager._coordinator.resume_campaign(finished.campaign_id)
        assert not session.envelope

    def test_a_sensitive_answer_is_not_persisted_anywhere(self, data_dir: Path):
        """A credential-shaped answer is refused and leaves no trace."""
        record = self._start_and_pause(data_dir)
        request = _input_store(data_dir).get(record.pending_input_request_id)
        secret = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        outcome = _input_store(data_dir).answer(request.request_id, secret,
                                                run_id=record.run_id)
        assert outcome.accepted is False
        assert "secret" in outcome.error.lower()
        stored = _input_store(data_dir).get(request.request_id)
        assert stored.response == ""
        assert secret not in stored.last_error
        # Nothing anywhere under the data tree holds it.
        blob = "".join(p.read_text(encoding="utf-8", errors="ignore")
                       for p in (data_dir / "orchestration").rglob("*")
                       if p.is_file())
        assert secret not in blob

    def test_a_normal_answer_is_not_written_to_the_journal_or_run_record(
            self, data_dir: Path):
        """The answer lives in the input store, not in the event journal."""
        record = self._start_and_pause(data_dir)
        request = _input_store(data_dir).get(record.pending_input_request_id)
        _input_store(data_dir).answer(request.request_id,
                                      "APPROVAL-H1-2026-0001",
                                      run_id=record.run_id)
        _supervisor(data_dir).run_once()
        journal = OrchestrationJournal(data_dir / "orchestration" / "events")
        blob = "".join(e.to_dict().__repr__() for e in
                       journal.read_all(record.campaign_id))
        assert "APPROVAL-H1-2026-0001" not in blob
        run_blob = json.dumps(_run_store(data_dir).get(record.run_id).to_dict())
        assert "APPROVAL-H1-2026-0001" not in run_blob


# ---------------------------------------------------------------------------
# Contract and security
# ---------------------------------------------------------------------------


class TestContractAndSecurity:
    """The GUI's boundaries, and where the privileged work really is."""

    def test_the_gui_package_cannot_import_the_orchestrator(self):
        """The orchestrator reaches the campaign manager; the GUI must not
        reach it, or the browser surface would become a second engine."""
        import ast
        from pathlib import Path as _Path
        gui_root = _Path(__file__).resolve().parent.parent / "bugbounty" / "gui"
        offenders = []
        for path in sorted(gui_root.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module]
                for name in names:
                    if name.startswith("agent.orchestrator") \
                            or name == "agent.orchestrator":
                        offenders.append("%s imports %s"
                                         % (path.name, name))
        assert not offenders, offenders

    def test_the_gui_never_imports_the_privileged_daemons(self):
        """The Hermes bridge daemon and the run supervisor daemon are
        privileged; the GUI speaks to them over files, never by import."""
        import ast
        from pathlib import Path as _Path
        gui_root = _Path(__file__).resolve().parent.parent / "bugbounty" / "gui"
        forbidden = ("bugbounty.hermes_bridge.daemon",
                     "bugbounty.run_supervisor.daemon")
        offenders = []
        for path in sorted(gui_root.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module]
                for name in names:
                    if name in forbidden:
                        offenders.append("%s imports %s"
                                         % (path.name, name))
        assert not offenders, offenders

    def test_the_supervisor_state_module_is_pure_stdlib(self):
        """The one supervisor module the GUI imports carries no capability."""
        import importlib
        from bugbounty.run_supervisor import state as supervisor_state
        importlib.reload(supervisor_state)
        for forbidden in ("subprocess", "socket", "urllib.request",
                          "http.client", "requests"):
            assert not hasattr(supervisor_state, forbidden), forbidden

    def test_the_gui_start_route_does_not_run_the_orchestrator(self,
                                                                data_dir: Path):
        """The route records a request; the supervisor does the work."""
        from bugbounty.gui import api as gui_api
        from bugbounty.gui import runtime
        api = gui_api.GuiApi(runtime.build_backends(data_dir=str(data_dir)))
        _s, payload = gui_api.dispatch(api, "POST", "/api/run/start", {},
                                       {"request_id": "start-1"})
        assert payload["requested"] is True
        # No run exists yet: the GUI recorded a request and stopped there.
        assert _run_store(data_dir).list_all() == ()
        # The request is on disk for the supervisor to take.
        from bugbounty.run_supervisor.state import list_start_requests
        assert len(list_start_requests(data_dir)) == 1
        # And the work really happens when the supervisor runs.
        _supervisor(data_dir).run_once()
        assert len(_run_store(data_dir).list_all()) == 1

    def test_the_journal_carries_no_envelope_contents(self, data_dir: Path):
        """The journal may carry a reference; it may not carry the
        authorization's contents."""
        from agent.run_service import build_manager
        from agent.orchestrator import Orchestrator
        manager = build_manager(str(data_dir))
        record = manager.create_campaign(
            program_id="1001",
            capability_id="controlled_duplicate_parameter_observation")
        manager.discover_targets(record.campaign_id)
        manager.rank_targets(record.campaign_id)
        manager.record_approval_reference(record.campaign_id,
                                          "APPROVAL-AUTH-FIXTURE")
        envelope = _issue_envelope(
            manager, record.campaign_id, program_id="1001",
            target="https://alpha.example.com/")
        manager.receive_envelope(record.campaign_id, envelope,
                                approval_reference="APPROVAL-AUTH-FIXTURE")
        orchestrator = Orchestrator(campaign_manager=manager)
        orchestrator.run_program(
            program_id="1001", campaign_id=record.campaign_id, create=False,
            envelope=envelope, approval_reference="APPROVAL-AUTH-FIXTURE",
            live_runner=_live_runner("1001", "alpha.example.com"))
        journal = OrchestrationJournal(data_dir / "orchestration" / "events")
        blob = "".join(repr(e.to_dict()) for e in
                       journal.read_all(record.campaign_id))
        # The envelope's identity may be referenced; its contents may not.
        # (The *selected* target is a campaign fact -- the campaign's own
        # ledger records it too -- and is not envelope material.)
        assert "authorized_targets" not in blob
        assert "authorization_provenance" not in blob
        assert "approval_binding" not in blob

    def test_a_cross_site_start_request_is_refused(self, data_dir: Path):
        """The new routes sit behind the same cross-site protection as
        every other state-changing route."""
        from bugbounty.gui.server import _GuiRequestHandler
        handler = _GuiRequestHandler.__new__(_GuiRequestHandler)
        handler.headers = {"Sec-Fetch-Site": "cross-site"}
        assert handler._cross_site_reason() is not None
        handler.headers = {"Origin": "https://evil.example"}
        assert handler._cross_site_reason() is not None
        handler.headers = {"Sec-Fetch-Site": "same-origin"}
        assert handler._cross_site_reason() is None

    def test_the_input_route_propagates_a_refusal_truthfully(
            self, data_dir: Path):
        from bugbounty.gui import api as gui_api
        from bugbounty.gui import runtime
        api = gui_api.GuiApi(runtime.build_backends(data_dir=str(data_dir)))
        status, payload = gui_api.dispatch(
            api, "POST", "/api/run/input", {},
            {"request_id": "ireq-does-not-exist", "run_id": "run-nope",
             "value": "APPROVAL-H1-2026-0001"})
        assert status == 403
        assert payload["status"] == "REFUSED"
        assert payload["reason_code"]
        assert payload["detail"]
        assert payload["classification"] == gui_api.OPERATOR_SESSION_CONTROL
        # A refusal creates nothing and asks nothing of any target.
        assert "authority_created_by_this_view" not in payload

    def test_the_supervisor_stops_when_its_launcher_is_gone(
            self, data_dir: Path):
        """A daemon must not outlive the process that launched it.

        The GUI spawns the supervisor as a child. On Windows, terminating
        the GUI does not terminate its children, so a supervisor without this
        check would keep polling and writing heartbeats for a GUI that no
        longer exists -- and a leaked one slows the whole machine down.
        """
        import subprocess
        import textwrap
        from bugbounty.run_supervisor.state import read_supervisor_status
        launcher = textwrap.dedent(
            """
            import subprocess, sys
            subprocess.Popen(
                [sys.executable, "-m", "bugbounty.run_supervisor.daemon",
                 "--data-dir", sys.argv[1], "--exit-with-parent"])
            sys.exit(0)
            """)
        script = data_dir.parent / "launcher.py"
        script.write_text(launcher, encoding="utf-8")
        env = dict(os.environ)
        env["PYTHONPATH"] = (str(Path(__file__).resolve().parent.parent)
                              + os.pathsep + env.get("PYTHONPATH", ""))
        subprocess.run([sys.executable, str(script), str(data_dir)],
                       env=env, capture_output=True, timeout=60)
        # The launcher is gone; the supervisor must notice and stop.
        deadline = time.time() + 40
        while time.time() < deadline:
            if read_supervisor_status(data_dir).get("stale", True):
                return  # the heartbeat stopped: the supervisor exited
            time.sleep(0.5)
        raise AssertionError(
            "the supervisor outlived the process that launched it")

    def test_the_run_control_routes_are_the_only_new_mutation_surface(self):
        from bugbounty.gui import api as gui_api
        mutating = {(m, p) for m, p, _, c in gui_api.ROUTE_TABLE
                    if m != "GET" or c != gui_api.READ_ONLY}
        assert mutating <= {
            ("POST", "/api/actions"),
            ("POST", "/api/hermes/start"),
            ("POST", "/api/hermes/input"),
            ("POST", "/api/hermes/stop"),
            ("POST", "/api/orchestration/stop"),
            ("POST", "/api/run/start"),
            ("POST", "/api/run/input"),
        }, mutating


# ---------------------------------------------------------------------------
# The authorized offline fixture
# ---------------------------------------------------------------------------


def _issue_envelope(manager, campaign_id, *, program_id: str, target: str,
                    approval_binding: str = "APPROVAL-AUTH-FIXTURE"):
    """Issue a real envelope through the project's own issuance path.

    This is the same mechanism the existing campaign tests use: the
    project's `envelope_issuance_authority` and
    `issue_campaign_authorization_envelope`, with test-scoped values.  It is
    not a real-world authorization -- it names a fixture program, a fixture
    campaign and a fixture host, and it is bound to a campaign that never
    contacts anything.
    """
    from agent.campaign_authorization_envelope import (
        envelope_issuance_authority, issue_campaign_authorization_envelope,
    )
    scope_fp = manager.inspect_campaign(campaign_id)["record"]["scope_fingerprint"]
    authority = envelope_issuance_authority(
        authorization_reference="USER-TEST-AUTH-001",
        approval_binding=approval_binding, issued_by="operator")
    return issue_campaign_authorization_envelope(
        authority=authority, program_id=program_id,
        scope_fingerprint=scope_fp, snapshot_id="",
        authorized_targets=(target,),
        allowed_capabilities=("controlled_duplicate_parameter_observation",),
        max_total_requests=2, per_operation_max_requests=1,
        expiration_epoch=int(time.time()) + 3600,
        issued_epoch=int(time.time()),
        safety_policy=("no_scope_expansion",))


def _live_runner(program_id: str, hostname: str):
    """A genuine Phase 31 runner whose ``run()`` can never reach the network.

    The instance attribute shadows the class method, so gate 15 still sees
    the exact authorized execution surface while no request is ever issued.
    This is the mechanism the existing campaign tests use.
    """
    from agent.live_authorization import (
        CredentialPolicy, LiveAuthorization, RedirectPolicy,
    )
    from agent.live_validation import LiveValidationRunner
    auth = LiveAuthorization(
        auth_id="lauth-fixture-0000000000000001",
        program_id=program_id,
        test_case_id="tc-fixture-duplicate-parameter",
        capability="controlled_duplicate_parameter_observation",
        hostname=hostname,
        scheme="https",
        ports=frozenset({443}),
        allowed_paths=("/",),
        permitted_methods=frozenset({"GET"}),
        max_requests=1,
        redirect_policy=RedirectPolicy.REFUSE,
        credential_policy=CredentialPolicy.NONE,
        human_approval_recorded=True,
        authorization_reference="USER-TEST-AUTH-001",
        expiration_epoch=int(time.time()) + 3600,
        credential_reference=None)
    runner = LiveValidationRunner(auth)
    calls = []

    def stub(*args, **kwargs):
        calls.append((args, kwargs))
        return ("completed", None, None)

    runner.run = stub
    runner._calls = calls
    return runner


class TestAuthorizedOfflineFixture:
    """The real ExploitBot logic, exercised under a real authorization.

    The fixture is offline in the strict sense: every gate is evaluated, the
    envelope boundary is advanced and the budget is debited, and **no
    request is issued** -- the campaign manager never calls the runner.  The
    outcome is therefore "authorized, nothing executed", never a finding.
    """

    def _authorized_run(self, data_dir: Path):
        from agent.run_service import build_manager, build_orchestrator
        from agent.orchestrator import Orchestrator

        manager = build_manager(str(data_dir))
        record = manager.create_campaign(
            program_id="1001",
            capability_id="controlled_duplicate_parameter_observation")
        manager.discover_targets(record.campaign_id)
        manager.rank_targets(record.campaign_id)
        manager.record_approval_reference(record.campaign_id,
                                          "APPROVAL-AUTH-FIXTURE")
        envelope = _issue_envelope(
            manager, record.campaign_id, program_id="1001",
            target="https://alpha.example.com/")
        manager.receive_envelope(record.campaign_id, envelope,
                                approval_reference="APPROVAL-AUTH-FIXTURE")
        runner = _live_runner("1001", "alpha.example.com")
        orchestrator = Orchestrator(campaign_manager=manager)
        result = orchestrator.run_program(
            program_id="1001",
            campaign_id=record.campaign_id,
            create=False,
            envelope=envelope,
            approval_reference="APPROVAL-AUTH-FIXTURE",
            live_runner=runner)
        return manager, record, orchestrator, result, runner

    def test_the_exploit_bot_runs_its_real_stage_and_the_gates_pass(
            self, data_dir: Path):
        manager, record, orchestrator, result, runner = \
            self._authorized_run(data_dir)

        # Every gate passed: the run was genuinely authorized.
        assert result.gates_passed == 16, result.gates_passed
        assert result.gates_failed == 0, result.gates_failed
        assert result.requests_consumed == 1

        # ... and no request was issued, because the campaign manager never
        # calls the runner.  The runner's own stub was never reached.
        assert runner._calls == []
        assert _NETWORK_CALLS == []

    def test_the_exploit_bot_produced_a_real_plan_and_validation(
            self, data_dir: Path):
        from agent.exploit_bot import ExploitBot
        manager, record, orchestrator, result, runner = \
            self._authorized_run(data_dir)

        bot = ExploitBot(manager)
        plan = bot.generate_test_plan(record.campaign_id)
        assert plan.candidates, "the authorized selection must yield a candidate"
        candidate = plan.candidates[0]
        assert candidate.target_url == "https://alpha.example.com/"
        assert candidate.method == "GET"
        # The envelope really covers it, so the bot's own check accepts it.
        accepted, reason = bot.validate_candidate(record.campaign_id, candidate)
        assert accepted is True, reason

    def test_the_exploit_bot_state_says_its_stage_ran(self, data_dir: Path):
        _m, record, orchestrator, result, _r = self._authorized_run(data_dir)
        journal = OrchestrationJournal(data_dir / "orchestration" / "events")
        latest = journal.latest_state(record.campaign_id)
        assert latest["exploit"]["state"] == BotState.COMPLETED.value
        invoked = journal.invoked_bots(record.campaign_id)
        assert "exploit" in invoked
        assert set(invoked) == set(BOT_IDS), invoked

    def test_the_outcome_is_authorized_and_not_a_finding(self, data_dir: Path):
        _m, _record, _orchestrator, result, _r = self._authorized_run(data_dir)
        assert result.outcome == TerminalOutcome.AUTHORIZED_NOT_EXECUTED
        assert result.outcome not in (
            TerminalOutcome.CONFIRMED_HIGH_CRITICAL,
            TerminalOutcome.OTHER_CONFIRMED_FINDING,
            TerminalOutcome.CANDIDATE_REQUIRES_VALIDATION)
        assert result.evidence_count == 0

    def test_no_bot_state_can_create_or_promote_a_finding(
            self, data_dir: Path):
        """A finished bot is not a finding, and cannot become one."""
        _m, record, orchestrator, result, _r = self._authorized_run(data_dir)
        journal = OrchestrationJournal(data_dir / "orchestration" / "events")
        latest = journal.latest_state(record.campaign_id)
        assert latest["exploit"]["state"] == BotState.COMPLETED.value
        # A completed bot carries no evidence reference and no outcome.
        assert latest["exploit"]["evidence_refs"] == []
        assert journal.terminal_outcome(record.campaign_id) == \
            TerminalOutcome.AUTHORIZED_NOT_EXECUTED.value
        assert result.evidence_count == 0

    def test_no_bot_is_left_looking_as_though_it_were_still_running(
            self, data_dir: Path):
        """The run ended; every bot says so."""
        _m, record, _orchestrator, _result, _r = self._authorized_run(data_dir)
        journal = OrchestrationJournal(data_dir / "orchestration" / "events")
        latest = journal.latest_state(record.campaign_id)
        for bot, entry in latest.items():
            assert entry["state"] != BotState.RUNNING.value, bot
        assert latest["guardian"]["state"] == BotState.COMPLETED.value


class TestUnauthorizedRunNeverExecutes:
    """The unauthorized case: no execution, and a truthful bot state."""

    def test_the_exploit_bot_stage_is_reported_as_not_reached(
            self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        request = _input_store(data_dir).get(record.pending_input_request_id)
        _input_store(data_dir).answer(request.request_id,
                                      "APPROVAL-H1-2026-0001",
                                      run_id=record.run_id)
        _supervisor(data_dir).run_once()
        finished = _run_store(data_dir).latest()
        assert finished.status == RunStatus.BLOCKED.value

        journal = OrchestrationJournal(data_dir / "orchestration" / "events")
        latest = journal.latest_state(finished.campaign_id)
        # The ExploitBot's stage sits behind the authorization gate, so the
        # run stopped before it was reached.  The journal must say exactly
        # that, and must not imply the bot did any work.
        assert latest["exploit"]["state"] == BotState.QUEUED.value
        assert latest["exploit"]["activity"] == "stage not reached"
        assert "missing_authorization" in latest["exploit"]["blocker"]
        assert "exploit" not in journal.invoked_bots(finished.campaign_id)
        # The bots that DID run are recorded as having run.
        invoked = journal.invoked_bots(finished.campaign_id)
        assert "recon" in invoked and "solver" in invoked \
            and "guardian" in invoked
        assert latest["recon"]["state"] == BotState.COMPLETED.value
        assert latest["guardian"]["state"] == BotState.BLOCKED.value
        # The Guardian that refused keeps its refusal: it is not closed out
        # as though it had succeeded.
        assert "missing_authorization" in latest["guardian"]["blocker"]
        for bot, entry in latest.items():
            assert entry["state"] != BotState.RUNNING.value, bot

    def test_the_gui_reports_the_stage_as_not_invoked(self, data_dir: Path):
        from bugbounty.gui import api as gui_api
        from bugbounty.gui import runtime
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        request = _input_store(data_dir).get(record.pending_input_request_id)
        _input_store(data_dir).answer(request.request_id,
                                      "APPROVAL-H1-2026-0001",
                                      run_id=record.run_id)
        _supervisor(data_dir).run_once()
        api = gui_api.GuiApi(runtime.build_backends(data_dir=str(data_dir)))
        _s, view = gui_api.dispatch(api, "GET", "/api/run/current", {}, None)
        bots = view["bots"]
        assert bots["exploit"]["stage_invoked"] is False
        assert bots["exploit"]["state"] == BotState.QUEUED.value
        assert bots["recon"]["stage_invoked"] is True
        assert bots["solver"]["stage_invoked"] is True
        assert bots["guardian"]["stage_invoked"] is True

    def test_no_execution_and_no_request_was_ever_made(self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        request = _input_store(data_dir).get(record.pending_input_request_id)
        _input_store(data_dir).answer(request.request_id,
                                      "APPROVAL-H1-2026-0001",
                                      run_id=record.run_id)
        _supervisor(data_dir).run_once()
        finished = _run_store(data_dir).latest()
        assert finished.requests_consumed == 0
        assert finished.evidence_refs == ()
        assert _NETWORK_CALLS == []


# ---------------------------------------------------------------------------
# Evidence, outcome and authorization integrity
# ---------------------------------------------------------------------------


class TestOutcomeAndAuthorizationIntegrity:
    """Nothing but the gates may produce an authorization or a finding."""

    def _blocked_run(self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        request = _input_store(data_dir).get(record.pending_input_request_id)
        _input_store(data_dir).answer(request.request_id,
                                      "APPROVAL-H1-2026-0001",
                                      run_id=record.run_id)
        _supervisor(data_dir).run_once()
        return _run_store(data_dir).latest()

    def _paused_run(self, data_dir: Path):
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        assert record.status == RunStatus.AWAITING_INPUT.value
        return record

    def _authorized_fixture(self, data_dir: Path):
        from agent.orchestrator import Orchestrator
        from agent.run_service import build_manager
        manager = build_manager(str(data_dir))
        record = manager.create_campaign(
            program_id="1001",
            capability_id="controlled_duplicate_parameter_observation")
        manager.discover_targets(record.campaign_id)
        manager.rank_targets(record.campaign_id)
        manager.record_approval_reference(record.campaign_id,
                                          "APPROVAL-AUTH-FIXTURE")
        envelope = _issue_envelope(
            manager, record.campaign_id, program_id="1001",
            target="https://alpha.example.com/")
        manager.receive_envelope(record.campaign_id, envelope,
                                approval_reference="APPROVAL-AUTH-FIXTURE")
        runner = _live_runner("1001", "alpha.example.com")
        orchestrator = Orchestrator(campaign_manager=manager)
        result = orchestrator.run_program(
            program_id="1001", campaign_id=record.campaign_id, create=False,
            envelope=envelope, approval_reference="APPROVAL-AUTH-FIXTURE",
            live_runner=runner)
        return manager, record, orchestrator, result, runner, envelope

    # -- the outcome is the gates' outcome --------------------------------

    def test_a_blocked_run_is_never_presented_as_successful(
            self, data_dir: Path):
        finished = self._blocked_run(data_dir)
        assert finished.status == RunStatus.BLOCKED.value
        assert finished.terminal_outcome == TerminalOutcome.BLOCKED.value
        assert "missing_authorization" in finished.terminal_reason
        assert finished.evidence_refs == ()
        assert finished.requests_consumed == 0
        journal = OrchestrationJournal(data_dir / "orchestration" / "events")
        outcome = journal.terminal_outcome(finished.campaign_id)
        assert outcome == TerminalOutcome.BLOCKED.value
        assert outcome not in (TerminalOutcome.CONFIRMED_HIGH_CRITICAL.value,
                               TerminalOutcome.OTHER_CONFIRMED_FINDING.value,
                               TerminalOutcome.CANDIDATE_REQUIRES_VALIDATION.value)

    def test_a_stopped_run_is_never_presented_as_successful(
            self, data_dir: Path):
        record = self._paused_run(data_dir)
        stop_dir = data_dir / "orchestration" / "stop_requests"
        stop_dir.mkdir(parents=True, exist_ok=True)
        (stop_dir / ("%s.json" % record.campaign_id)).write_text(
            json.dumps({"campaign_id": record.campaign_id,
                        "nonce": "stop-1", "requested_at_epoch": 0,
                        "requested_by": "test"}), encoding="utf-8")
        _supervisor(data_dir).run_once()
        stopped = _run_store(data_dir).get(record.run_id)
        assert stopped.status == RunStatus.STOPPED.value
        assert stopped.terminal_outcome == TerminalOutcome.STOPPED.value
        assert stopped.evidence_refs == ()
        # The journal carries the same terminal outcome the run record does.
        journal = OrchestrationJournal(data_dir / "orchestration" / "events")
        assert journal.terminal_outcome(record.campaign_id) == \
            TerminalOutcome.STOPPED.value
        latest = journal.latest_state(record.campaign_id)
        assert latest["guardian"]["state"] == BotState.CANCELLED.value

    def test_the_guardians_state_agrees_with_the_terminal_outcome(
            self, data_dir: Path):
        finished = self._blocked_run(data_dir)
        journal = OrchestrationJournal(data_dir / "orchestration" / "events")
        latest = journal.latest_state(finished.campaign_id)
        # A run blocked by the authorization gate leaves the Guardian
        # blocked, with the reason that blocked it.
        assert latest["guardian"]["state"] == BotState.BLOCKED.value
        assert "missing_authorization" in latest["guardian"]["blocker"]
        assert finished.terminal_outcome == TerminalOutcome.BLOCKED.value

    def test_a_stage_is_invoked_only_when_the_journal_proves_it(
            self, data_dir: Path):
        """The journal is the authority on whether a stage ran."""
        finished = self._blocked_run(data_dir)
        journal = OrchestrationJournal(data_dir / "orchestration" / "events")
        invoked = journal.invoked_bots(finished.campaign_id)
        latest = journal.latest_state(finished.campaign_id)
        for bot in BOT_IDS:
            expected = latest[bot]["state"] not in (BotState.IDLE.value,
                                                    BotState.QUEUED.value)
            assert (bot in invoked) is expected, bot
        assert "exploit" not in invoked

    def test_zero_evidence_cannot_produce_a_finding(self, data_dir: Path):
        """An authorized run with no observation is not a finding."""
        manager, record, _orchestrator, result, _runner, _env = \
            self._authorized_fixture(data_dir)
        assert result.evidence_count == 0
        assert result.outcome == TerminalOutcome.AUTHORIZED_NOT_EXECUTED.value
        assert result.outcome not in (
            TerminalOutcome.CONFIRMED_HIGH_CRITICAL.value,
            TerminalOutcome.OTHER_CONFIRMED_FINDING.value,
            TerminalOutcome.CANDIDATE_REQUIRES_VALIDATION.value)
        journal = OrchestrationJournal(data_dir / "orchestration" / "events")
        latest = journal.latest_state(record.campaign_id)
        # A completed bot carries no evidence reference.
        assert latest["exploit"]["evidence_refs"] == []
        session = manager._coordinator.resume_campaign(record.campaign_id)
        assert session.evidence == ()

    # -- nothing but the envelope grants authorization --------------------

    def test_a_candidate_score_cannot_grant_authorization(self,
                                                           data_dir: Path):
        from agent.run_service import select_run_candidate
        report = select_run_candidate(data_dir)
        assert report["selected"]["live_execution_ready"] is False
        # And a run started on the best candidate still blocks.
        finished = self._blocked_run(data_dir)
        assert "missing_authorization" in finished.terminal_reason

    def test_an_operator_answer_cannot_grant_authorization(
            self, data_dir: Path):
        from agent.run_service import build_manager
        finished = self._blocked_run(data_dir)
        assert "missing_authorization" in finished.terminal_reason
        manager = build_manager(str(data_dir))
        session = manager._coordinator.resume_campaign(finished.campaign_id)
        assert not session.envelope, \
            "an operator answer must not have bound an envelope"

    def test_a_gui_action_cannot_grant_authorization(self, data_dir: Path):
        """The GUI's own actions cannot produce an envelope."""
        from agent.run_service import build_manager
        from bugbounty.gui import api as gui_api
        from bugbounty.gui import runtime
        api = gui_api.GuiApi(runtime.build_backends(data_dir=str(data_dir)))
        finished = self._blocked_run(data_dir)
        # A receive_envelope action with a made-up envelope is refused by the
        # envelope's own parser.
        status, payload = gui_api.dispatch(
            api, "POST", "/api/actions", {},
            {"action": "receive_envelope", "campaign_id": finished.campaign_id,
             "envelope": {"envelope_id": "made-up"}})
        assert status == 403
        assert payload["reason_code"] == "NOT_AN_ENVELOPE"
        manager = build_manager(str(data_dir))
        session = manager._coordinator.resume_campaign(finished.campaign_id)
        assert not session.envelope

    def test_a_duplicate_start_or_answer_does_not_debit_the_budget(
            self, data_dir: Path):
        """Duplicate operator actions never consume budget."""
        manager, record, _orchestrator, result, _runner, _env = \
            self._authorized_fixture(data_dir)
        assert _envelope_consumed(manager, record.campaign_id) == 1
        # A duplicate answer changes nothing.
        for request in _input_store(data_dir).list_all():
            _input_store(data_dir).answer(request.request_id,
                                          "APPROVAL-H1-2026-0001")
        # A duplicate start changes nothing either.
        write_start_request(data_dir, StartRequest(request_id="start-dup"))
        _supervisor(data_dir).run_once()
        assert _envelope_consumed(manager, record.campaign_id) == 1
        executing = [e for e in manager._ledger(record.campaign_id).replay()
                     if e.kind == "executing"]
        assert len(executing) == 1, executing

    def test_re_presenting_an_envelope_never_restores_the_budget(
            self, data_dir: Path):
        """The envelope's consumed count is monotonic."""
        manager, record, _orchestrator, _result, _runner, original =             self._authorized_fixture(data_dir)
        assert _envelope_consumed(manager, record.campaign_id) == 1
        # Re-present the envelope exactly as it was issued -- before the
        # debit -- which is what a recovery that re-presents it does.
        assert original.requests_consumed == 0
        manager.receive_envelope(record.campaign_id, original,
                                approval_reference="APPROVAL-AUTH-FIXTURE")
        assert _envelope_consumed(manager, record.campaign_id) == 1,             "re-presenting an envelope must not refund the budget"


# ---------------------------------------------------------------------------
# The Phase-31 execution boundary
# ---------------------------------------------------------------------------


class TestPhase31ExecutionBoundary:
    """Where the supervisor's run stops, and how the live path is entered.

    The supervisor is the *planning, approval and authorization* half of
    Route B: it selects a candidate, records the approval, receives the
    envelope and selects the target.  It holds no operator-issued
    ``LiveAuthorization`` and constructs no canonical chain, so gate 15 --
    the gate that requires the real Phase 31 execution surface -- refuses,
    and the envelope's budget is not spent.

    The live half of Route B is the caller's: the operator's own process
    constructs ``MissionState`` + ``ControlledResearchRequest`` +
    ``ControlledEvidenceExecutor`` + ``LiveValidationRunner`` and runs it,
    so that the post-execution admission happens in the same process as the
    request.  These tests prove both halves and the handoff between them.
    """

    def _supervised_run(self, data_dir: Path):
        """A supervisor-driven run with an envelope and an approval.

        The run reaches the execution stage and stops there, because the
        supervisor has no execution surface to present.
        """
        from agent.campaign_authorization_envelope import (
            envelope_issuance_authority, issue_campaign_authorization_envelope,
        )
        from agent.run_service import build_manager
        manager = build_manager(str(data_dir))
        record = manager.create_campaign(
            program_id="1001",
            capability_id="controlled_duplicate_parameter_observation")
        manager.discover_targets(record.campaign_id)
        scope_fp = manager.inspect_campaign(record.campaign_id)["record"][
            "scope_fingerprint"]
        authority = envelope_issuance_authority(
            authorization_reference="USER-TEST-AUTH-001",
            approval_binding="APPROVAL-BOUNDARY", issued_by="operator")
        envelope = issue_campaign_authorization_envelope(
            authority=authority, program_id="1001",
            scope_fingerprint=scope_fp, snapshot_id="",
            authorized_targets=("https://alpha.example.com/",),
            allowed_capabilities=("controlled_duplicate_parameter_observation",),
            max_total_requests=2, per_operation_max_requests=1,
            expiration_epoch=int(time.time()) + 3600,
            issued_epoch=int(time.time()),
            safety_policy=("no_scope_expansion",))
        request = StartRequest(
            request_id="start-boundary",
            requested_by="test",
            program_id="1001",
            capability_id="controlled_duplicate_parameter_observation",
            approval_reference="APPROVAL-BOUNDARY",
            envelope=envelope.to_dict())
        write_start_request(data_dir, request)
        _supervisor(data_dir).run_once()
        return manager, record.campaign_id, envelope

    def test_the_supervisor_stops_at_the_route_gate_and_spends_nothing(
            self, data_dir: Path):
        """The stopping point, and the fact that it costs no budget."""
        manager, campaign_id, _envelope = self._supervised_run(data_dir)
        run = _run_store(data_dir).latest()
        # The run had an approval and an envelope, so it reached the
        # execution stage -- and stopped there, because the supervisor has no
        # authorized execution surface to present.
        assert run.terminal_outcome == TerminalOutcome.BLOCKED.value
        assert "execution_route_verified" in run.terminal_reason
        # The reason an operator reads names what is missing and what would
        # satisfy it, not only the internal gate name.
        assert "LiveValidationRunner" in run.terminal_reason
        # Nothing was spent and no request was made.
        assert run.requests_consumed == 0
        assert run.evidence_refs == ()
        assert _envelope_consumed(manager, campaign_id) == 0
        # And the campaign is still open for the operator's chain.
        ledger = manager._ledger(campaign_id).replay()
        assert [e for e in ledger if e.kind == "executing"] == []

    def test_the_execution_route_gate_names_the_route_as_the_missing_authority(
            self, data_dir: Path):
        """The refusal says exactly what is missing, and that nothing was
        spent and no authority was created."""
        from agent.run_service import build_manager
        manager = build_manager(str(data_dir))
        record = manager.create_campaign(
            program_id="1001",
            capability_id="controlled_duplicate_parameter_observation")
        manager.discover_targets(record.campaign_id)
        manager.record_approval_reference(record.campaign_id, "APPROVAL-BOUNDARY")
        scope_fp = manager.inspect_campaign(record.campaign_id)["record"][
            "scope_fingerprint"]
        from agent.campaign_authorization_envelope import (
            envelope_issuance_authority, issue_campaign_authorization_envelope,
        )
        authority = envelope_issuance_authority(
            authorization_reference="USER-TEST-AUTH-001",
            approval_binding="APPROVAL-BOUNDARY", issued_by="operator")
        envelope = issue_campaign_authorization_envelope(
            authority=authority, program_id="1001",
            scope_fingerprint=scope_fp, snapshot_id="",
            authorized_targets=("https://alpha.example.com/",),
            allowed_capabilities=("controlled_duplicate_parameter_observation",),
            max_total_requests=2, per_operation_max_requests=1,
            expiration_epoch=int(time.time()) + 3600,
            issued_epoch=int(time.time()),
            safety_policy=("no_scope_expansion",))
        manager.receive_envelope(record.campaign_id, envelope,
                                approval_reference="APPROVAL-BOUNDARY")
        selection = manager.select_target(record.campaign_id)
        target = selection.selected.target_url

        outcome = manager.execute(record.campaign_id, target_url=target,
                                 method="GET", request_count=1,
                                 live_runner=None)
        assert outcome["executed"] is False
        assert outcome["stop_reason"] == "gate_15_failed: execution_route_verified"
        assert outcome["requests_made"] == 0
        missing = outcome["missing_authority"]
        assert missing["category"] == "route"
        assert "LiveValidationRunner" in missing["remediation"]
        assert missing["authorization_created"] is False
        # And the budget was not spent.
        assert _envelope_consumed(manager, record.campaign_id) == 0

    def test_the_operators_chain_executes_the_campaign_the_supervisor_prepared(
            self, data_dir: Path):
        """The handoff: the same campaign, executed by the caller's chain.

        The supervisor's run leaves the campaign with the approval recorded,
        the envelope bound and the target selected.  The operator's own
        process -- the canonical Route B chain -- then presents the real
        Phase 31 execution surface, and the *same* manager, gates and debit
        run.  Nothing about the budget or the authorization is re-implemented
        for the supervisor's benefit: it is one implementation, used by
        both.
        """
        from agent.run_service import build_manager
        manager = build_manager(str(data_dir))
        record = manager.create_campaign(
            program_id="1001",
            capability_id="controlled_duplicate_parameter_observation")
        manager.discover_targets(record.campaign_id)
        manager.record_approval_reference(record.campaign_id, "APPROVAL-BOUNDARY")
        scope_fp = manager.inspect_campaign(record.campaign_id)["record"][
            "scope_fingerprint"]
        from agent.campaign_authorization_envelope import (
            envelope_issuance_authority, issue_campaign_authorization_envelope,
        )
        authority = envelope_issuance_authority(
            authorization_reference="USER-TEST-AUTH-001",
            approval_binding="APPROVAL-BOUNDARY", issued_by="operator")
        envelope = issue_campaign_authorization_envelope(
            authority=authority, program_id="1001",
            scope_fingerprint=scope_fp, snapshot_id="",
            authorized_targets=("https://alpha.example.com/",),
            allowed_capabilities=("controlled_duplicate_parameter_observation",),
            max_total_requests=2, per_operation_max_requests=1,
            expiration_epoch=int(time.time()) + 3600,
            issued_epoch=int(time.time()),
            safety_policy=("no_scope_expansion",))
        manager.receive_envelope(record.campaign_id, envelope,
                                approval_reference="APPROVAL-BOUNDARY")
        selection = manager.select_target(record.campaign_id)
        target = selection.selected.target_url

        # The operator's own execution surface: the real Phase 31 class.
        runner = _live_runner("1001", "alpha.example.com")
        outcome = manager.execute(record.campaign_id, target_url=target,
                                 method="GET", request_count=1,
                                 live_runner=runner)
        # Every gate passed and the budget was debited exactly once.
        assert outcome["executed"] is False   # the manager issues no request
        assert outcome["authorized_for_phase31"] is True
        assert outcome["requests_made"] == 0
        assert outcome["requests_consumed"] == 1
        failed = [g for g in outcome["gates"] if g["result"] == "FAIL"]
        assert failed == [], failed
        assert _envelope_consumed(manager, record.campaign_id) == 1
        # The runner was never invoked by the manager: the request is the
        # caller's to issue.
        assert runner._calls == []

    def test_the_supervisors_stop_does_not_poison_the_campaign(
            self, data_dir: Path):
        """A supervisor-driven refusal leaves the campaign executable."""
        from agent.run_service import build_manager
        manager = build_manager(str(data_dir))
        record = manager.create_campaign(
            program_id="1001",
            capability_id="controlled_duplicate_parameter_observation")
        manager.discover_targets(record.campaign_id)
        manager.record_approval_reference(record.campaign_id, "APPROVAL-BOUNDARY")
        scope_fp = manager.inspect_campaign(record.campaign_id)["record"][
            "scope_fingerprint"]
        from agent.campaign_authorization_envelope import (
            envelope_issuance_authority, issue_campaign_authorization_envelope,
        )
        authority = envelope_issuance_authority(
            authorization_reference="USER-TEST-AUTH-001",
            approval_binding="APPROVAL-BOUNDARY", issued_by="operator")
        envelope = issue_campaign_authorization_envelope(
            authority=authority, program_id="1001",
            scope_fingerprint=scope_fp, snapshot_id="",
            authorized_targets=("https://alpha.example.com/",),
            allowed_capabilities=("controlled_duplicate_parameter_observation",),
            max_total_requests=2, per_operation_max_requests=1,
            expiration_epoch=int(time.time()) + 3600,
            issued_epoch=int(time.time()),
            safety_policy=("no_scope_expansion",))
        manager.receive_envelope(record.campaign_id, envelope,
                                approval_reference="APPROVAL-BOUNDARY")
        selection = manager.select_target(record.campaign_id)
        target = selection.selected.target_url

        # The supervisor's attempt: no execution surface.
        refused = manager.execute(record.campaign_id, target_url=target,
                                 method="GET", request_count=1,
                                 live_runner=None)
        assert refused["executed"] is False
        # The operator's attempt afterwards is not refused as a repeat: the
        # refusal never reached the execution, so no attempt was recorded.
        executing = [e for e in manager._ledger(record.campaign_id).replay()
                     if e.kind == "executing"]
        assert executing == []
        runner = _live_runner("1001", "alpha.example.com")
        allowed = manager.execute(record.campaign_id, target_url=target,
                                  method="GET", request_count=1,
                                  live_runner=runner)
        assert allowed["authorized_for_phase31"] is True
        assert _envelope_consumed(manager, record.campaign_id) == 1

    def test_no_request_was_issued_and_no_evidence_was_fabricated(
            self, data_dir: Path):
        """A run that spends budget without issuing a request produces no
        finding and no evidence."""
        from agent.run_service import build_manager
        manager = build_manager(str(data_dir))
        record = manager.create_campaign(
            program_id="1001",
            capability_id="controlled_duplicate_parameter_observation")
        manager.discover_targets(record.campaign_id)
        manager.record_approval_reference(record.campaign_id, "APPROVAL-BOUNDARY")
        scope_fp = manager.inspect_campaign(record.campaign_id)["record"][
            "scope_fingerprint"]
        from agent.campaign_authorization_envelope import (
            envelope_issuance_authority, issue_campaign_authorization_envelope,
        )
        authority = envelope_issuance_authority(
            authorization_reference="USER-TEST-AUTH-001",
            approval_binding="APPROVAL-BOUNDARY", issued_by="operator")
        envelope = issue_campaign_authorization_envelope(
            authority=authority, program_id="1001",
            scope_fingerprint=scope_fp, snapshot_id="",
            authorized_targets=("https://alpha.example.com/",),
            allowed_capabilities=("controlled_duplicate_parameter_observation",),
            max_total_requests=2, per_operation_max_requests=1,
            expiration_epoch=int(time.time()) + 3600,
            issued_epoch=int(time.time()),
            safety_policy=("no_scope_expansion",))
        manager.receive_envelope(record.campaign_id, envelope,
                                approval_reference="APPROVAL-BOUNDARY")
        selection = manager.select_target(record.campaign_id)
        runner = _live_runner("1001", "alpha.example.com")
        outcome = manager.execute(record.campaign_id,
                                 target_url=selection.selected.target_url,
                                 method="GET", request_count=1,
                                 live_runner=runner)
        assert outcome["requests_made"] == 0
        assert runner._calls == []
        session = manager._coordinator.resume_campaign(record.campaign_id)
        assert session.evidence == ()
        assert _NETWORK_CALLS == []


# ---------------------------------------------------------------------------
# The GUI surface
# ---------------------------------------------------------------------------


class TestGuiSurface:
    """The GUI's routes drive the real supervisor and read the real stores."""

    def _api(self, data_dir: Path):
        from bugbounty.gui import api as gui_api
        from bugbounty.gui import runtime
        backends = runtime.build_backends(data_dir=str(data_dir))
        return gui_api.GuiApi(backends), gui_api

    def test_the_start_route_records_a_request(self, data_dir: Path):
        api, gui_api = self._api(data_dir)
        status, payload = gui_api.dispatch(api, "POST", "/api/run/start",
                                           {}, {"request_id": "start-xyz"})
        assert status == 200
        assert payload["requested"] is True
        assert payload["network_requests_made_by_this_view"] == 0
        assert payload["authority_created_by_this_view"] == 0
        from bugbounty.run_supervisor.state import list_start_requests
        requests = list_start_requests(data_dir)
        assert len(requests) == 1
        assert requests[0].request_id == "start-xyz"

    def test_the_start_route_says_the_request_is_durable(self, data_dir: Path):
        """The supervisor's liveness is a fact; the request's durability is
        another.  The route must not let a not-yet-started supervisor read
        as a failed action."""
        api, gui_api = self._api(data_dir)
        _s, payload = gui_api.dispatch(api, "POST", "/api/run/start", {},
                                       {"request_id": "start-xyz"})
        assert payload["request_durable"] is True
        assert payload["supervisor_online"] is False   # no daemon is running
        assert "durable" in payload["note"]

    def test_the_supervisor_reports_itself_online_before_it_works(
            self, data_dir: Path):
        """The heartbeat is published first, so the GUI never sees a running
        supervisor as offline merely because its first pass is in flight."""
        from bugbounty.run_supervisor.state import read_supervisor_status
        supervisor = _supervisor(data_dir)
        supervisor._write_heartbeat()
        status = read_supervisor_status(data_dir)
        assert status["ui_status"] == "online"
        assert status["stale"] is False

    def test_the_input_route_records_an_answer(self, data_dir: Path):
        api, gui_api = self._api(data_dir)
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        request = _input_store(data_dir).get(record.pending_input_request_id)
        status, payload = gui_api.dispatch(api, "POST", "/api/run/input", {},
                                           {"request_id": request.request_id,
                                            "run_id": record.run_id,
                                            "value": "APPROVAL-H1-2026-0001"})
        assert status == 200
        assert payload["accepted"] is True
        assert payload["authority_created_by_this_view"] == 0
        assert _input_store(data_dir).get(request.request_id).status == \
            InputStatus.ANSWERED.value

    def test_the_input_route_refuses_an_invalid_answer(self, data_dir: Path):
        api, gui_api = self._api(data_dir)
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        request = _input_store(data_dir).get(record.pending_input_request_id)
        status, payload = gui_api.dispatch(api, "POST", "/api/run/input", {},
                                           {"request_id": request.request_id,
                                            "run_id": record.run_id,
                                            "value": "no"})
        assert status == 403
        assert payload["reason_code"] == "INPUT_VALIDATION_FAILED"
        assert _input_store(data_dir).get(request.request_id).status == \
            InputStatus.PENDING.value

    def test_the_input_route_refuses_a_mismatched_run(self, data_dir: Path):
        api, gui_api = self._api(data_dir)
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        request = _input_store(data_dir).get(record.pending_input_request_id)
        status, payload = gui_api.dispatch(api, "POST", "/api/run/input", {},
                                           {"request_id": request.request_id,
                                            "run_id": "run-other",
                                            "value": "APPROVAL-H1-2026-0001"})
        assert status == 403
        assert payload["reason_code"] == "INPUT_CORRELATION_REFUSED"

    def test_a_rebuilt_gui_recovers_the_same_run(self, data_dir: Path):
        """A refresh or a restart shows the same run, not a new one."""
        api, gui_api = self._api(data_dir)
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        first = gui_api.dispatch(api, "GET", "/api/run/current", {}, None)[1]
        assert first["run"]["program_id"] == "1001"
        assert first["run_status"] == RunStatus.AWAITING_INPUT.value
        assert first["pending_input"]["question"]

        # A brand-new API object over the same data tree: this is what a
        # browser refresh or an application restart looks like.
        api2, gui_api2 = self._api(data_dir)
        second = gui_api2.dispatch(api2, "GET", "/api/run/current", {}, None)[1]
        assert second["run"]["run_id"] == first["run"]["run_id"]
        assert second["run"]["campaign_id"] == first["run"]["campaign_id"]
        assert second["pending_input"]["request_id"] == \
            first["pending_input"]["request_id"]
        assert set(second["bots"]) == {"recon", "exploit", "solver", "guardian"}

    def test_the_candidates_route_explains_the_choice(self, data_dir: Path):
        api, gui_api = self._api(data_dir)
        status, payload = gui_api.dispatch(api, "GET", "/api/run/candidates",
                                           {}, None)
        assert status == 200
        assert payload["selected"]["program_id"] == "1001"
        assert payload["candidates"]
        assert payload["is_preview"] is True
        assert payload["network_requests_made_by_this_view"] == 0

    def test_the_gui_package_still_has_no_network_or_subprocess_import(
            self):
        from bugbounty.gui import api as gui_api
        assert gui_api.forbidden_imports() == []
        assert gui_api.forbidden_imports(subprocess_only=True) == []

    def test_the_import_check_still_catches_a_real_network_import(self):
        """The static proof is not weakened by making it precise."""
        from bugbounty.gui import api as gui_api
        assert gui_api._imports_module("import requests", "requests")
        assert gui_api._imports_module(
            "from urllib.request import urlopen", "urllib.request")
        assert gui_api._imports_module("import socket", "socket")
        assert not gui_api._imports_module(
            "from agent.operator_input_requests import OperatorInputStore",
            "requests")

    def test_the_api_never_leaks_envelope_or_secret_material(
            self, data_dir: Path):
        api, gui_api = self._api(data_dir)
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        request = _input_store(data_dir).get(record.pending_input_request_id)
        _input_store(data_dir).answer(request.request_id,
                                      "APPROVAL-H1-2026-0001",
                                      run_id=record.run_id)
        _supervisor(data_dir).run_once()
        for path in ("/api/run/current", "/api/run/inputs",
                     "/api/run/candidates", "/api/orchestration/state"):
            _, payload = gui_api.dispatch(api, "GET", path, {}, None)
            text = json.dumps(payload, default=str)
            assert "envelope_material" not in text
            assert "ghp_" not in text
            assert "authorization_provenance" not in text

    def test_a_cross_site_post_is_refused(self):
        """The GUI's own cross-site protection still applies to the new routes."""
        from bugbounty.gui.server import _GuiRequestHandler
        for headers, expected in (
                ({"Sec-Fetch-Site": "cross-site"}, "Sec-Fetch-Site"),
                ({"Origin": "https://evil.example"}, "Origin"),
                ({"Origin": "null"}, "Origin")):
            handler = _GuiRequestHandler.__new__(_GuiRequestHandler)
            handler.headers = headers
            reason = handler._cross_site_reason()
            assert reason is not None, headers
            assert expected in reason, headers

        # A same-origin browser request and a non-browser client are still
        # allowed through: the protection refuses cross-site callers only.
        handler = _GuiRequestHandler.__new__(_GuiRequestHandler)
        handler.headers = {"Sec-Fetch-Site": "same-origin"}
        assert handler._cross_site_reason() is None
        handler.headers = {}
        assert handler._cross_site_reason() is None


# ---------------------------------------------------------------------------
# Honesty of the model-assisted path
# ---------------------------------------------------------------------------


class TestModelAssistanceHonesty:
    """The run does not depend on a model, and never claims one ran."""

    def test_the_run_completes_its_lifecycle_without_a_model_session(
            self, data_dir: Path):
        """No Hermes session exists, and the run still reaches a real outcome."""
        write_start_request(data_dir, StartRequest(request_id="start-1"))
        _supervisor(data_dir).run_once()
        record = _run_store(data_dir).latest()
        request = _input_store(data_dir).get(record.pending_input_request_id)
        _input_store(data_dir).answer(request.request_id,
                                      "APPROVAL-H1-2026-0001",
                                      run_id=record.run_id)
        _supervisor(data_dir).run_once()
        finished = _run_store(data_dir).latest()
        assert finished.terminal_outcome == TerminalOutcome.BLOCKED.value

    def test_an_absent_supervisor_is_reported_as_offline(self, data_dir: Path):
        status = read_supervisor_status(data_dir)
        assert status["ui_status"] == "offline"
        assert status["active"] is False

    def test_the_supervisor_reports_itself_online_once_it_runs(
            self, data_dir: Path):
        from bugbounty.run_supervisor.state import write_supervisor_status
        write_supervisor_status(data_dir, status="running", active=False)
        status = read_supervisor_status(data_dir)
        assert status["ui_status"] == "online"
        assert status["stale"] is False
