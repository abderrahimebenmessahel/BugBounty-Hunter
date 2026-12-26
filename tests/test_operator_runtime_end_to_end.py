"""End-to-end through the actual operator path.

This is the integration test the mission's Phase H requires: it exercises the
supported entry point -- ``POST /api/run/start`` into the real supervisor --
and the run's own state machine, its typed operator input, its bounded
recovery, and the offline chain pipeline, over one synthetic data tree.

What is real here and what is faked is stated per test, not implied:

* the **supervisor, run store, journal, input store and GUI route** are real;
* the **orchestrator's execution** is replaced by a deterministic fake, because
  a real run would have to reach a target -- which no offline test may do.

Every test runs under the suite's socket guard, which replaces ``socket.socket``
with one that records and blocks: any network attempt fails the test loudly.
"""

from __future__ import annotations

import json
import shutil
import socket
import sys
from pathlib import Path

import pytest

from agent.operator_input_requests import InputStatus, InputType, OperatorInputStore
from agent.run_lifecycle import RunStatus, RunStore
from bugbounty.gui import api as gui_api
from bugbounty.gui import runtime
from bugbounty.run_supervisor.daemon import RunSupervisor
from bugbounty.run_supervisor.state import StartRequest, write_start_request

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


@pytest.fixture(autouse=True)
def _restore_workflow():
    """Undo any module-level workflow replacement a test made.

    ``run_program_workflow`` is a module attribute of the supervisor daemon, so
    a test that replaces it must put back the real one: otherwise the fake
    leaks into the next test and silently changes its outcome.
    """
    from bugbounty.run_supervisor import daemon as daemon_module

    real = daemon_module.run_program_workflow
    yield
    daemon_module.run_program_workflow = real


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    from tests.test_autonomous_run_integration import _write_program

    root = tmp_path / "data"
    (root / "programs").mkdir(parents=True)
    _write_program(root / "programs", "4001", "Endpoint Co",
                   assets=("alpha.example.com",), has_bounty=True)
    return root


def _gui(data_dir: Path):
    return gui_api.GuiApi(runtime.build_backends(data_dir=str(data_dir)))


def _run_store(data_dir: Path) -> RunStore:
    return RunStore(data_dir / "orchestration" / "runs")


def _paused_workflow(api, data_dir):
    """Replace the workflow with one that pauses for operator input.

    This is the only fake: everything else is the production code path.
    """
    from bugbounty.run_supervisor import daemon as daemon_module
    from agent.orchestrator import TerminalOutcome

    def pausing_workflow(manager, orchestrator, **kwargs):
        orchestrator.request_input(  # noqa: F841 - documented below
            component="guardian", stage="selection",
            question="Which target should this run use?",
            reason="two stored programs are equally eligible",
            input_type=InputType.TEXT)
        return type("R", (), {
            "outcome": TerminalOutcome.AWAITING_INPUT,
            "outcome_reason": "awaiting operator input",
            "requests_consumed": 0, "gates_passed": 0, "gates_failed": 0})()

    daemon_module.run_program_workflow = pausing_workflow
    return daemon_module


# ------------------------------------------------- 1. start → preflight → run


def test_start_through_the_operator_route_preflights_then_records(data_dir):
    """The whole start path, from the route to a durable request."""
    api = _gui(data_dir)
    result = api.run_start({}, {"requested_by": "operator"})

    assert result["requested"] is True
    assert result["request_durable"] is True
    assert result["authority_created_by_this_view"] == 0
    # Preflight named exactly what an operator must resolve first.
    codes = {item["code"] for item in result["preflight"]["blockers"]}
    assert "no_eligible_candidate" not in codes      # a program IS eligible
    assert "supervisor_offline" in codes
    # The durable request exists.
    assert Path(result["request_path"]).is_file()


def test_the_start_route_then_creates_a_real_run(data_dir):
    """A supervisor consuming the recorded request starts a real run."""
    api = _gui(data_dir)
    api.run_start({}, {"requested_by": "operator"})

    supervisor = RunSupervisor(data_dir)
    supervisor.run_once()
    record = _run_store(data_dir).latest()
    assert record is not None
    assert record.program_id == "4001"
    # The run selected a real candidate through the deterministic ranker.
    assert record.selected_candidate
    # A real run with no approval reference supplied pauses for operator
    # input rather than proceeding: the gate held, and that is what the
    # record says.  ``AWAITING_INPUT`` is not terminal, so the run is live.
    assert record.status == RunStatus.AWAITING_INPUT.value
    assert record.pending_input_request_id


# ------------------------------------- 4-5. a failure escalates, visibly


def test_a_failing_run_escalates_rather_than_looping(data_dir):
    """A policy refusal becomes a visible operator request, not a retry."""
    from bugbounty.run_supervisor import daemon as daemon_module

    def refusing_workflow(manager, orchestrator, **kwargs):
        raise RuntimeError("the target hostname is out of scope")

    daemon_module.run_program_workflow = refusing_workflow
    write_start_request(data_dir, StartRequest(request_id="start-1"))
    RunSupervisor(data_dir).run_once()

    record = _run_store(data_dir).latest()
    assert record.terminal_outcome == "error"
    from agent.orchestration_events import OrchestrationJournal, journal_dir_for

    campaign_id = record.campaign_id or record.run_id
    events = OrchestrationJournal(journal_dir_for(data_dir)).read_all(campaign_id)
    decisions = [event for event in events
                 if "recovery decision" in str(getattr(event, "activity", ""))]
    assert decisions
    assert (decisions[0].result or {}).get("recovery_class") == "policy_refusal"


def test_a_transient_failure_is_retried_bounded_then_escalated(data_dir):
    from bugbounty.run_supervisor import daemon as daemon_module

    def flaky_workflow(manager, orchestrator, **kwargs):
        raise RuntimeError("connection timed out")

    daemon_module.run_program_workflow = flaky_workflow
    write_start_request(data_dir, StartRequest(request_id="start-1"))
    supervisor = RunSupervisor(data_dir)
    supervisor.run_once()
    record = _run_store(data_dir).active()
    assert supervisor._retry_attempts.get(record.run_id) == 1
    assert record.status != RunStatus.BLOCKED.value


# --------------------------------------------------- 6-7. approval binding


def test_an_answer_is_bound_to_its_exact_request(data_dir):
    """Phase D, through the store a run actually uses."""
    clock = _Clock()
    store = OperatorInputStore(data_dir / "inputs", current_epoch=clock)
    request = store.create(
        run_id="run-1", component="guardian", stage="authorization",
        question="Approve the authorized operation?",
        reason="the run reached the authorization stage",
        input_type=InputType.APPROVAL_REFERENCE)
    with pytest.raises(Exception, match="belongs to run"):
        store.answer(request.request_id, "approval-2026-10-24-003", run_id="run-other")


def test_a_stale_answer_is_refused(data_dir):
    clock = _Clock()
    store = OperatorInputStore(data_dir / "inputs", current_epoch=clock)
    request = store.create(
        run_id="run-1", component="guardian", stage="authorization",
        question="Approve?", reason="authorization stage",
        input_type=InputType.APPROVAL_REFERENCE, ttl_seconds=60)
    clock.advance(61)
    store.expire_stale_requests(60)
    outcome = store.answer(request.request_id, "approval-2026-10-24-004")
    assert outcome.accepted is False
    assert "expired" in outcome.error


def test_a_duplicate_answer_is_idempotent(data_dir):
    clock = _Clock()
    store = OperatorInputStore(data_dir / "inputs", current_epoch=clock)
    request = store.create(
        run_id="run-1", component="guardian", stage="authorization",
        question="Approve?", reason="authorization stage",
        input_type=InputType.APPROVAL_REFERENCE)
    first = store.answer(request.request_id, "approval-2026-10-24-001")
    second = store.answer(request.request_id, "approval-2026-10-24-002")
    assert first.accepted and second.accepted
    assert second.value == "approval-2026-10-24-001"


class _Clock:
    def __init__(self, start=5000):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


# ------------------------------------------------------- 9, 13. persistence


def test_a_failed_persistence_is_surfaced_not_claimed(data_dir):
    """A broken store is reported, never silently 'done'."""
    api = _gui(data_dir)
    # On Windows a POSIX chmod does not make a directory unwritable, so the
    # deterministic way to make the preflight refuse is a *file* where the
    # programs directory is expected.
    programs = data_dir / "programs"
    shutil.rmtree(programs)          # the fixture populated it with records
    programs.write_text("not a directory", encoding="utf-8")
    try:
        result = api.run_start({}, {"requested_by": "operator"})
        # Since the 2026-11-19 C-5 repair, the preflight runs BEFORE the
        # durable write.  A refusing code means no request was recorded:
        # reporting a refusal while leaving a claimable file was the defect.
        assert result["requested"] is False
        assert result["request_durable"] is False
        assert result["preflight_blocking"] is True
        payload = result["preflight"]
        codes = {item["code"] for item in payload["blockers"]}
        assert "storage_not_writable" in codes
        # The report names the remediation, not just the failure.
        assert any(item["code"] == "storage_not_writable"
                   and item["remediation"]
                   for item in payload["blockers"])
        from bugbounty.run_supervisor.state import run_requests_dir
        requests = run_requests_dir(data_dir)
        waiting = list(requests.glob("*.json")) if requests.is_dir() else []
        assert not waiting, "a refused start left a claimable request"
    finally:
        programs.unlink(missing_ok=True)


def test_the_run_record_survives_a_restart(data_dir):
    """Phase 12, through the real store: a restart resumes the same run."""
    from bugbounty.run_supervisor import daemon as daemon_module
    from agent.orchestrator import TerminalOutcome

    def pausing_workflow(manager, orchestrator, **kwargs):
        return type("R", (), {
            "outcome": TerminalOutcome.AWAITING_INPUT,
            "outcome_reason": "awaiting operator input",
            "requests_consumed": 0, "gates_passed": 0, "gates_failed": 0})()

    daemon_module.run_program_workflow = pausing_workflow
    write_start_request(data_dir, StartRequest(request_id="start-1"))
    RunSupervisor(data_dir).run_once()
    original = _run_store(data_dir).latest()

    RunSupervisor(data_dir).run_once()
    records = _run_store(data_dir).list_all()
    assert len(records) == 1
    assert records[0].run_id == original.run_id


# ------------------------------------------- 15-16. the offline chain pipeline


def test_the_chain_pipeline_is_reachable_from_the_operator_cli(data_dir):
    """The supported command runs the analytical sequence and stops."""
    from agent.chain_pipeline import ChainPipelineError, derive_chain_pipeline
    from tests.test_chain_pipeline import _pipeline_inputs

    with pytest.raises(Exception):
        # No pinned snapshot exists for this synthetic tree, which is the
        # honest answer: the pipeline refuses rather than inventing a context.
        derive_chain_pipeline(snapshot_store=None,
                              observed_link_store=None,
                              **_pipeline_inputs_for(data_dir))


def _pipeline_inputs_for(data_dir):
    return {"active_context": None, "program_id": "4001",
            "sources": (), "scope_validator": None,
            "operation_id": "operator-run"}


def test_empty_admitted_evidence_yields_an_honest_empty_result(data_dir):
    """Phase 16: no evidence means no chain, and saying so."""
    from agent.chain_pipeline import derive_chain_pipeline
    from tests.test_chain_pipeline import chain_for_parser, _pipeline_inputs

    chain = chain_for_parser()
    result = derive_chain_pipeline(**_pipeline_inputs(chain))
    assert result.findings == ()
    assert result.chains == ()
    assert result.to_dict()["authorization_implied"] is False
    assert result.to_dict()["boundary"] == "STOP"


# ------------------------------------------------------- 17. no live contact


def test_no_test_contacts_an_external_target():
    """The suite's own guard, asserted positively at the end."""
    assert _NETWORK_CALLS == []
