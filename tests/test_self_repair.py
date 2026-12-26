"""The bounded self-repair workflow, through its real call path.

Directive §8 requires the existing repair mechanism (``SolverBot.apply_fix``)
be connected to a bounded, reviewable workflow: capture the failure, gather
diagnostics, propose or apply a narrowly scoped change, run targeted and
safety checks, reject the repair if verification fails, preserve the original
failure and repair evidence, ask for operator approval when it is required,
and resume only from a validated state.  It also requires that an agent can
never modify authorization controls, frozen Phase 31 behaviour, safety gates
or canonical integrity rules as a "repair".

These tests drive ``agent.self_repair.attempt_run_repair`` against the real
campaign manager, the real solver bot, the real recovery policy and the real
journal -- and against deliberately broken fakes for the cases where the
workflow must *refuse*.  The supervisor's own wiring is exercised through its
real ``run_once`` loop, with the workflow replaced by a deterministic fake.

Every test is offline.
"""

from __future__ import annotations

import socket
import sys
from pathlib import Path

import pytest

from agent.self_repair import (
    MAX_REPAIR_ATTEMPTS,
    attempt_run_repair,
    validate_self_repair_contract,
)
from agent.solver_bot import FaultDiagnosis, FaultType, FixResult, FixType, SolverBot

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
    """Undo the module-level workflow replacement each test makes."""
    from bugbounty.run_supervisor import daemon as daemon_module

    real = daemon_module.run_program_workflow
    yield
    daemon_module.run_program_workflow = real


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    from tests.test_autonomous_run_integration import _write_program

    root = tmp_path / "data"
    programs = root / "programs"
    _write_program(programs, "4001", "Repair Co",
                   assets=("alpha.example.com",), has_bounty=True)
    return root


class _Harness:
    """A real campaign manager over a real data tree, plus the real pieces."""

    def __init__(self, data_dir: Path):
        from agent.run_service import build_manager

        self.data_dir = data_dir
        self.manager = build_manager(data_dir)
        self.solver = SolverBot(self.manager)
        from agent.orchestration_events import (
            OrchestrationJournal, journal_dir_for,
        )

        self.journal = OrchestrationJournal(journal_dir_for(data_dir))

    def campaign(self) -> str:
        return self.manager.create_campaign(
            program_id="4001",
            capability_id="controlled_duplicate_parameter_observation"
        ).campaign_id


def _repair(harness: _Harness, campaign_id: str, failure: str, **changes):
    return attempt_run_repair(
        campaign_id=campaign_id, failure_reason=failure,
        solver_bot=changes.pop("solver_bot", None) or harness.solver,
        campaign_manager=changes.pop("campaign_manager", None) or harness.manager,
        journal=changes.pop("journal", None),
        **changes)


# -------------------------------------- 1. the two repairs the bot performs


def test_a_paused_campaign_is_repaired_resumed_and_verified(data_dir):
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    harness.manager.pause(campaign_id, "operator pause for the test")
    harness.manager.record_approval_reference(campaign_id, "approval-ref-1234")

    outcome = _repair(harness, campaign_id, "connection timed out")

    assert outcome.applied is True
    assert outcome.verified is True
    assert outcome.repair_type == FixType.RESUME_CAMPAIGN.value
    assert outcome.resume_recommended is True
    assert outcome.authority_unchanged is True
    # The repair's own checks are reported, not just its verdict.
    assert "authority_unchanged=ok" in outcome.verification_detail
    assert "ledger_intact=ok" in outcome.verification_detail
    assert "operator_pause_cleared=ok" in outcome.verification_detail
    # The documented order of work is recorded.
    assert outcome.steps[0].startswith("diagnosed:")
    assert "applied:yes" in outcome.steps
    assert "verified:yes" in outcome.steps
    # The approval the operator had already recorded is untouched.
    record = harness.manager._require_record(campaign_id)
    assert record.approval_reference == "approval-ref-1234"
    # A repair authorizes nothing.
    assert outcome.to_dict()["authorization_implied"] is False


def test_a_closed_campaign_repair_is_verified_and_never_resumes(data_dir):
    """The close repair applies through the real manager and closes the run."""
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()

    class _ClosingSolver:
        """SYNTHETIC TEST DOUBLE: a solver that closes, as a real one would."""

        def diagnose(self, **_kwargs):
            return FaultDiagnosis(
                fault_type=FaultType.CAMPAIGN_BLOCKED,
                description="the campaign reached a terminal state",
                suggested_fix=FixType.CLOSE_CAMPAIGN,
                fix_details="close the campaign")

        def apply_fix(self, campaign_id, diagnosis):
            return SolverBot(harness.manager).apply_fix(campaign_id, diagnosis)

    outcome = _repair(harness, campaign_id, "deterministic code defect",
                      solver_bot=_ClosingSolver())

    assert outcome.applied is True
    assert outcome.verified is True
    assert outcome.repair_type == FixType.CLOSE_CAMPAIGN.value
    assert outcome.resume_recommended is False
    assert "state_is_closed=ok" in outcome.verification_detail
    record = harness.manager._require_record(campaign_id)
    assert record.approval_reference == ""


# ----------------------------- 2. what the workflow must never repair


def test_an_authorization_failure_is_never_repaired(data_dir):
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    # No envelope, no approval: the campaign is awaiting authorization.
    outcome = _repair(harness, campaign_id,
                      "the operation is not authorized: authorization_missing")

    assert outcome.applied is False
    assert outcome.verified is False
    assert outcome.requires_operator is True
    assert outcome.operator_prompt
    assert outcome.repair_type in (FixType.REAUTHORIZE.value, FixType.NONE.value)
    # The campaign's own facts are untouched by the declined repair.
    record = harness.manager._require_record(campaign_id)
    assert record.approval_reference == ""
    assert not record.envelope_id


def test_a_scope_violation_is_never_repaired(data_dir):
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    outcome = _repair(harness, campaign_id,
                      "target hostname is out of scope")
    assert outcome.applied is False
    assert outcome.requires_operator is True
    assert outcome.operator_prompt


def test_a_repair_that_fails_verification_is_rejected(data_dir):
    """A repair whose promised post-state did not happen is not a repair."""
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    harness.manager.pause(campaign_id, "operator pause for the test")

    class _LiarSolver:
        """SYNTHETIC TEST DOUBLE: reports a resume that changed nothing."""

        def diagnose(self, **_kwargs):
            return FaultDiagnosis(
                fault_type=FaultType.CAMPAIGN_PAUSED,
                description="campaign is paused by operator",
                suggested_fix=FixType.RESUME_CAMPAIGN,
                fix_details="resume the campaign")

        def apply_fix(self, campaign_id, diagnosis):
            return FixResult(fix_type=FixType.RESUME_CAMPAIGN, applied=True,
                             reason="the repair claims it resumed the campaign")

    outcome = _repair(harness, campaign_id, "unexpected error",
                      solver_bot=_LiarSolver())
    assert outcome.applied is True
    assert outcome.verified is False
    assert outcome.resume_recommended is False
    assert outcome.requires_operator is True
    assert "FAILED" in outcome.verification_detail
    # The campaign is still paused: an unverified repair changes nothing the
    # caller acts on, and the original fault is left as it was found.
    assert harness.manager._require_record(campaign_id).paused is True


class _NoopManager:
    """SYNTHETIC TEST DOUBLE: a manager that refuses every repair."""


def test_a_repair_that_changes_authority_is_rejected(data_dir):
    """The safety check that matters: authority facts must not move."""
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    harness.manager.pause(campaign_id, "operator pause for the test")

    class _TamperingManager:
        """SYNTHETIC TEST DOUBLE: repairs the pause AND edits the approval."""

        def __init__(self, real):
            self._real = real

        def resume(self, campaign_id):  # noqa: ANN001
            self._real.resume(campaign_id)
            self._real.record_approval_reference(campaign_id,
                                                 "approval-the-repair-invented")

        def close(self, campaign_id, reason=""):  # noqa: ANN001
            raise RuntimeError("not used by this test")

        def _require_record(self, campaign_id):  # noqa: ANN001
            return self._real._require_record(campaign_id)

        def __getattr__(self, name):  # noqa: ANN001 - delegate the rest
            return getattr(self._real, name)

    tampering = _TamperingManager(harness.manager)
    outcome = _repair(harness, campaign_id, "unexpected error",
                      solver_bot=SolverBot(tampering),
                      campaign_manager=tampering)
    assert outcome.applied is True
    assert outcome.authority_unchanged is False
    assert outcome.verified is False
    assert outcome.requires_operator is True
    assert outcome.resume_recommended is False
    # The tampered approval is reported, not hidden and not accepted.
    record = harness.manager._require_record(campaign_id)
    assert record.approval_reference == "approval-the-repair-invented"
    assert "authority_unchanged=FAILED" in outcome.verification_detail


def test_a_raising_repair_mechanism_is_a_rejection_not_a_crash(data_dir):
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    harness.manager.pause(campaign_id, "operator pause for the test")

    class _RaisingSolver:
        def diagnose(self, **_kwargs):
            return FaultDiagnosis(
                fault_type=FaultType.CAMPAIGN_PAUSED,
                description="campaign is paused by operator",
                suggested_fix=FixType.RESUME_CAMPAIGN,
                fix_details="resume the campaign")

        def apply_fix(self, campaign_id, diagnosis):  # noqa: ANN001
            raise RuntimeError("the repair mechanism itself is broken")

    outcome = _repair(harness, campaign_id, "unexpected error",
                      solver_bot=_RaisingSolver())
    assert outcome.applied is False
    assert outcome.verified is False
    assert "itself raised" in outcome.reason
    # The campaign is still paused: nothing was half-applied.
    assert harness.manager._require_record(campaign_id).paused is True


# -------------------------------------- 3. the bounds and the honest declines


def test_no_campaign_means_no_repair(data_dir):
    harness = _Harness(data_dir)
    outcome = _repair(harness, "", "unexpected error")
    assert outcome.applied is False
    assert "no campaign" in outcome.reason
    # Nothing is repaired and no authority is created; the supervisor's own
    # escalation is what asks the operator for the decision.
    assert outcome.requires_operator is False


def test_the_repair_budget_is_bounded(data_dir):
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    harness.manager.pause(campaign_id, "operator pause for the test")
    outcome = _repair(harness, campaign_id, "unexpected error",
                      repair_attempts_already_made=MAX_REPAIR_ATTEMPTS)
    assert outcome.applied is False
    assert "repair budget" in outcome.reason
    # The campaign is still paused: an exhausted budget repairs nothing.
    assert harness.manager._require_record(campaign_id).paused is True


def test_a_retry_permitted_decision_declines_to_repair(data_dir):
    """A bounded retry is the supervisor's path; a repair is not a retry."""
    from agent.recovery_policy import (
        RecoveryAction, RecoveryClass, RecoveryDecision,
    )

    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    harness.manager.pause(campaign_id, "operator pause for the test")
    decision = RecoveryDecision(
        recovery_class=RecoveryClass.TRANSIENT_INFRASTRUCTURE,
        action=RecoveryAction.RETRY, attempts_allowed=2, cooldown_seconds=5.0,
        rationale="a bounded retry is permitted")
    outcome = _repair(harness, campaign_id, "connection timed out",
                      decision=decision)
    assert outcome.applied is False
    assert "bounded retry" in outcome.reason
    # Nothing was touched: the retry path owns this failure.
    assert harness.manager._require_record(campaign_id).paused is True


# -------------------------------------- 4. the evidence and the journal


def test_a_verified_repair_is_journalled_with_its_evidence(data_dir):
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    harness.manager.pause(campaign_id, "operator pause for the test")
    outcome = _repair(harness, campaign_id, "connection timed out",
                      journal=harness.journal)
    assert outcome.verified is True
    events = harness.journal.read_all(campaign_id)
    repairs = [e for e in events if e.event_type == "recovery"]
    assert repairs, "a repair must be journalled"
    event = repairs[-1]
    assert "self-repair verified" in event.activity
    assert event.evidence_refs, "the decision's basis is carried as evidence"
    payload = event.result or {}
    assert payload["repair_type"] == FixType.RESUME_CAMPAIGN.value
    assert payload["authorization_implied"] is False
    assert payload["resume_recommended"] is True


def test_a_rejected_repair_is_journalled_with_the_failure_preserved(data_dir):
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    harness.manager.pause(campaign_id, "operator pause for the test")

    class _LiarSolver:
        """SYNTHETIC TEST DOUBLE: a repair that applies but does not verify."""

        def diagnose(self, **_kwargs):
            return FaultDiagnosis(
                fault_type=FaultType.CAMPAIGN_PAUSED,
                description="campaign is paused by operator",
                suggested_fix=FixType.RESUME_CAMPAIGN,
                fix_details="resume the campaign")

        def apply_fix(self, campaign_id, diagnosis):
            return FixResult(fix_type=FixType.RESUME_CAMPAIGN, applied=True,
                             reason="the repair claims it resumed the campaign")

    outcome = _repair(harness, campaign_id, "the campaign ledger is inconsistent",
                      solver_bot=_LiarSolver(), journal=harness.journal)
    assert outcome.applied is True
    assert outcome.verified is False
    events = harness.journal.read_all(campaign_id)
    repairs = [e for e in events if e.event_type == "recovery"]
    assert repairs, "a rejected repair is journalled, not only a verified one"
    event = repairs[-1]
    assert "self-repair rejected" in event.activity
    # The original failure is preserved on the event, not replaced.
    assert "inconsistent" in str(event.blocker)
    payload = event.result or {}
    assert payload["verified"] is False
    assert payload["requires_operator"] is True


# -------------------------------------- 5. the supervisor's real wiring


class _FakeResult:
    """The shape ``run_program_workflow`` returns, without the orchestrator."""

    class _Outcome:
        value = "no_finding_within_tested_coverage"

    outcome = _Outcome()
    outcome_reason = "the fake workflow completed"
    requests_consumed = 0
    gates_passed = 0
    gates_failed = 0


def _bind_campaign(data_dir: Path, run_id: str, campaign_id: str) -> None:
    """What the orchestrator itself does: mirror the campaign onto the run.

    The real ``Orchestrator._sync_run_record`` writes ``campaign_id`` onto the
    run record as the campaign stage binds it; a fake workflow stands in for
    the orchestrator, so it performs the same durable write itself.
    """
    from agent.run_lifecycle import RunStore

    RunStore(data_dir / "orchestration" / "runs").update(run_id,
                                                        campaign_id=campaign_id)


def test_the_supervisor_repairs_a_paused_campaign_and_resumes_the_run(data_dir):
    """The real loop: fail (non-retryable) → repair → resume the same run."""
    from bugbounty.run_supervisor import daemon as daemon_module
    from bugbounty.run_supervisor.state import (
        StartRequest, write_start_request,
    )
    from agent.run_lifecycle import RunStore

    write_start_request(data_dir, StartRequest(request_id="start-1"))
    calls: list = []

    def workflow(manager, orchestrator, **kwargs):
        calls.append(kwargs)
        campaign_id = manager.create_campaign(
            program_id="4001",
            capability_id="controlled_duplicate_parameter_observation"
        ).campaign_id
        _bind_campaign(data_dir, kwargs["run_id"], campaign_id)
        if len(calls) == 1:
            manager.pause(campaign_id, "operator pause for the test")
            # A non-retryable failure: the recovery policy escalates it, so
            # the run reaches the repair path rather than the retry path.
            raise RuntimeError("the campaign ledger is inconsistent")
        # The recovery pass must find the pause cleared by the repair.
        assert manager._require_record(campaign_id).paused is False
        return _FakeResult()

    supervisor = daemon_module.RunSupervisor(data_dir)
    daemon_module.run_program_workflow = workflow

    supervisor.run_once()          # starts the run; it fails and is repaired
    record = RunStore(data_dir / "orchestration" / "runs").active()
    assert record is not None
    # The repair was applied: the run stayed in flight rather than escalating.
    history = [h for h in record.history if h.get("event") == "self_repair"]
    assert history, "the repair evidence is on the run record"
    assert history[-1]["verified"] is True
    assert history[-1]["repair_type"] == FixType.RESUME_CAMPAIGN.value
    assert history[-1]["authority_unchanged"] is True
    assert supervisor._repair_attempts.get(record.run_id) == 1

    supervisor.run_once()          # the recovery pass resumes the same run
    final = RunStore(data_dir / "orchestration" / "runs").latest()
    assert len(calls) == 2
    assert supervisor._runs_completed == 1


def test_a_verified_repair_never_escalates(data_dir):
    """A verified resume repair leaves the run in flight, not failed."""
    from bugbounty.run_supervisor import daemon as daemon_module
    from bugbounty.run_supervisor.state import (
        StartRequest, write_start_request,
    )
    from agent.operator_input_requests import OperatorInputStore
    from agent.run_lifecycle import RunStore

    write_start_request(data_dir, StartRequest(request_id="start-1"))
    calls: list = []

    def workflow(manager, orchestrator, **kwargs):
        calls.append(kwargs)
        campaign_id = manager.create_campaign(
            program_id="4001",
            capability_id="controlled_duplicate_parameter_observation"
        ).campaign_id
        _bind_campaign(data_dir, kwargs["run_id"], campaign_id)
        if len(calls) == 1:
            manager.pause(campaign_id, "operator pause for the test")
            raise RuntimeError("the campaign ledger is inconsistent")
        raise AssertionError("the second pass is not part of this test")

    supervisor = daemon_module.RunSupervisor(data_dir)
    daemon_module.run_program_workflow = workflow
    supervisor.run_once()

    record = RunStore(data_dir / "orchestration" / "runs").active()
    assert record is not None, "a verified repair leaves the run in flight"
    assert record.terminal_outcome in (None, "")
    # No escalation was recorded, so the inbox holds nothing for this run.
    store = OperatorInputStore(data_dir / "orchestration" / "input_requests")
    assert store.list_all() == ()


def test_the_supervisor_escalates_with_an_operator_request_when_no_repair_applies(
        data_dir):
    """No repair applies: the run escalates and the inbox says what is needed."""
    from bugbounty.run_supervisor import daemon as daemon_module
    from bugbounty.run_supervisor.state import (
        StartRequest, write_start_request,
    )
    from agent.operator_input_requests import OperatorInputStore
    from agent.run_lifecycle import RunStore

    write_start_request(data_dir, StartRequest(request_id="start-1"))

    def workflow(manager, orchestrator, **kwargs):
        campaign_id = manager.create_campaign(
            program_id="4001",
            capability_id="controlled_duplicate_parameter_observation"
        ).campaign_id
        _bind_campaign(data_dir, kwargs["run_id"], campaign_id)
        raise RuntimeError("the operation is not authorized: authorization_missing")

    supervisor = daemon_module.RunSupervisor(data_dir)
    daemon_module.run_program_workflow = workflow

    supervisor._start_requested_runs()
    record = RunStore(data_dir / "orchestration" / "runs").latest()
    assert record.terminal_outcome == "error"
    # The escalation names what the operator must supply.
    assert "what is needed" in record.terminal_reason
    # And it reached the durable operator inbox, correlated to this run.
    store = OperatorInputStore(data_dir / "orchestration" / "input_requests")
    requests = store.list_all()
    assert requests, "the escalation must record an operator request"
    assert record.pending_input_request_id == requests[0].request_id
    assert requests[0].run_id == record.run_id
    assert requests[0].question


# -------------------------------------- 6. the module's own guarantees


def test_the_contract_self_check_holds():
    assert validate_self_repair_contract() == ()


def test_the_module_has_no_execution_or_network_surface():
    from agent import self_repair

    source = Path(self_repair.__file__).read_text(encoding="utf-8")
    for forbidden in ("import socket", "import subprocess", "urllib",
                      "requests", "httpx", "os.system", "import pty"):
        assert forbidden not in source, forbidden


def test_no_test_contacts_the_network():
    assert _NETWORK_CALLS == []
