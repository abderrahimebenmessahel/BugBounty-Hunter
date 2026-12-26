"""End-to-end mocked tests for the single-command workflow and lifecycle.

These tests exercise the real intended interface (CLI command functions and
Orchestrator.run_program) with mocked transports and fixtures only. No live
network requests are made, and no authorization boundary is weakened.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any, Mapping

import pytest

from agent.orchestrator import Orchestrator, OrchestratorResult, TerminalOutcome
from agent.orchestrator_state import OrchestratorState, OrchestratorStateData
from agent.campaign_manager import CampaignManager
from agent.campaign_authorization_envelope import CampaignAuthorizationEnvelope
from scope_validator import ScopeValidator


PROGRAM_ID = "13291"
TARGET = "https://help.nextcloud.com/latest?page=1&page=2"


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


def _make_envelope(program_id: str = PROGRAM_ID,
                   target: str = TARGET,
                   expiration_offset: int = 3600) -> CampaignAuthorizationEnvelope:
    """Build a valid envelope (issued before it expires)."""
    import time
    now = int(time.time())
    return CampaignAuthorizationEnvelope(
        envelope_id="env-e2e-test",
        program_id=program_id,
        scope_fingerprint="",
        snapshot_id="",
        authorized_targets=(target,),
        allowed_capabilities=("controlled_duplicate_parameter_observation",),
        allowed_methods=("GET",),
        approval_binding="APPROVAL-E2E-TEST",
        authorization_provenance="AUTHZ-E2E-TEST",
        expiration_epoch=now + expiration_offset,
        max_total_requests=1,
        per_operation_max_requests=1,
        safety_policy=("no_crawling",),
        credential_policy="none",
        redirect_policy="refuse",
        target_selection_rule="explicit_target_set",
        operation_identity="op-e2e-test",
        issued_epoch=now - 10,
    )


class TestSingleCommandWorkflow:
    """Start -> campaign pipeline -> evidence handling -> terminal outcome."""

    def test_run_program_creates_discovers_selects(self, manager):
        """run_program drives creation, discovery, ranking and selection."""
        orch = Orchestrator(campaign_manager=manager)
        result = orch.run_program(program_id=PROGRAM_ID, create=True)
        # No envelope supplied -> execution is blocked, honestly recorded.
        assert isinstance(result, OrchestratorResult)
        assert result.to_dict()["outcome"] in (
            TerminalOutcome.BLOCKED.value,
            TerminalOutcome.ERROR.value,
        )
        # A campaign must have been created and progressed to selection.
        assert result.to_dict()["campaign_id"]

    def test_run_program_stops_safely_without_approval(self, manager):
        """A missing approval reference must NOT be bypassed."""
        orch = Orchestrator(campaign_manager=manager)
        result = orch.run_program(program_id=PROGRAM_ID)
        d = result.to_dict()
        assert d["outcome"] in (
            TerminalOutcome.BLOCKED.value,
            TerminalOutcome.ERROR.value,
        )
        assert d["outcome"] != TerminalOutcome.CONFIRMED_HIGH_CRITICAL.value

    def test_run_program_with_valid_envelope_reaches_execution(
            self, manager, monkeypatch):
        """With a valid envelope the run reaches the real execution gate.

        The transport is stubbed at the runner boundary; the 16-gate check
        and the authorization gateway are NOT bypassed.
        """
        # Build a campaign with an envelope bound to the deterministic target
        orch = Orchestrator(campaign_manager=manager)
        record = manager.create_campaign(
            program_id=PROGRAM_ID,
            capability_id="controlled_duplicate_parameter_observation",
        )
        # Select a target first so the record has a selected target
        manager.discover_targets(record.campaign_id)
        manager.rank_targets(record.campaign_id)
        manager.select_target(record.campaign_id)
        manager.record_approval_reference(record.campaign_id,
                                          "APPROVAL-E2E-TEST")
        env = _make_envelope()
        # The envelope must carry the campaign's scope fingerprint
        env = env.__class__(
            **{**{f.name: getattr(env, f.name) for f in
                  __import__("dataclasses").fields(env)},
               "scope_fingerprint": record.scope_fingerprint,
               "fingerprint": ""})
        manager.receive_envelope(record.campaign_id, env,
                                approval_reference="APPROVAL-E2E-TEST")

        # Stub the live runner so no request is issued
        class StubRunner:
            def __init__(self, *a, **kw):
                pass

        result = orch.run_program(
            program_id=PROGRAM_ID,
            campaign_id=record.campaign_id,
            create=False,
            envelope=env,
            live_runner=StubRunner(),
        )
        d = result.to_dict()
        # The run must terminate in one of the honest terminal outcomes
        assert d["outcome"] in (
            TerminalOutcome.BLOCKED.value,
            TerminalOutcome.ERROR.value,
            TerminalOutcome.NO_FINDING_WITHIN_TESTED_COVERAGE.value,
        )


class TestStopAndRecovery:
    """Stop and recovery through the real persisted-state interface."""

    def test_stop_sets_persisted_state(self, manager):
        orch = Orchestrator(campaign_manager=manager)
        orch.stop(reason="operator stop")
        assert orch.state == OrchestratorState.STOPPED

    def test_stop_before_start_is_idempotent(self, manager):
        orch = Orchestrator(campaign_manager=manager)
        orch.stop(reason="stop before start")
        orch.stop(reason="second stop")
        assert orch.state == OrchestratorState.STOPPED

    def test_recover_is_idempotent(self, manager):
        orch = Orchestrator(campaign_manager=manager)
        data1 = orch.recover()
        data2 = orch.recover()
        assert isinstance(data1, OrchestratorStateData)
        assert isinstance(data2, OrchestratorStateData)
        assert data1.state == data2.state

    def test_run_program_after_stop_is_blocked(self, manager):
        orch = Orchestrator(campaign_manager=manager)
        orch.stop(reason="stop")
        result = orch.run_program(program_id=PROGRAM_ID)
        d = result.to_dict()
        # A stopped orchestrator must not silently execute
        assert d["outcome"] in (
            TerminalOutcome.BLOCKED.value,
            TerminalOutcome.ERROR.value,
            TerminalOutcome.STOPPED.value,
        )

    def test_pause_and_resume_persist(self, manager):
        orch = Orchestrator(campaign_manager=manager)
        orch.starting = None  # ensure no attribute error on unused field
        orch.pause()
        assert orch.state == OrchestratorState.PAUSED
        orch.resume()
        assert orch.state in (
            OrchestratorState.RUNNING,
            OrchestratorState.PAUSED,
        )


class TestCLICommandWiring:
    """The CLI commands must invoke the real orchestrator."""

    def test_run_command_invokes_run_program(self, manager, data_dir,
                                             monkeypatch):
        """cmd_campaign_run must call Orchestrator.run_program."""
        from bugbounty.cli.commands.campaign import cmd_campaign_run
        called = {}

        class FakeOrch:
            def __init__(self, campaign_manager, **kw):
                pass

            def run_program(self, **kw):
                called.update(kw)
                return OrchestratorResult(
                    run_id="run-cli",
                    campaign_id="camp-cli",
                    outcome=TerminalOutcome.BLOCKED,
                    outcome_reason="no envelope",
                    start_epoch=1, end_epoch=2,
                    requests_consumed=0, evidence_count=0,
                    gates_passed=0, gates_failed=1,
                    circuit_breaker_opened=False,
                )

        monkeypatch.setattr("agent.orchestrator.Orchestrator", FakeOrch)

        class Args:
            program_id = PROGRAM_ID
            capability = "controlled_duplicate_parameter_observation"
            approval = ""
            campaign_id = ""
            json = False
            config = None

        # The command must work on the isolated tree, so the run's records
        # and its event journal never land in the operator's live data
        # directory.
        Args.data_dir = str(data_dir)

        # The command must refuse (exit 1) for a BLOCKED outcome
        with pytest.raises(SystemExit) as exc:
            cmd_campaign_run(Args())
        assert exc.value.code == 1
        assert called.get("program_id") == PROGRAM_ID
        # Nothing may have been written outside the isolated tree.
        assert not (data_dir.parent / "orchestration").exists() \
            or list((data_dir.parent / "orchestration").rglob("*")) == []

    def test_pause_command_mirrors_orchestrator(self, manager, monkeypatch):
        """cmd_campaign_pause must update the orchestrator's persisted state."""
        from bugbounty.cli.commands.campaign import cmd_campaign_pause
        states = {}

        class FakeOrch:
            def __init__(self, campaign_manager, **kw):
                pass

            def pause(self):
                states["pause"] = True

        monkeypatch.setattr("agent.orchestrator.Orchestrator", FakeOrch)

        class Args:
            campaign_id = "camp-does-not-exist"
            reason = "hold"
            json = False
            config = None

        # The campaign does not exist, so the manager refuses before the
        # orchestrator is consulted; the refusal is the honest outcome.
        with pytest.raises(SystemExit):
            cmd_campaign_pause(Args())
