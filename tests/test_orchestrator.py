"""Tests for the Master Orchestrator and agent roles.

Tests the orchestrator state machine, idempotent Start, Global Stop,
circuit breakers, terminal outcomes, and agent roles (Guardian, ReconBot,
ExploitBot, SolverBot) using local fixtures and mocks only.

No live network requests are made.
"""

from __future__ import annotations

import json
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

import pytest

from agent.orchestrator import (
    TerminalOutcome,
    CircuitBreakerState,
    CircuitBreaker,
    Orchestrator,
    OrchestratorConfig,
    OrchestratorResult,
)
from agent.orchestrator_state import (
    OrchestratorState,
    OrchestratorStateMachine,
    OrchestratorStateData,
    OrchestratorStateError,
    transition_allowed,
)
from agent.guardian import (
    Guardian,
    GuardianDecision,
    GuardianReason,
    GuardianVerdict,
)
from agent.recon_bot import ReconBot, ReconResult, AssetInfo
from agent.exploit_bot import ExploitBot, TestPlan, TestCandidate
from agent.solver_bot import SolverBot, FaultDiagnosis, FixResult


# -------------------------------------------------------------------
# Orchestrator State Machine Tests
# -------------------------------------------------------------------


class TestOrchestratorStateMachine:
    """Tests for the orchestrator state machine."""

    def test_initial_state_is_idle(self):
        sm = OrchestratorStateMachine()
        assert sm.state == OrchestratorState.IDLE

    def test_valid_transition_idle_to_starting(self):
        sm = OrchestratorStateMachine()
        sm.transition(OrchestratorState.STARTING)
        assert sm.state == OrchestratorState.STARTING

    def test_valid_transition_starting_to_running(self):
        sm = OrchestratorStateMachine()
        sm.transition(OrchestratorState.STARTING)
        sm.transition(OrchestratorState.RUNNING)
        assert sm.state == OrchestratorState.RUNNING

    def test_valid_transition_running_to_paused(self):
        sm = OrchestratorStateMachine()
        sm.transition(OrchestratorState.STARTING)
        sm.transition(OrchestratorState.RUNNING)
        sm.transition(OrchestratorState.PAUSED)
        assert sm.state == OrchestratorState.PAUSED

    def test_valid_transition_paused_to_running(self):
        sm = OrchestratorStateMachine()
        sm.transition(OrchestratorState.STARTING)
        sm.transition(OrchestratorState.RUNNING)
        sm.transition(OrchestratorState.PAUSED)
        sm.transition(OrchestratorState.RUNNING)
        assert sm.state == OrchestratorState.RUNNING

    def test_valid_transition_running_to_stopping(self):
        sm = OrchestratorStateMachine()
        sm.transition(OrchestratorState.STARTING)
        sm.transition(OrchestratorState.RUNNING)
        sm.transition(OrchestratorState.STOPPING)
        assert sm.state == OrchestratorState.STOPPING

    def test_valid_transition_stopping_to_stopped(self):
        sm = OrchestratorStateMachine()
        sm.transition(OrchestratorState.STARTING)
        sm.transition(OrchestratorState.RUNNING)
        sm.transition(OrchestratorState.STOPPING)
        sm.transition(OrchestratorState.STOPPED)
        assert sm.state == OrchestratorState.STOPPED

    def test_valid_transition_running_to_circuit_open(self):
        sm = OrchestratorStateMachine()
        sm.transition(OrchestratorState.STARTING)
        sm.transition(OrchestratorState.RUNNING)
        sm.transition(OrchestratorState.CIRCUIT_OPEN)
        assert sm.state == OrchestratorState.CIRCUIT_OPEN

    def test_valid_transition_circuit_open_to_recovering(self):
        sm = OrchestratorStateMachine()
        sm.transition(OrchestratorState.STARTING)
        sm.transition(OrchestratorState.RUNNING)
        sm.transition(OrchestratorState.CIRCUIT_OPEN)
        sm.transition(OrchestratorState.RECOVERING)
        assert sm.state == OrchestratorState.RECOVERING

    def test_valid_transition_recovering_to_running(self):
        sm = OrchestratorStateMachine()
        sm.transition(OrchestratorState.STARTING)
        sm.transition(OrchestratorState.RUNNING)
        sm.transition(OrchestratorState.CIRCUIT_OPEN)
        sm.transition(OrchestratorState.RECOVERING)
        sm.transition(OrchestratorState.RUNNING)
        assert sm.state == OrchestratorState.RUNNING

    def test_invalid_transition_idle_to_running(self):
        sm = OrchestratorStateMachine()
        with pytest.raises(OrchestratorStateError):
            sm.transition(OrchestratorState.RUNNING)

    def test_invalid_transition_idle_to_stopped(self):
        sm = OrchestratorStateMachine()
        with pytest.raises(OrchestratorStateError):
            sm.transition(OrchestratorState.STOPPED)

    def test_invalid_transition_stopped_to_running(self):
        sm = OrchestratorStateMachine()
        sm.transition(OrchestratorState.STARTING)
        sm.transition(OrchestratorState.RUNNING)
        sm.transition(OrchestratorState.STOPPING)
        sm.transition(OrchestratorState.STOPPED)
        with pytest.raises(OrchestratorStateError):
            sm.transition(OrchestratorState.RUNNING)

    def test_invalid_transition_paused_to_stopped(self):
        sm = OrchestratorStateMachine()
        sm.transition(OrchestratorState.STARTING)
        sm.transition(OrchestratorState.RUNNING)
        sm.transition(OrchestratorState.PAUSED)
        with pytest.raises(OrchestratorStateError):
            sm.transition(OrchestratorState.STOPPED)

    def test_transition_allowed_function(self):
        assert transition_allowed(OrchestratorState.IDLE, OrchestratorState.STARTING)
        assert not transition_allowed(OrchestratorState.IDLE, OrchestratorState.RUNNING)
        assert not transition_allowed(OrchestratorState.STOPPED, OrchestratorState.RUNNING)

    def test_thread_safety(self):
        sm = OrchestratorStateMachine()
        errors = []
        barrier = threading.Barrier(5)

        def worker():
            try:
                barrier.wait()
                for _ in range(100):
                    try:
                        sm.transition(OrchestratorState.STARTING)
                        sm.transition(OrchestratorState.RUNNING)
                        sm.transition(OrchestratorState.PAUSED)
                        sm.transition(OrchestratorState.RUNNING)
                        sm.transition(OrchestratorState.STOPPING)
                        sm.transition(OrchestratorState.STOPPED)
                    except OrchestratorStateError:
                        pass  # Expected when racing
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=worker) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors


# -------------------------------------------------------------------
# Terminal Outcome Tests
# -------------------------------------------------------------------


class TestTerminalOutcomes:
    """Tests for terminal outcome classification."""

    def test_terminal_outcome_values(self):
        assert TerminalOutcome.CONFIRMED_HIGH_CRITICAL == "confirmed_high_critical"
        assert TerminalOutcome.CANDIDATE_REQUIRES_VALIDATION == "candidate_requires_validation"
        assert TerminalOutcome.OTHER_CONFIRMED_FINDING == "other_confirmed_finding"
        assert TerminalOutcome.BLOCKED == "blocked"
        assert TerminalOutcome.NO_FINDING_WITHIN_TESTED_COVERAGE == "no_finding_within_tested_coverage"
        assert TerminalOutcome.ERROR == "error"
        assert TerminalOutcome.BUDGET_EXHAUSTED == "budget_exhausted"
        assert TerminalOutcome.STOPPED == "stopped"

    def test_all_outcomes_are_distinct(self):
        outcomes = [o.value for o in TerminalOutcome]
        assert len(outcomes) == len(set(outcomes))


# -------------------------------------------------------------------
# Circuit Breaker Tests
# -------------------------------------------------------------------


class TestCircuitBreaker:
    """Tests for circuit breaker state machine."""

    def test_circuit_breaker_states(self):
        assert CircuitBreakerState.CLOSED == "closed"
        assert CircuitBreakerState.OPEN == "open"
        assert CircuitBreakerState.HALF_OPEN == "half_open"

    def test_circuit_breaker_opens_after_failures(self):
        from agent.orchestrator import CircuitBreaker

        cb = CircuitBreaker(failure_threshold=3)
        assert cb.state == CircuitBreakerState.CLOSED

        cb.record_failure()
        assert cb.state == CircuitBreakerState.CLOSED

        cb.record_failure()
        assert cb.state == CircuitBreakerState.CLOSED

        cb.record_failure()
        assert cb.state == CircuitBreakerState.OPEN

    def test_circuit_breaker_resets_after_success(self):
        from agent.orchestrator import CircuitBreaker

        cb = CircuitBreaker(failure_threshold=3)
        cb.record_failure()
        cb.record_failure()
        cb.record_success()
        assert cb.state == CircuitBreakerState.CLOSED
        assert cb.failure_count == 0

    def test_circuit_breaker_half_open_after_timeout(self):
        from agent.orchestrator import CircuitBreaker

        cb = CircuitBreaker(failure_threshold=2, recovery_timeout=0.1)
        cb.record_failure()
        cb.record_failure()
        assert cb.state == CircuitBreakerState.OPEN

        time.sleep(0.15)
        assert cb.state == CircuitBreakerState.HALF_OPEN

    def test_circuit_breaker_closes_after_successful_half_open(self):
        from agent.orchestrator import CircuitBreaker

        cb = CircuitBreaker(failure_threshold=2, recovery_timeout=0.1)
        cb.record_failure()
        cb.record_failure()
        time.sleep(0.15)
        assert cb.state == CircuitBreakerState.HALF_OPEN

        cb.record_success()
        assert cb.state == CircuitBreakerState.CLOSED


# -------------------------------------------------------------------
# Guardian Tests
# -------------------------------------------------------------------


class TestGuardian:
    """Tests for the Guardian resource manager."""

    def test_guardian_rejects_missing_envelope(self):
        guardian = Guardian()
        decision = guardian.check_authorization(
            envelope=None,
            program_id="test",
            target_url="https://example.com",
        )
        assert decision.verdict == GuardianVerdict.REJECT
        assert decision.reason == GuardianReason.MISSING_AUTHORIZATION

    def test_guardian_rejects_expired_envelope(self):
        from agent.campaign_authorization_envelope import CampaignAuthorizationEnvelope

        guardian = Guardian()
        envelope = CampaignAuthorizationEnvelope(
            envelope_id="env-test",
            program_id="test",
            scope_fingerprint="fp-test",
            authorized_targets=("https://example.com",),
            allowed_capabilities=("controlled_duplicate_parameter_observation",),
            allowed_methods=("GET",),
            approval_binding="approval-test",
            authorization_provenance="provenance-test",
            expiration_epoch=int(time.time()) - 100,  # Expired
            max_total_requests=1,
            per_operation_max_requests=1,
            safety_policy=("no_crawling",),
            credential_policy="none",
            redirect_policy="refuse",
            target_selection_rule="explicit_target_set",
            snapshot_id="",
            operation_identity="op-test",
            issued_epoch=int(time.time()) - 200,
        )
        decision = guardian.check_authorization(
            envelope=envelope,
            program_id="test",
            target_url="https://example.com",
        )
        assert decision.verdict == GuardianVerdict.REJECT
        assert decision.reason == GuardianReason.EXPIRED_AUTHORIZATION

    def test_guardian_rejects_out_of_scope_target(self):
        from agent.campaign_authorization_envelope import CampaignAuthorizationEnvelope

        guardian = Guardian()
        envelope = CampaignAuthorizationEnvelope(
            envelope_id="env-test",
            program_id="test",
            scope_fingerprint="fp-test",
            authorized_targets=("https://example.com",),
            allowed_capabilities=("controlled_duplicate_parameter_observation",),
            allowed_methods=("GET",),
            approval_binding="approval-test",
            authorization_provenance="provenance-test",
            expiration_epoch=int(time.time()) + 3600,
            max_total_requests=1,
            per_operation_max_requests=1,
            safety_policy=("no_crawling",),
            credential_policy="none",
            redirect_policy="refuse",
            target_selection_rule="explicit_target_set",
            snapshot_id="",
            operation_identity="op-test",
            issued_epoch=int(time.time()),
        )
        decision = guardian.check_authorization(
            envelope=envelope,
            program_id="test",
            target_url="https://other.com",  # Not in authorized_targets
        )
        assert decision.verdict == GuardianVerdict.REJECT
        assert decision.reason == GuardianReason.SCOPE_VIOLATION

    def test_guardian_accepts_valid_authorization(self):
        from agent.campaign_authorization_envelope import CampaignAuthorizationEnvelope

        guardian = Guardian()
        envelope = CampaignAuthorizationEnvelope(
            envelope_id="env-test",
            program_id="test",
            scope_fingerprint="fp-test",
            authorized_targets=("https://example.com",),
            allowed_capabilities=("controlled_duplicate_parameter_observation",),
            allowed_methods=("GET",),
            approval_binding="approval-test",
            authorization_provenance="provenance-test",
            expiration_epoch=int(time.time()) + 3600,
            max_total_requests=1,
            per_operation_max_requests=1,
            safety_policy=("no_crawling",),
            credential_policy="none",
            redirect_policy="refuse",
            target_selection_rule="explicit_target_set",
            snapshot_id="",
            operation_identity="op-test",
            issued_epoch=int(time.time()),
        )
        decision = guardian.check_authorization(
            envelope=envelope,
            program_id="test",
            target_url="https://example.com",
        )
        assert decision.verdict == GuardianVerdict.ALLOW

    def test_guardian_rejects_stop_signal(self):
        from agent.campaign_authorization_envelope import CampaignAuthorizationEnvelope

        guardian = Guardian()
        guardian.stop()  # Set stop signal

        envelope = CampaignAuthorizationEnvelope(
            envelope_id="env-test",
            program_id="test",
            scope_fingerprint="fp-test",
            authorized_targets=("https://example.com",),
            allowed_capabilities=("controlled_duplicate_parameter_observation",),
            allowed_methods=("GET",),
            approval_binding="approval-test",
            authorization_provenance="provenance-test",
            expiration_epoch=int(time.time()) + 3600,
            max_total_requests=1,
            per_operation_max_requests=1,
            safety_policy=("no_crawling",),
            credential_policy="none",
            redirect_policy="refuse",
            target_selection_rule="explicit_target_set",
            snapshot_id="",
            operation_identity="op-test",
            issued_epoch=int(time.time()),
        )
        decision = guardian.check_authorization(
            envelope=envelope,
            program_id="test",
            target_url="https://example.com",
        )
        assert decision.verdict == GuardianVerdict.REJECT
        assert decision.reason == GuardianReason.STOP_REQUESTED


# -------------------------------------------------------------------
# ReconBot Tests
# -------------------------------------------------------------------


class TestReconBot:
    """Tests for the ReconBot agent."""

    def test_recon_bot_never_infers_authorization(self):
        bot = ReconBot()
        result = bot.discover_assets(
            program_id="test",
            scope_fingerprint="fp-test",
        )
        assert result.program_id == "test"
        assert result.scope_fingerprint == "fp-test"
        # Discovery never implies authorization
        assert not result.has_authorization

    def test_recon_bot_preserves_provenance(self):
        bot = ReconBot()
        result = bot.discover_assets(
            program_id="test",
            scope_fingerprint="fp-test",
        )
        assert result.source == "recon_bot"
        assert result.timestamp is not None


# -------------------------------------------------------------------
# ExploitBot Tests
# -------------------------------------------------------------------


class TestExploitBot:
    """Tests for the ExploitBot agent."""

    def test_exploit_bot_requires_authorization(self):
        bot = ExploitBot()
        plan = bot.create_test_plan(
            program_id="test",
            target_url="https://example.com",
            capability_id="controlled_duplicate_parameter_observation",
        )
        assert plan.status == "draft"
        assert not plan.is_executable

    def test_exploit_bot_never_expands_scope(self):
        bot = ExploitBot()
        plan = bot.create_test_plan(
            program_id="test",
            target_url="https://example.com",
            capability_id="controlled_duplicate_parameter_observation",
        )
        # Test plan only covers the specified target
        assert plan.target_url == "https://example.com"


# -------------------------------------------------------------------
# SolverBot Tests
# -------------------------------------------------------------------


class TestSolverBot:
    """Tests for the SolverBot agent."""

    def test_solver_bot_classifies_transient_failure(self):
        bot = SolverBot()
        diagnosis = bot.diagnose(
            error="Connection timeout",
            context={"campaign_id": "test"},
        )
        assert diagnosis.fault_type == "transient_network"
        assert diagnosis.is_retryable

    def test_solver_bot_classifies_authorization_failure(self):
        bot = SolverBot()
        diagnosis = bot.diagnose(
            error="EnvelopeError: expired",
            context={"campaign_id": "test"},
        )
        assert diagnosis.fault_type == "authorization_failure"
        assert not diagnosis.is_retryable

    def test_solver_bot_classifies_scope_violation(self):
        bot = SolverBot()
        diagnosis = bot.diagnose(
            error="ScopeViolation: out of scope",
            context={"campaign_id": "test"},
        )
        assert diagnosis.fault_type == "scope_violation"
        assert not diagnosis.is_retryable

    def test_solver_bot_never_weakens_safety(self):
        bot = SolverBot()
        fix = bot.suggest_fix(
            diagnosis=FaultDiagnosis(
                fault_type="scope_violation",
                is_retryable=False,
                description="Out of scope",
            ),
        )
        assert fix.requires_operator_approval
        assert not fix.can_auto_apply


# -------------------------------------------------------------------
# Orchestrator Integration Tests
# -------------------------------------------------------------------


class TestOrchestrator:
    """Tests for the Orchestrator."""

    def _make_orchestrator(self):
        """Create an Orchestrator with a mock CampaignManager."""
        from agent.campaign_manager import CampaignManager
        from scope_validator import ScopeValidator
        with tempfile.TemporaryDirectory() as tmpdir:
            data_dir = Path(tmpdir) / "data"
            for name in ("programs", "campaign", "campaigns", "campaign_manager"):
                (data_dir / name).mkdir(parents=True, exist_ok=True)
            cm = CampaignManager(
                programs_dir=str(data_dir / "programs"),
                observed_links_dir=str(data_dir / "campaign" / "observed_links"),
                campaigns_dir=str(data_dir / "campaigns"),
                registry_dir=str(data_dir / "campaign_manager"),
                scope_validator=ScopeValidator(),
            )
            return Orchestrator(cm)

    def test_orchestrator_initial_state(self):
        orch = self._make_orchestrator()
        assert orch.state == OrchestratorState.IDLE

    def test_orchestrator_has_run_id(self):
        orch = self._make_orchestrator()
        assert orch.run_id is not None

    def test_orchestrator_stop(self):
        orch = self._make_orchestrator()
        orch.stop()
        assert orch.state == OrchestratorState.STOPPED

    def test_orchestrator_pause_and_resume(self):
        orch = self._make_orchestrator()
        orch.pause()
        assert orch.state == OrchestratorState.PAUSED
        orch.resume()
        assert orch.state == OrchestratorState.RUNNING

    def test_orchestrator_recover(self):
        orch = self._make_orchestrator()
        orch.recover()
        # After recover, state should be valid
        assert orch.state in (
            OrchestratorState.IDLE,
            OrchestratorState.STOPPED,
            OrchestratorState.PAUSED,
        )
