"""Executable runbooks: every family, and the hard no-retry rule.

The live sprint showed that a rate-window fault and an expired authorization
both reached an operator inbox with only prose to distinguish them.  These
tests drive the engine that decides the difference, and they assert the two
properties that keep autonomy safe:

* a policy refusal -- authorization, scope, approval, envelope, budget -- is
  never classified as transient and never retried, even when the reason text
  also contains a retryable word;
* the only automatic repairs are bounded and named, and a live lease or a
  missing durable marker escalates instead of being worked around.

Offline throughout.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.solver_runbooks import (  # noqa: E402
    PROHIBITED_REPAIRS, RUNBOOKS, CircuitBreaker, CircuitState,
    FaultObservation, RepairAction, RunbookEngine, RunbookFamily,
    RunbookDecision, runbook_definition, validate_runbook_contract,
)


@pytest.fixture
def engine() -> RunbookEngine:
    return RunbookEngine()


# ---------------------------------------------------------------------------
# 1. The runbook standard
# ---------------------------------------------------------------------------


def test_every_required_family_has_a_complete_runbook():
    required = {
        RunbookFamily.RATE_WINDOW, RunbookFamily.SESSION_EXPIRED,
        RunbookFamily.ENVELOPE_REFRESH,
        RunbookFamily.STALE_ROOTS_LOST_APPROVALS,
        RunbookFamily.WORKER_LEASE_CRASH, RunbookFamily.LEDGER_STATE_MISMATCH,
        RunbookFamily.EVIDENCE_CORRUPTION,
        RunbookFamily.DUPLICATE_CIRCUIT_BREAKER,
    }
    assert required <= set(RUNBOOKS)
    for family in required:
        definition = runbook_definition(family)
        assert definition.detection and definition.diagnosis
        assert definition.permitted_repairs and definition.validation
        assert definition.escalation and definition.stop_conditions
        assert not set(a.value for a in definition.permitted_repairs) \
            & set(PROHIBITED_REPAIRS)


def test_the_runbook_contract_self_check_holds():
    assert validate_runbook_contract() == ()


def test_a_decision_carries_no_authority():
    decision = RunbookEngine().decide(FaultObservation(
        reason="rate window", retry_after=5.0))
    payload = decision.to_dict()
    assert payload["authorization_implied"] is False
    assert payload["boundary"] == "STOP"
    assert isinstance(decision, RunbookDecision)


# ---------------------------------------------------------------------------
# 2. Policy failures are never retried
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("reason", [
    "the target is not in the program's scope",
    "authorization refused: envelope does not cover this asset",
    "approval not recorded for this exact operation",
    "the envelope budget is exhausted",
    "the credential reference is not bound to this program",
    "the method is not in the envelope",
    "capability is not registered",
])
def test_a_policy_failure_never_becomes_a_retry(engine, reason):
    decision = engine.decide(FaultObservation(reason=reason,
                                              retry_after=30.0))
    assert decision.action not in (RepairAction.RETRY_BOUNDED,
                                   RepairAction.WAIT_RETRY_AFTER)
    assert decision.family in (RunbookFamily.POLICY_REFUSAL,
                               RunbookFamily.SESSION_EXPIRED,
                               RunbookFamily.ENVELOPE_REFRESH)
    assert decision.auto_applicable is False
    if decision.family is RunbookFamily.POLICY_REFUSAL:
        assert decision.action is RepairAction.STOP and decision.stop is True


def test_a_policy_failure_wins_over_a_retryable_word_in_the_same_reason(
        engine):
    """The live defect shape: a rate-limit message that also says the
    authorization is missing must not be retried as a transient fault."""
    decision = engine.decide(FaultObservation(
        reason="429 too many requests, and the authorization is missing",
        retry_after=10.0))
    assert decision.action is RepairAction.STOP
    assert decision.family is RunbookFamily.POLICY_REFUSAL


def test_the_scheduler_facade_carries_the_runbook_into_its_journal(tmp_path):
    """The live `rate_time_base_mismatch` repair is a rate wait, not a policy
    stop, even though its reason mentions preserved budget accounting."""
    from agent.scheduler_bots import SchedulerBots

    bots = SchedulerBots(tmp_path, "camp-runbook-facade")
    result = bots.repair(
        failure_class="rate_time_base_mismatch",
        reason=("persisted rate timestamps came from a non-epoch clock and "
                "were unrecoverable after a reboot; a cooldown was applied "
                "and the budget accounting preserved"),
        asset="example.com",
        capability_id="controlled_duplicate_parameter_observation")
    assert result["runbook"] == "rate_window"
    assert result["runbook_action"] == "wait_retry_after"
    assert result["runbook_stop"] is False

    expired = bots.repair(
        failure_class="authorization_invalid_or_stale",
        reason="envelope expired at epoch 1793601448",
        asset="example.com",
        capability_id="controlled_duplicate_parameter_observation")
    assert expired["runbook"] == "envelope_refresh"
    assert expired["runbook_action"] == "request_envelope_refresh"
    assert expired["runbook_auto_applicable"] is False


def test_a_policy_refusal_cannot_be_disguised_as_a_stale_root(engine):
    decision = engine.decide(FaultObservation(
        reason="scope violation: a lost approval cannot be rebuilt here",
        failure_class="scope_or_policy_blocked",
        durable_marker_present=True))
    assert decision.family is RunbookFamily.POLICY_REFUSAL
    assert decision.action is RepairAction.STOP
    assert decision.auto_applicable is False


# ---------------------------------------------------------------------------
# 3. Rate windows and transient transport
# ---------------------------------------------------------------------------


def test_a_bounded_rate_window_waits_and_spends_one_deferral(engine):
    decision = engine.decide(FaultObservation(
        reason="rate window permits its one request", failure_class="rate_window",
        retry_after=12.5))
    assert decision.family is RunbookFamily.RATE_WINDOW
    assert decision.action is RepairAction.WAIT_RETRY_AFTER
    assert decision.allowed and decision.auto_applicable
    assert decision.retry_after == 12.5
    assert decision.attempts_remaining == 3


def test_an_absent_or_absurd_retry_after_stops(engine):
    for observation in (
            FaultObservation(reason="rate window", retry_after=0.0),
            FaultObservation(reason="rate window", retry_after=-1.0),
            FaultObservation(reason="rate window", retry_after=999999.0)):
        decision = engine.decide(observation)
        assert decision.action is RepairAction.STOP
        assert decision.stop is True


def test_a_durable_deferral_waits_without_an_invented_duration(engine):
    decision = engine.decide(FaultObservation(
        reason="rate window permits its one request after the durable epoch",
        failure_class="rate_window", durable_deferral_present=True))
    assert decision.action is RepairAction.WAIT_RETRY_AFTER
    assert decision.retry_after == 0.0
    assert decision.auto_applicable is True


def test_the_rate_budget_is_bounded(engine):
    decision = engine.decide(FaultObservation(
        reason="rate window", retry_after=5.0, attempts=3))
    assert decision.action is RepairAction.STOP
    assert decision.auto_applicable is False


def test_a_transient_transport_fault_is_bounded(engine):
    decision = engine.decide(FaultObservation(
        reason="connection reset before the request was sent"))
    assert decision.family is RunbookFamily.TRANSIENT_TRANSPORT
    assert decision.action is RepairAction.RETRY_BOUNDED
    assert decision.auto_applicable is True
    exhausted = engine.decide(FaultObservation(
        reason="connection reset", attempts=2))
    assert exhausted.action is RepairAction.STOP


def test_a_non_idempotent_operation_that_may_have_been_sent_is_not_retried(
        engine):
    decision = engine.decide(FaultObservation(
        reason="connection reset", operation_may_have_been_sent=True,
        operation_idempotent=False))
    assert decision.action is RepairAction.STOP
    assert decision.stop is True
    idempotent = engine.decide(FaultObservation(
        reason="connection reset", operation_may_have_been_sent=True,
        operation_idempotent=True))
    assert idempotent.action is RepairAction.RETRY_BOUNDED


# ---------------------------------------------------------------------------
# 4. Sessions and envelopes
# ---------------------------------------------------------------------------


def test_an_expired_session_asks_for_a_reference_not_a_retry(engine):
    decision = engine.decide(FaultObservation(
        reason="the session expired", credential_state="expired"))
    assert decision.family is RunbookFamily.SESSION_EXPIRED
    assert decision.action is RepairAction.REQUEST_REAUTHENTICATION
    assert decision.requires_operator is True
    assert decision.auto_applicable is False


def test_an_expired_envelope_requests_a_fresh_issuance(engine):
    decision = engine.decide(FaultObservation(
        reason="envelope expired", envelope_state="expired"))
    assert decision.family is RunbookFamily.ENVELOPE_REFRESH
    assert decision.action is RepairAction.REQUEST_ENVELOPE_REFRESH
    assert decision.requires_operator is True
    assert decision.auto_applicable is False


def test_an_expired_authorization_text_without_a_state_still_refreshes(engine):
    decision = engine.decide(FaultObservation(
        reason="the authorization expired at epoch 1793601448"))
    assert decision.family is RunbookFamily.ENVELOPE_REFRESH
    assert decision.action is RepairAction.REQUEST_ENVELOPE_REFRESH


def test_a_tampered_envelope_is_a_stop(engine):
    decision = engine.decide(FaultObservation(
        reason="envelope fingerprint mismatch", envelope_state="tampered"))
    assert decision.family is RunbookFamily.POLICY_REFUSAL
    assert decision.action is RepairAction.STOP


# ---------------------------------------------------------------------------
# 5. Stale roots and lost approvals
# ---------------------------------------------------------------------------


def test_a_stale_root_rebuilds_only_from_a_durable_marker(engine):
    with_marker = engine.decide(FaultObservation(
        reason="stale root for the recorded approval", root_present=False,
        durable_marker_present=True))
    assert with_marker.family is RunbookFamily.STALE_ROOTS_LOST_APPROVALS
    assert with_marker.action is RepairAction.REBUILD_FROM_DURABLE_MARKERS
    assert with_marker.auto_applicable is True
    without = engine.decide(FaultObservation(
        reason="stale root for the recorded approval", root_present=False))
    assert without.action is RepairAction.REBUILD_FROM_DURABLE_MARKERS
    assert without.auto_applicable is False and without.stop is True


# ---------------------------------------------------------------------------
# 6. Worker leases
# ---------------------------------------------------------------------------


def test_a_live_lease_stops_and_a_dead_lease_is_reclaimed(engine):
    live = engine.decide(FaultObservation(lease_state="live"))
    assert live.family is RunbookFamily.WORKER_LEASE_CRASH
    assert live.action is RepairAction.STOP and live.stop is True
    dead = engine.decide(FaultObservation(lease_state="dead"))
    assert dead.action is RepairAction.RECLAIM_STALE_LEASE
    assert dead.auto_applicable is True
    stale = engine.decide(FaultObservation(lease_state="stale"))
    assert stale.action is RepairAction.RECLAIM_STALE_LEASE


def test_a_torn_lease_is_never_overwritten(engine):
    decision = engine.decide(FaultObservation(lease_state="torn"))
    assert decision.action is RepairAction.QUARANTINE_LEASE_RECORD
    assert decision.auto_applicable is False and decision.stop is True


# ---------------------------------------------------------------------------
# 7. Ledger/state mismatch and evidence corruption
# ---------------------------------------------------------------------------


def test_a_ledger_that_names_a_retention_is_reconciled(engine):
    decision = engine.decide(FaultObservation(
        state_claims_executed=False, ledger_claims_retention=True))
    assert decision.family is RunbookFamily.LEDGER_STATE_MISMATCH
    assert decision.action is RepairAction.RECONCILE_LEDGER_STATE
    assert decision.auto_applicable is True


def test_a_ledger_that_names_no_retention_is_not_invented(engine):
    decision = engine.decide(FaultObservation(
        state_claims_executed=True, ledger_claims_retention=False))
    assert decision.action is RepairAction.RECONCILE_LEDGER_STATE
    assert decision.auto_applicable is False and decision.stop is True


def test_a_missing_ledger_root_stops(engine):
    decision = engine.decide(FaultObservation(
        state_claims_executed=False, ledger_claims_retention=True,
        root_present=False))
    assert decision.stop is True and decision.auto_applicable is False


def test_corrupt_evidence_is_quarantined_not_reconciled(engine):
    decision = engine.decide(FaultObservation(
        evidence_readable=False, state_claims_executed=True,
        ledger_claims_retention=True))
    assert decision.family is RunbookFamily.EVIDENCE_CORRUPTION
    assert decision.action is RepairAction.QUARANTINE_EVIDENCE
    assert decision.auto_applicable is True


# ---------------------------------------------------------------------------
# 8. Duplicates, breaker, and the unknown
# ---------------------------------------------------------------------------


def test_a_duplicate_identity_is_refused(engine):
    decision = engine.decide(FaultObservation(duplicate_identity=True))
    assert decision.family is RunbookFamily.DUPLICATE_CIRCUIT_BREAKER
    assert decision.action is RepairAction.REFUSE_DUPLICATE
    assert decision.auto_applicable is True


def test_repeated_identical_failures_trip_the_breaker(engine):
    decision = engine.decide(FaultObservation(consecutive_failures=3,
                                              breaker_threshold=3))
    assert decision.action is RepairAction.TRIP_CIRCUIT_BREAKER
    assert decision.stop is True and decision.requires_operator is True


def test_an_unclassified_failure_stops(engine):
    decision = engine.decide(FaultObservation(reason="something new happened"))
    assert decision.family is RunbookFamily.UNKNOWN
    assert decision.action is RepairAction.STOP
    assert decision.auto_applicable is False


def test_the_breaker_opens_half_opens_and_closes():
    clock = [0.0]
    breaker = CircuitBreaker(threshold=2, cooldown_seconds=30.0,
                             current_epoch=lambda: clock[0])
    assert breaker.allow("op") is True
    assert breaker.record_failure("op") == CircuitState.CLOSED.value
    assert breaker.record_failure("op") == CircuitState.OPEN.value
    assert breaker.allow("op") is False
    clock[0] = 31.0
    assert breaker.allow("op") is True
    assert breaker.state_of("op") == CircuitState.HALF_OPEN.value
    breaker.record_success("op")
    assert breaker.state_of("op") == CircuitState.CLOSED.value


def test_the_breaker_key_set_is_bounded():
    breaker = CircuitBreaker(threshold=2, max_keys=2)
    breaker.record_failure("a")
    breaker.record_failure("b")
    breaker.record_failure("c")
    # The oldest closed circuit is evicted; no unbounded growth.
    assert len(breaker._circuits) <= 2
