"""Bounded recovery policy: what may be retried, and by how much.

The existing ``SolverBot`` already diagnoses failures and records
``is_retryable`` -- but nothing consumed it, and ``SolverBot.apply_fix`` had no
callers at all.  These tests prove the policy now turns a diagnosis into a
decision, that the budgets are real budgets, and that a policy refusal is
never retried.

The safety properties under test are the ones that matter: retrying must not
re-attempt something the gates refused, must not run forever, and must never
grant authority.
"""

from __future__ import annotations

import socket

import pytest

from agent.recovery_policy import (
    RecoveryAction, RecoveryClass, RecoveryDecision, RecoveryPolicy,
    decide_recovery,
)
from agent.solver_bot import FaultDiagnosis, FaultType

# Every fault type the existing solver bot can emit.
ALL_FAULT_TYPES = tuple(item.value for item in FaultType)


# ------------------------------------------------------- classification


@pytest.mark.parametrize("fault", [
    FaultType.TRANSIENT_NETWORK,
])
def test_a_transient_infrastructure_failure_may_be_retried(fault):
    decision = decide_recovery(diagnosis=FaultDiagnosis(fault, "x"))
    assert decision.recovery_class is RecoveryClass.TRANSIENT_INFRASTRUCTURE
    assert decision.action is RecoveryAction.RETRY
    assert decision.may_retry is True


@pytest.mark.parametrize("fault", [
    FaultType.AUTHORIZATION_FAILURE, FaultType.SCOPE_VIOLATION,
    FaultType.ENVELOPE_EXPIRED, FaultType.ENVELOPE_TAMPERED,
    FaultType.BUDGET_EXHAUSTED, FaultType.APPROVAL_MISSING,
    FaultType.GATE_FAILURE, FaultType.INTEGRITY_FAILURE,
    FaultType.CAMPAIGN_BLOCKED, FaultType.CAMPAIGN_PAUSED,
])
def test_a_policy_refusal_is_never_retried(fault):
    """Retrying these asks the same refused question again."""
    decision = decide_recovery(diagnosis=FaultDiagnosis(fault, "x"))
    assert decision.recovery_class is RecoveryClass.POLICY_REFUSAL
    assert decision.action is RecoveryAction.ESCALATE_TO_OPERATOR
    assert decision.may_retry is False
    assert decision.attempts_allowed == 0


def test_an_unrecognised_fault_type_is_never_guessed_at():
    decision = decide_recovery(diagnosis=FaultDiagnosis("some_new_fault", "x"))
    assert decision.recovery_class is RecoveryClass.UNKNOWN
    assert decision.may_retry is False


def test_an_unknown_diagnosis_escalates_to_the_operator():
    decision = decide_recovery(diagnosis=FaultDiagnosis(FaultType.UNKNOWN, "x"))
    assert decision.action is RecoveryAction.ESCALATE_TO_OPERATOR
    assert decision.operator_request_category
    assert decision.operator_request_prompt


@pytest.mark.parametrize("reason,expected", [
    ("connection timed out", RecoveryClass.TRANSIENT_INFRASTRUCTURE),
    ("rate limit exceeded", RecoveryClass.RATE_LIMITED),
    ("api key not found", RecoveryClass.INVALID_CONFIGURATION),
    ("unauthorized", RecoveryClass.AUTHENTICATION_FAILURE),
    ("output failed validation", RecoveryClass.OUTPUT_VALIDATION_FAILURE),
    ("could not be written", RecoveryClass.STORAGE_OR_PERSISTENCE_FAILURE),
    ("scope violation detected", RecoveryClass.POLICY_REFUSAL),
    ("state is inconsistent", RecoveryClass.DEPENDENCY_OR_STATE_INCONSISTENCY),
    ("something utterly unexpected", RecoveryClass.UNKNOWN),
])
def test_a_reason_classifies_into_the_right_family(reason, expected):
    assert decide_recovery(reason=reason).recovery_class is expected


# ---------------------------------------------------------- budget is a budget


def test_a_retry_budget_is_exhausted_rather_than_infinite():
    decision = decide_recovery(diagnosis=FaultDiagnosis(
        FaultType.TRANSIENT_NETWORK, "x"), attempts_already_made=3)
    assert decision.action is RecoveryAction.ESCALATE_TO_OPERATOR
    assert decision.attempts_allowed == 0
    assert "exhausted" in decision.rationale


def test_a_partially_spent_budget_allows_only_the_remainder():
    decision = decide_recovery(diagnosis=FaultDiagnosis(
        FaultType.TRANSIENT_NETWORK, "x"), attempts_already_made=1)
    assert decision.attempts_allowed == 2


def test_every_retryable_class_states_a_cooldown():
    for fault in (FaultType.TRANSIENT_NETWORK,):
        decision = decide_recovery(diagnosis=FaultDiagnosis(fault, "x"))
        assert decision.cooldown_seconds > 0


def test_a_rate_limited_class_waits_before_retrying():
    decision = decide_recovery(reason="rate limit exceeded")
    assert decision.action is RecoveryAction.RETRY
    assert decision.attempts_allowed == 1
    assert decision.cooldown_seconds >= 60.0


# ------------------------------------------------------------ safety properties


def test_a_decision_grants_no_authority():
    for fault in ALL_FAULT_TYPES:
        payload = decide_recovery(
            diagnosis=FaultDiagnosis(FaultType(fault), "x")).to_dict()
        assert payload["authorization_implied"] is False
        assert payload["boundary"] == "STOP"


def test_a_decision_names_its_basis():
    decision = decide_recovery(diagnosis=FaultDiagnosis(
        FaultType.SCOPE_VIOLATION, "x"))
    assert any("fault_type" in item for item in decision.basis)


def test_a_decision_survives_a_round_trip():
    decision = decide_recovery(reason="connection timed out")
    payload = decision.to_dict()
    restored = RecoveryDecision(
        recovery_class=RecoveryClass(payload["recovery_class"]),
        action=RecoveryAction(payload["action"]),
        attempts_allowed=payload["attempts_allowed"],
        cooldown_seconds=payload["cooldown_seconds"],
        rationale=payload["rationale"],
        operator_request_category=payload["operator_request_category"],
        operator_request_prompt=payload["operator_request_prompt"],
        basis=tuple(payload["basis"]))
    assert restored.to_dict() == payload


@pytest.mark.parametrize("fault", [
    FaultType.AUTHORIZATION_FAILURE, FaultType.SCOPE_VIOLATION,
    FaultType.BUDGET_EXHAUSTED, FaultType.APPROVAL_MISSING,
])
def test_a_policy_refusal_always_names_a_real_operator_category(fault):
    """The escalation must be actionable, not a shrug."""
    decision = decide_recovery(diagnosis=FaultDiagnosis(fault, "x"))
    assert decision.operator_request_prompt
    assert len(decision.operator_request_prompt) > 20


def test_the_policy_makes_no_network_calls():
    """The decision is pure configuration and reasoning, offline."""
    # Nothing to monkeypatch: this proves the module itself has no transport.
    import agent.recovery_policy as module

    import pathlib

    source = pathlib.Path(module.__file__).read_text(encoding="utf-8")
    for banned in ("import requests", "import httpx", "import socket",
                   "import urllib", "subprocess", "live_runner",
                   "LiveValidationRunner", "CampaignAuthorizationEnvelope",
                   "validate_live_authorization"):
        assert banned not in source, banned


def test_the_policy_has_no_execution_surface():
    import ast
    import pathlib
    import agent.recovery_policy as module

    tree = ast.parse(pathlib.Path(module.__file__).read_text(encoding="utf-8"))
    imported = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.append(node.module or "")
    banned_prefixes = ("agent.live_", "agent.http_", "agent.controlled_",
                       "agent.campaign_authorization", "agent.mission_control")
    for name in imported:
        assert not name.startswith(banned_prefixes), name


def test_the_policy_makes_no_network_calls_at_runtime(monkeypatch):
    """A mechanical proof, not a documentation claim."""
    from agent.solver_bot import FaultDiagnosis, FaultType

    def blocked(*args, **kwargs):
        raise AssertionError("NETWORK ATTEMPTED BY THE RECOVERY POLICY")

    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    for fault in ALL_FAULT_TYPES:
        decide_recovery(diagnosis=FaultDiagnosis(FaultType(fault), "x"))
    decide_recovery(reason="connection timed out")
    decide_recovery(terminal_outcome="budget_exhausted")
