"""The deterministic adaptive planner: selection, alternatives, restart dedup."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.adaptive_planner import (  # noqa: E402
    PlannerBudget, PlannerError, select_next_experiment)
from agent.hypothesis_ledger import (  # noqa: E402
    HypothesisFamily, HypothesisLedger, HypothesisRecord,
    NextAction, OutcomeKind, OutcomeRecord, Precondition)

CAPABILITY = "controlled_principal_object_observation"
ALTERNATIVE = "controlled_duplicate_binding_differential"


def _record(**overrides) -> HypothesisRecord:
    values = dict(
        hypothesis_id="",
        program_id="prog-w3",
        claim="the account route may return another principal's record",
        family=HypothesisFamily.AUTHORIZATION.value,
        capability_id=CAPABILITY,
        preconditions=(
            Precondition(name="two_principals", satisfied=True,
                         evidence_id="evidence-principal-pair"),
        ),
        alternative_explanations=("per-principal personalization",),
        falsification_conditions=(
            "a same-principal negative control differs by itself",),
        information_gain=4,
        request_cost=2,
        authorization_requirements=("operator_authorization",),
        next_actions={
            OutcomeKind.INCONCLUSIVE.value: NextAction(
                outcome=OutcomeKind.INCONCLUSIVE.value,
                strategy="alternative",
                capability_id=ALTERNATIVE,
                comparator="parameter_variant_v1",
                rationale="try a different input-binding capability",
                max_requests=1),
        },
    )
    values.update(overrides)
    return HypothesisRecord(**values)


def _delta(**overrides) -> OutcomeRecord:
    values = dict(
        outcome=OutcomeKind.DELTA.value,
        evidence_ids=("cmp-one", "cmp-two"),
        operation_fingerprint="opfp-0123456789abcdef",
        comparator="principal_differential_v1",
        observed_epoch=1_700_000_000,
        reason="a normalized semantic delta")
    values.update(overrides)
    return OutcomeRecord(**values)


def _budget(remaining: int = 10) -> PlannerBudget:
    return PlannerBudget(remaining_requests=remaining)


def _always(_: str) -> bool:
    return True


def test_the_first_experiment_is_the_direct_observation(tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    ledger.add(_record())
    decision = select_next_experiment(
        ledger, budget=_budget(), capability_available=_always,
        comparator_available=_always)
    assert decision.selected is not None
    assert decision.selected.strategy == "observe"
    assert decision.selected.capability_id == CAPABILITY
    assert decision.selected.requires_operator_authorization is True
    assert decision.selected.expected_information_gain == 4
    assert decision.no_request_issued is True


def test_a_same_outcome_retires_the_operation_instead_of_repeating_it(
        tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    record = ledger.add(_record())
    ledger.record_outcome(record.hypothesis_id, OutcomeRecord(
        outcome=OutcomeKind.SAME.value, evidence_ids=("cmp-same",),
        operation_fingerprint="opfp-fedcba9876543210",
        comparator="principal_differential_v1", observed_epoch=1,
        reason="normalized-identical"))
    decision = select_next_experiment(
        ledger, budget=_budget(), capability_available=_always,
        comparator_available=_always)
    assert decision.selected is None
    assert any(row["status"] == "retired" for row in decision.considered)


def test_an_inconclusive_outcome_selects_an_alternative_strategy(
        tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    record = ledger.add(_record())
    ledger.record_outcome(record.hypothesis_id, OutcomeRecord(
        outcome=OutcomeKind.INCONCLUSIVE.value, evidence_ids=(),
        operation_fingerprint="opfp-0011223344556677",
        comparator="principal_differential_v1", observed_epoch=1,
        reason="a denied response established only denial"))
    decision = select_next_experiment(
        ledger, budget=_budget(), capability_available=_always,
        comparator_available=_always)
    selected = decision.selected
    assert selected is not None
    assert selected.strategy == "alternative"
    assert selected.capability_id == ALTERNATIVE
    assert selected.capability_id != CAPABILITY
    assert selected.comparator == "parameter_variant_v1"


def test_an_unknown_precondition_blocks_the_experiment(tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    ledger.add(_record(preconditions=(
        Precondition(name="two_principals", satisfied=None,
                     detail="the second principal is not on record"),)))
    decision = select_next_experiment(
        ledger, budget=_budget(), capability_available=_always,
        comparator_available=_always)
    assert decision.selected is None
    row = decision.considered[0]
    assert row["status"] == "blocked"
    assert "two_principals is unknown" in row["reason"]


def test_a_blocked_outcome_is_an_operator_request_not_an_experiment(
        tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    record = ledger.add(_record())
    ledger.record_outcome(record.hypothesis_id, OutcomeRecord(
        outcome=OutcomeKind.BLOCKED.value, observed_epoch=1,
        reason="no authorization"))
    decision = select_next_experiment(
        ledger, budget=_budget(), capability_available=_always,
        comparator_available=_always)
    assert decision.selected is None
    assert decision.considered[0]["status"] == "blocked"


def test_a_budget_that_cannot_cover_the_cost_selects_nothing(
        tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    ledger.add(_record())
    decision = select_next_experiment(
        ledger, budget=PlannerBudget(remaining_requests=1),
        capability_available=_always, comparator_available=_always)
    assert decision.selected is None
    assert "budget" in decision.reason or any(
        "budget" in row["reason"] for row in decision.considered)


def test_an_ungradeable_capability_is_not_scheduled(tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    ledger.add(_record())
    decision = select_next_experiment(
        ledger, budget=_budget(), capability_available=_always,
        comparator_available=lambda _: False)
    assert decision.selected is None
    assert "comparator" in decision.considered[0]["reason"]


def test_selection_ranks_information_gain_per_request(tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    expensive = ledger.add(_record(
        claim="an expensive question", information_gain=5, request_cost=5))
    cheap = ledger.add(_record(
        claim="a cheap question", information_gain=4, request_cost=1))
    decision = select_next_experiment(
        ledger, budget=_budget(), capability_available=_always,
        comparator_available=_always)
    assert decision.selected is not None
    assert decision.selected.hypothesis_id == cheap.hypothesis_id
    assert decision.selected.hypothesis_id != expensive.hypothesis_id
    assert decision.selected.score == 4000


def test_selection_is_deterministic_and_stable_across_reload(
        tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    ledger.add(_record(claim="first question"))
    ledger.add(_record(claim="second question"))
    first = select_next_experiment(
        ledger, budget=_budget(), capability_available=_always,
        comparator_available=_always)
    reloaded = HypothesisLedger.load(tmp_path)
    second = select_next_experiment(
        reloaded, budget=_budget(), capability_available=_always,
        comparator_available=_always)
    assert first.selected.action_id == second.selected.action_id
    assert first.decision_id == second.decision_id


def test_an_executed_action_is_not_scheduled_after_restart(
        tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    record = ledger.add(_record())
    first = select_next_experiment(
        ledger, budget=_budget(), capability_available=_always,
        comparator_available=_always)
    action = first.selected
    assert action is not None
    # The caller records the exact action it executed.  Before the canonical
    # preparation path binds an opfp, the action's own id is the dedup key.
    ledger.record_outcome(record.hypothesis_id, _delta(
        operation_fingerprint=action.dedup_key))
    reloaded = HypothesisLedger.load(tmp_path)
    assert reloaded.is_executed(action.dedup_key)
    second = select_next_experiment(
        reloaded, budget=_budget(), capability_available=_always,
        comparator_available=_always)
    assert second.selected is not None
    assert second.selected.action_id != action.action_id
    assert second.selected.strategy == "reproduce"
    # The reproduction itself is recorded once; after that the chain is done
    # and no further duplicate experiment is scheduled.
    reloaded.record_outcome(record.hypothesis_id, OutcomeRecord(
        outcome=OutcomeKind.DELTA.value,
        evidence_ids=("cmp-reproduced-one", "cmp-reproduced-two"),
        operation_fingerprint=second.selected.dedup_key,
        comparator="independent_reproduction_v1",
        observed_epoch=1_700_000_001,
        reason="the second context reproduced the normalized delta"))
    third = select_next_experiment(
        HypothesisLedger.load(tmp_path), budget=_budget(),
        capability_available=_always, comparator_available=_always)
    assert third.selected is None
    assert any(row["status"] == "retired" for row in third.considered)


def test_an_alternative_that_repeats_the_executed_action_is_not_selected(
        tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    # The record declares the same capability the failed experiment used.
    record = ledger.add(_record(next_actions={
        OutcomeKind.INCONCLUSIVE.value: NextAction(
            outcome=OutcomeKind.INCONCLUSIVE.value,
            strategy="alternative",
            capability_id=CAPABILITY,
            comparator="principal_differential_v1",
            rationale="a repeat dressed as an alternative",
            max_requests=1)}))
    ledger.record_outcome(record.hypothesis_id, OutcomeRecord(
        outcome=OutcomeKind.INCONCLUSIVE.value,
        operation_fingerprint="opfp-0011223344556677",
        comparator="principal_differential_v1", observed_epoch=1,
        reason="no answer"))
    decision = select_next_experiment(
        ledger, budget=_budget(), capability_available=_always,
        comparator_available=_always)
    assert decision.selected is None
    assert any("repeats the executed" in row["reason"]
               for row in decision.considered)


def test_the_planner_refuses_a_non_experiment_strategy() -> None:
    from agent.adaptive_planner import ExperimentAction
    with pytest.raises(PlannerError, match="not schedulable"):
        ExperimentAction(
            action_id="act-0123456789abcdef",
            hypothesis_id="hyp-0123456789abcdef",
            program_id="prog-w3",
            capability_id=CAPABILITY,
            strategy="retire",
            request_cost=0)
