"""The durable hypothesis ledger: identity, derivation, persistence, dedup."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.hypothesis_ledger import (  # noqa: E402
    HypothesisFamily, HypothesisLedger, HypothesisLedgerError,
    HypothesisRecord, HypothesisStatus, NextAction, NextStrategy,
    OutcomeKind, OutcomeRecord, Precondition, derive_hypothesis_id)


def _record(**overrides) -> HypothesisRecord:
    values = dict(
        hypothesis_id="",
        program_id="prog-w3",
        claim="the account route may return another principal's record",
        family=HypothesisFamily.AUTHORIZATION.value,
        capability_id="controlled_principal_object_observation",
        supporting_evidence=(),
        preconditions=(
            Precondition(name="two_principals", satisfied=True,
                         evidence_id="evidence-principal-pair"),
            Precondition(name="session_fresh", satisfied=True,
                         evidence_id="evidence-session"),
        ),
        missing_test_state=("the second principal is not yet attested",),
        alternative_explanations=("per-principal personalization",),
        falsification_conditions=(
            "a same-principal negative control differs by itself",),
        information_gain=4,
        request_cost=2,
        authorization_requirements=("operator_authorization",),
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
        reason="the normalized comparison produced a semantic delta")
    values.update(overrides)
    return OutcomeRecord(**values)


def test_identity_is_derived_from_the_question_not_assigned() -> None:
    record = _record()
    expected = derive_hypothesis_id(
        program_id="prog-w3",
        claim="the account route may return another principal's record",
        family="authorization",
        capability_id="controlled_principal_object_observation")
    assert record.hypothesis_id == expected
    with pytest.raises(HypothesisLedgerError, match="derived"):
        _record(hypothesis_id="hyp-manual")


def test_a_hypothesis_must_state_its_falsification_and_alternatives() -> None:
    with pytest.raises(HypothesisLedgerError, match="falsify"):
        _record(falsification_conditions=())
    with pytest.raises(HypothesisLedgerError, match="alternative"):
        _record(alternative_explanations=())


def test_a_claim_cannot_promote_itself_or_carry_a_credential() -> None:
    with pytest.raises(HypothesisLedgerError, match="promote"):
        _record(claim="confirmed: the account route is broken")
    with pytest.raises(HypothesisLedgerError, match="credential"):
        _record(claim="the route leaked password=hunter2 to the other user")


def test_a_satisfied_precondition_names_the_evidence_that_proved_it() -> None:
    with pytest.raises(HypothesisLedgerError, match="evidence"):
        Precondition(name="two_principals", satisfied=True)


def test_status_is_derived_from_outcomes_never_asserted() -> None:
    record = _record()
    assert record.status is HypothesisStatus.HYPOTHESIS
    supported = record.with_outcome(_delta())
    assert supported.status is HypothesisStatus.SUPPORTED
    assert supported.supporting_evidence == ("cmp-one", "cmp-two")
    refuted = record.with_outcome(OutcomeRecord(
        outcome=OutcomeKind.SAME.value, evidence_ids=("cmp-same",),
        operation_fingerprint="opfp-fedcba9876543210",
        comparator="principal_differential_v1", observed_epoch=1,
        reason="normalized-identical"))
    assert refuted.status is HypothesisStatus.REFUTED
    assert refuted.contradicting_evidence == ("cmp-same",)
    failed = record.with_outcome(OutcomeRecord(
        outcome=OutcomeKind.FAILED.value, observed_epoch=1,
        reason="the transport failed"))
    assert failed.status is HypothesisStatus.HYPOTHESIS, (
        "an execution that produced no evidence cannot refute a hypothesis")


def test_a_delta_outcome_requires_the_evidence_it_rests_on() -> None:
    with pytest.raises(HypothesisLedgerError, match="evidence"):
        OutcomeRecord(outcome=OutcomeKind.DELTA.value,
                      evidence_ids=(), observed_epoch=1)


def test_next_action_per_outcome_is_fixed() -> None:
    expected = {
        OutcomeKind.SAME.value: NextStrategy.RETIRE.value,
        OutcomeKind.DELTA.value: NextStrategy.REPRODUCE.value,
        OutcomeKind.INCONCLUSIVE.value: NextStrategy.ALTERNATIVE.value,
        OutcomeKind.BLOCKED.value: NextStrategy.REQUEST_AUTHORITY.value,
        OutcomeKind.FAILED.value: NextStrategy.REPAIR.value,
    }
    record = _record()
    assert record.next_action().strategy == NextStrategy.OBSERVE.value
    for outcome, strategy in expected.items():
        assert record.next_actions[outcome].strategy == strategy
        assert record.next_actions[outcome].outcome == outcome
    with pytest.raises(HypothesisLedgerError, match="strategy"):
        NextAction(outcome=OutcomeKind.DELTA.value,
                   strategy=NextStrategy.RETIRE.value)


def test_to_reference_uses_the_published_contract_and_refuses_an_overclaim() -> (
        None):
    record = _record()
    reference = record.to_reference()
    assert reference.status.value == "hypothesis"
    supported = record.with_outcome(_delta())
    # No attestation ids: the contract cannot carry "supported", so the ledger
    # publishes the honest inconclusive view rather than inventing attestations.
    assert supported.to_reference().status.value == "inconclusive"
    attested = HypothesisRecord.from_dict(dict(
        supported.to_dict(), attestation_ids=["attestation-one"],
        fingerprint=""))
    assert attested.to_reference().status.value == "supported"


def test_ledger_round_trip_preserves_identity_and_refuses_tampering(
        tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    record = _record().with_outcome(_delta())
    ledger.add(record)
    reloaded = HypothesisLedger.load(tmp_path)
    assert len(reloaded) == 1
    assert reloaded.get(record.hypothesis_id).fingerprint == record.fingerprint
    assert reloaded.is_executed("opfp-0123456789abcdef")
    path = tmp_path / HypothesisLedger.FILE_NAME
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["records"][0]["claim"] = "confirmed: a rewritten claim"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(HypothesisLedgerError, match="fingerprint|promote"):
        HypothesisLedger.load(tmp_path)


def test_an_operation_is_recorded_once_across_hypotheses(tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    first = _record()
    second = _record(claim="a different question about the same route")
    ledger.add(first)
    ledger.add(second)
    ledger.record_outcome(first.hypothesis_id, _delta())
    with pytest.raises(HypothesisLedgerError, match="already ran"):
        ledger.record_outcome(first.hypothesis_id, _delta(
            evidence_ids=("cmp-three",)))
    with pytest.raises(HypothesisLedgerError, match="already ran"):
        ledger.record_outcome(second.hypothesis_id, _delta(
            evidence_ids=("cmp-four",)))


def test_a_different_question_is_a_different_record_not_an_overwrite(
        tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    record = _record()
    ledger.add(record)
    other = _record(claim="a different claim entirely")
    assert other.hypothesis_id != record.hypothesis_id
    ledger.add(other)
    assert len(ledger) == 2
    assert ledger.get(record.hypothesis_id).claim == record.claim


def test_an_append_only_history_cannot_drop_a_recorded_outcome(
        tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    record = ledger.add(_record())
    advanced = ledger.record_outcome(record.hypothesis_id, _delta())
    assert len(advanced.outcome_history) == 1
    with pytest.raises(HypothesisLedgerError, match="append-only"):
        ledger.add(_record())
    extended = advanced.with_outcome(_delta(
        evidence_ids=("cmp-three",),
        operation_fingerprint="opfp-1111111111111111"))
    assert len(extended.outcome_history) == 2
    rewritten = HypothesisRecord.from_dict(dict(
        extended.to_dict(),
        outcome_history=[extended.outcome_history[1].to_dict()],
        fingerprint=""))
    with pytest.raises(HypothesisLedgerError, match="append-only"):
        ledger.add(rewritten)


def test_a_revision_cannot_drop_recorded_evidence(tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    base = ledger.add(_record(supporting_evidence=("cmp-manual",)))
    # A hypothesis-status record may carry a reference without an outcome, so
    # the revision is constructible; the ledger still refuses the dropped
    # evidence.
    with pytest.raises(HypothesisLedgerError, match="cannot drop"):
        ledger.add(HypothesisRecord.from_dict(dict(
            base.to_dict(), supporting_evidence=[], fingerprint="")))


def test_load_refuses_an_executed_index_without_its_outcome(
        tmp_path: Path) -> None:
    from agent.hypothesis_ledger import (
        _FINGERPRINT_DOMAIN, _digest, LEDGER_SCHEMA_VERSION)
    ledger = HypothesisLedger.load(tmp_path)
    record = ledger.add(_record())
    ledger.record_outcome(record.hypothesis_id, _delta())
    path = tmp_path / HypothesisLedger.FILE_NAME
    document = json.loads(path.read_text(encoding="utf-8"))
    # A valid record that no longer carries the outcome the index records.
    material = {key: value for key, value in document["records"][0].items()
                if key != "fingerprint"}
    material["outcome_history"] = []
    material["supporting_evidence"] = []
    material["contradicting_evidence"] = []
    document["records"][0] = dict(
        material,
        fingerprint="hypfp-" + _digest({
            "domain": _FINGERPRINT_DOMAIN, "material": material}))
    ledger_material = {
        "schema_version": LEDGER_SCHEMA_VERSION,
        "records": document["records"],
        "executed_operations": document["executed_operations"],
    }
    document.update(ledger_material)
    document["fingerprint"] = "ledgerfp-" + _digest({
        "domain": _FINGERPRINT_DOMAIN, "material": ledger_material})
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(HypothesisLedgerError, match="without its outcome"):
        HypothesisLedger.load(tmp_path)


def test_an_empty_ledger_loads_and_saves_atomically(tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    assert len(ledger) == 0
    ledger.save()
    assert (tmp_path / HypothesisLedger.FILE_NAME).exists()
    assert len(HypothesisLedger.load(tmp_path)) == 0
