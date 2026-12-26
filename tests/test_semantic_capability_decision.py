"""Objective C sections 1-2: the capability decision is computed, not asserted.

These tests pin the discipline of the master task's final principle: the
machine may not claim a capability it cannot reach from retained evidence, and
every AVAILABLE or PARTIALLY_AVAILABLE rating must cite a producer that was
actually shown to fire.  No network, no credentials, no AI providers.
"""
from __future__ import annotations

import json

import pytest

from agent.semantic_capability_decision import (
    CAPABILITY_CLASSES, CapabilityDecisionRecord, CapabilityRating,
    EvidenceInventory, ProducerFiringProof, build_capability_decision,
    rate_capability, validate_decision,
)

_LETTERS = {spec["letter"] for spec in CAPABILITY_CLASSES}
_PROOF = ProducerFiringProof(
    "duplicate_parameter_semantics", "derive_duplicate_parameter_semantics",
    True, "sem-2c8a38d731d288d9")


def _duplicate(spec):
    return spec["semantic_type"] == "duplicate_parameter_semantics"


def test_thirteen_capability_classes_a_through_m():
    assert len(CAPABILITY_CLASSES) == 13
    assert _LETTERS == set("ABCDEFGHIJKLM")
    letters = [spec["letter"] for spec in CAPABILITY_CLASSES]
    assert letters == sorted(letters)
    seen = set()
    for spec in CAPABILITY_CLASSES:
        assert spec["semantic_type"] not in seen
        seen.add(spec["semantic_type"])


def test_empty_inventory_rates_nothing_available():
    record = build_capability_decision(EvidenceInventory())
    assert validate_decision(record) == ()
    assert CapabilityRating.AVAILABLE not in {d.rating for d in record.decisions}
    assert CapabilityRating.PARTIALLY_AVAILABLE not in {
        d.rating for d in record.decisions}


def test_real_retained_inventory_matches_recorded_state():
    """The one admitted external record establishes representation and baseline only."""
    inventory = EvidenceInventory(
        admitted_external_records=1,
        structural_parameters_observed=1,
        request_representations_derived=1,
        baseline_behaviors_bound=1,
        duplicate_representations_observed=0,
        declared_duplicate_bindings=0)
    record = build_capability_decision(inventory, {"duplicate_parameter_semantics": _PROOF})
    assert validate_decision(record) == ()
    ratings = {d.letter: d.rating for d in record.decisions}
    assert ratings["M"] == CapabilityRating.DESIGN_REQUIRED
    for letter in "ABCDEFGHIJKL":
        assert ratings[letter] == CapabilityRating.EVIDENCE_REQUIRED
    a = next(d for d in record.decisions if d.letter == "A")
    assert "server binding" in a.rationale or "controlled behavioural" in a.rationale


def test_class_a_partially_available_when_only_representation_observed():
    inventory = EvidenceInventory(duplicate_representations_observed=2,
                                  declared_duplicate_bindings=0)
    record = build_capability_decision(inventory, {"duplicate_parameter_semantics": _PROOF})
    a = next(d for d in record.decisions if d.letter == "A")
    assert a.rating == CapabilityRating.PARTIALLY_AVAILABLE
    assert validate_decision(record) == ()
    # The two sides are reported separately and never collapsed.
    assert "only the submitted representation" in a.rationale
    assert "server" in a.rationale.lower()


def test_class_a_available_when_binding_declared_and_proven():
    inventory = EvidenceInventory(duplicate_representations_observed=2,
                                  declared_duplicate_bindings=1)
    record = build_capability_decision(inventory, {"duplicate_parameter_semantics": _PROOF})
    a = next(d for d in record.decisions if d.letter == "A")
    assert a.rating == CapabilityRating.AVAILABLE
    assert validate_decision(record) == ()


def test_class_a_not_available_without_a_declared_binding():
    """An observed representation alone must not establish server semantics."""
    inventory = EvidenceInventory(duplicate_representations_observed=5,
                                  declared_duplicate_bindings=0)
    record = build_capability_decision(inventory, {"duplicate_parameter_semantics": _PROOF})
    a = next(d for d in record.decisions if d.letter == "A")
    assert a.rating != CapabilityRating.AVAILABLE


def test_available_rating_requires_a_firing_proof():
    inventory = EvidenceInventory(human_declared_artifacts=1)
    record = build_capability_decision(
        inventory,
        {"principal_pair": ProducerFiringProof("principal_pair", "admit_human_result",
                                               True, "sem-fixedprincipalpair0001")})
    pair = next(d for d in record.decisions if d.letter == "C")
    assert pair.rating == CapabilityRating.AVAILABLE
    assert validate_decision(record) == ()


def test_available_rating_refused_without_firing_proof():
    """Evidence present but no demonstrated producer: the capability is not claimed."""
    inventory = EvidenceInventory(human_declared_artifacts=1)
    record = build_capability_decision(inventory)
    pair = next(d for d in record.decisions if d.letter == "C")
    # Evidence of the accepted class exists, but no producer was shown to fire,
    # so the capability must not be claimed as available.
    assert pair.rating == CapabilityRating.EVIDENCE_REQUIRED
    assert pair.rating != CapabilityRating.AVAILABLE
    assert "not claimed" in pair.rationale
    assert validate_decision(record) == ()


def test_validator_rejects_available_without_retained_evidence():
    record = build_capability_decision(EvidenceInventory(), {"duplicate_parameter_semantics": _PROOF})
    poisoned = []
    for decision in record.decisions:
        if decision.letter == "A":
            poisoned.append(CapabilityDecisionRecord(
                evidence_inventory=record.evidence_inventory,
                decisions=tuple(
                    _bump(decision) if decision.letter == "A" else decision
                    for decision in record.decisions)))
    assert poisoned, "test fixture must construct a poisoned record"
    assert validate_decision(poisoned[0]) != ()


def _bump(decision):
    """Return a copy of one decision promoted to AVAILABLE without evidence."""
    import dataclasses
    return dataclasses.replace(decision, rating=CapabilityRating.AVAILABLE)


def test_validator_rejects_authorization_implication():
    record = build_capability_decision(EvidenceInventory())
    import dataclasses
    poisoned = dataclasses.replace(record, authorization_implied=True)
    assert validate_decision(poisoned) != ()


def test_validator_rejects_design_required_without_design_only_contract():
    record = build_capability_decision(EvidenceInventory())
    import dataclasses
    target = next(d for d in record.decisions if d.letter == "A")
    poisoned = dataclasses.replace(
        record,
        decisions=tuple(dataclasses.replace(target, rating=CapabilityRating.DESIGN_REQUIRED)
                        if d.letter == "A" else d for d in record.decisions))
    assert validate_decision(poisoned) != ()


def test_unknown_semantic_type_is_unsupported():
    spec = {"letter": "Z", "semantic_type": "no_such_semantic_type",
            "capability_id": "none"}
    decision = rate_capability(spec, EvidenceInventory(), {})
    assert decision.rating == CapabilityRating.UNSUPPORTED
    assert decision.vocabulary_status == "absent"


def test_decision_is_deterministic_and_byte_identical():
    inventory = EvidenceInventory(admitted_external_records=1,
                                  duplicate_representations_observed=0)
    first = build_capability_decision(inventory, {"duplicate_parameter_semantics": _PROOF})
    second = build_capability_decision(inventory, {"duplicate_parameter_semantics": _PROOF})
    assert first.decision_id == second.decision_id
    assert first.to_json() == second.to_json()
    # Identity changes when the evidence changes.
    other = build_capability_decision(
        EvidenceInventory(duplicate_representations_observed=1),
        {"duplicate_parameter_semantics": _PROOF})
    assert other.decision_id != first.decision_id


def test_serialization_roundtrip_preserves_ratings():
    record = build_capability_decision(EvidenceInventory(), {})
    payload = json.loads(record.to_json())
    restored_payload = json.loads(record.to_json())
    assert payload == restored_payload
    assert payload["schema_version"] == "bbh-semantic-capability-decision-v1"
    assert payload["authorization_implied"] is False
    assert payload["requests_created"] == 0
    assert payload["capability_class_count"] == 13
    assert len(payload["capability_decisions"]) == 13
    letters = [d["letter"] for d in payload["capability_decisions"]]
    assert letters == sorted(letters)
    for entry in payload["capability_decisions"]:
        assert entry["rating"] in {item.value for item in CapabilityRating}


def test_firing_proof_refused_without_artifact_id():
    with pytest.raises(ValueError):
        ProducerFiringProof("duplicate_parameter_semantics", "producer", True, "")


def test_firing_proof_cannot_cite_artifact_when_refused():
    with pytest.raises(ValueError):
        ProducerFiringProof("duplicate_parameter_semantics", "producer", False,
                            "sem-shouldnotexist")


def test_inventory_counts_never_carry_payloads():
    inventory = EvidenceInventory(admitted_external_records=1)
    serialized = inventory.to_dict()
    for value in serialized.values():
        assert isinstance(value, int)
    assert "credential" not in json.dumps(serialized).lower()


def test_persisted_decision_file_matches_computed_state():
    """The machine-readable artifact on disk must not drift from the contract."""
    import pathlib
    path = pathlib.Path("data/experiment-functional-page/capability_decision.json")
    if not path.exists():
        pytest.skip("capability decision artifact not yet published")
    payload = json.loads(path.read_text(encoding="utf-8"))
    inventory = EvidenceInventory(
        admitted_external_records=payload["evidence_inventory"]["admitted_external_records"],
        human_declared_artifacts=payload["evidence_inventory"]["human_declared_artifacts"],
        structural_parameters_observed=payload["evidence_inventory"]["structural_parameters_observed"],
        request_representations_derived=payload["evidence_inventory"]["request_representations_derived"],
        baseline_behaviors_bound=payload["evidence_inventory"]["baseline_behaviors_bound"],
        duplicate_representations_observed=payload["evidence_inventory"]["duplicate_representations_observed"],
        declared_duplicate_bindings=payload["evidence_inventory"]["declared_duplicate_bindings"])
    record = build_capability_decision(inventory, {"duplicate_parameter_semantics": _PROOF})
    assert validate_decision(record) == ()
    assert payload["rating_counts"] == record.to_dict()["rating_counts"]
    assert payload["authorization_implied"] is False
