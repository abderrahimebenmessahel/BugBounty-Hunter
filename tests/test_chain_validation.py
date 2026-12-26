"""Chain validation: four levels, unresolved hops, reproduction promotion."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.chain_hypothesis import ChainHypothesis, ChainStep  # noqa: E402
from agent.chain_validation import (  # noqa: E402
    ChainValidationError, EvidenceAuthority, RelationshipLevel,
    candidate_reference, finding_class_for, validate_chain)

CAP = "controlled_principal_object_observation"


def _steps(*, second_evidence=("evidence-billing",),
           second_state="observed") -> list:
    return [
        ChainStep(
            step_id="step-account", finding_id="finding-account",
            precondition="principal B is authenticated",
            transition_evidence=("evidence-account",),
            trust_boundary="tenant", attacker_capability="authenticated",
            privilege_change="read another principal's account",
            impact="authorization_context", state="observed"),
        ChainStep(
            step_id="step-billing", finding_id="finding-billing",
            precondition="the same route family is reachable",
            transition_evidence=second_evidence,
            trust_boundary="tenant", attacker_capability="authenticated",
            privilege_change="read another principal's invoices",
            impact="data_exposure", state=second_state),
    ]


def _chain(**overrides) -> ChainHypothesis:
    values = dict(
        chain_id="chain-w3-test",
        program_id="prog-w3",
        steps=tuple(_steps()),
        status="finding",
        confidence=0.7,
        alternative_explanations=("shared fixture data",),
        validation_plan=("reproduce under fresh authorizations",))
    values.update(overrides)
    return ChainHypothesis(**values)


def _evidence(**overrides) -> dict:
    values = dict(
        authority=EvidenceAuthority.RETAINED_OBSERVATION.value,
        status="supported",
        capability_id=CAP,
        requires_normalized_delta=True,
        normalized_delta=True,
    )
    values.update(overrides)
    return values


def _index(**overrides) -> dict:
    entries = {
        "evidence-account": _evidence(),
        "evidence-billing": _evidence(),
    }
    entries.update(overrides)
    return entries


def _reproduction(**overrides) -> dict:
    values = dict(
        status="SUPPORTED",
        outcome_id="vout-fixture-second-context",
        independent_execution=True,
        original_authorization_ids=["fixture-auth-run-1-a",
                                    "fixture-auth-run-1-b"],
        reproduction_authorization_ids=["fixture-auth-run-2-a",
                                        "fixture-auth-run-2-b"],
        comparator={"fields": ["normalized_body_digest"], "id": CAP},
        control={"verdict": "SAME"},
    )
    values.update(overrides)
    return values


def test_a_hop_without_evidence_stays_hypothetical() -> None:
    chain = _chain(steps=tuple(_steps(second_evidence=())))
    validation = validate_chain(chain, evidence=_index())
    assert validation.level is RelationshipLevel.HYPOTHETICAL
    assert any("no transition evidence" in reason
               for reason in validation.promotion_blockers)
    assert validation.hops[1].level is RelationshipLevel.HYPOTHETICAL


def test_an_unresolved_reference_stays_unresolved() -> None:
    chain = _chain(steps=tuple(_steps(second_evidence=("evidence-missing",))))
    validation = validate_chain(chain, evidence=_index())
    assert "evidence-missing" in validation.unresolved_transitions
    assert validation.level is RelationshipLevel.HYPOTHETICAL
    assert any("does not resolve" in reason
               for reason in validation.promotion_blockers)


@pytest.mark.parametrize("authority", [
    EvidenceAuthority.MODEL_INFERENCE.value,
    EvidenceAuthority.TEXTUAL_SIMILARITY.value,
    EvidenceAuthority.SHARED_FAMILY_LABEL.value,
])
def test_a_non_evidential_authority_never_supports_a_transition(
        authority: str) -> None:
    validation = validate_chain(
        _chain(),
        evidence=_index(**{"evidence-billing": _evidence(authority=authority)}))
    assert validation.level is RelationshipLevel.HYPOTHETICAL
    assert validation.hops[1].level is RelationshipLevel.HYPOTHETICAL
    assert any(authority in reason
               for reason in validation.promotion_blockers)


def test_a_model_originated_record_is_forced_to_model_inference() -> None:
    entry = _evidence(origin="model", model_provenance="provider:model")
    validation = validate_chain(
        _chain(), evidence=_index(**{"evidence-billing": entry}))
    assert validation.hops[1].authority == "model_inference"
    assert validation.level is RelationshipLevel.HYPOTHETICAL


def test_an_unsupported_validation_never_supports_a_transition() -> None:
    validation = validate_chain(
        _chain(),
        evidence=_index(**{"evidence-billing": _evidence(status="rejected")}))
    assert validation.level is RelationshipLevel.HYPOTHETICAL
    assert any("not validated as supported" in reason
               for reason in validation.promotion_blockers)


def test_knowing_without_a_delta_is_not_a_transition() -> None:
    entry = _evidence(normalized_delta=False, semantic_delta=False)
    validation = validate_chain(
        _chain(), evidence=_index(**{"evidence-billing": entry}))
    assert validation.level is RelationshipLevel.HYPOTHETICAL
    assert any("neither a normalized content delta" in reason
               for reason in validation.promotion_blockers)


def test_a_declared_semantic_delta_supports_an_owner_scoped_hop() -> None:
    # An owner-scoped violation is identical content under a declared
    # expectation: its delta is semantic, not a content difference.
    entry = _evidence(requires_normalized_delta=False,
                      normalized_delta=False, semantic_delta=True)
    validation = validate_chain(
        _chain(), evidence=_index(**{"evidence-billing": entry}))
    assert validation.level is RelationshipLevel.DEMONSTRATED


def test_all_observed_supported_hops_form_a_demonstrated_chain() -> None:
    validation = validate_chain(_chain(), evidence=_index())
    assert validation.level is RelationshipLevel.DEMONSTRATED
    assert validation.eligible_for_candidate is True
    assert validation.promotion_blockers == ()
    reference = candidate_reference(validation, _chain())
    assert reference.status.value == "candidate"
    assert reference.independently_validated is False
    assert reference.verification_reference == ""
    assert set(reference.evidence_ids) == {"evidence-account",
                                           "evidence-billing"}


def test_the_candidate_carries_the_comparison_references_it_rests_on() -> None:
    validation = validate_chain(_chain(), evidence=_index())
    reference = candidate_reference(
        validation, _chain(), comparison_ids=("cmp-one", "cmp-two"))
    assert reference.comparison_ids == ("cmp-one", "cmp-two")
    assert reference.status.value == "candidate"


def test_an_inferred_hop_caps_the_chain_at_a_supported_relationship() -> None:
    chain = _chain(steps=tuple(_steps(second_state="inferred")))
    validation = validate_chain(chain, evidence=_index())
    assert validation.level is RelationshipLevel.SUPPORTED
    assert validation.eligible_for_candidate is False
    with pytest.raises(ChainValidationError, match="demonstrated"):
        candidate_reference(validation, chain)


def test_a_second_context_that_reused_an_authorization_cannot_promote() -> None:
    chain = _chain()
    reproduction = _reproduction(
        reproduction_authorization_ids=["fixture-auth-run-1-b",
                                        "fixture-auth-run-2-b"])
    validation = validate_chain(chain, evidence=_index(),
                                reproduction=reproduction)
    assert validation.level is RelationshipLevel.DEMONSTRATED
    assert any("reused an original authorization" in reason
               for reason in validation.promotion_blockers)
    reference = candidate_reference(validation, chain)
    assert reference.independently_validated is False


def test_a_reproduction_without_a_control_cannot_promote() -> None:
    chain = _chain()
    validation = validate_chain(chain, evidence=_index(),
                                reproduction=_reproduction(control=None))
    assert validation.level is RelationshipLevel.DEMONSTRATED
    assert any("negative control did not hold" in reason
               for reason in validation.promotion_blockers)


def test_a_genuine_second_context_reproduces_the_finding() -> None:
    chain = _chain()
    validation = validate_chain(chain, evidence=_index(),
                                reproduction=_reproduction())
    assert validation.level is RelationshipLevel.INDEPENDENTLY_REPRODUCED
    assert validation.independently_reproduced is True
    reference = candidate_reference(validation, chain)
    assert reference.status.value == "candidate"
    assert reference.independently_validated is True
    assert reference.verification_reference == "vout-fixture-second-context"


def test_a_reproduction_cannot_promote_a_hypothetical_chain() -> None:
    chain = _chain(steps=tuple(_steps(second_evidence=("evidence-missing",))))
    validation = validate_chain(chain, evidence=_index(),
                                reproduction=_reproduction())
    assert validation.level is RelationshipLevel.HYPOTHETICAL
    assert any("cannot promote a chain" in reason
               for reason in validation.promotion_blockers)
    with pytest.raises(ChainValidationError):
        candidate_reference(validation, chain)


def test_the_top_rung_is_a_finding_never_a_confirmation() -> None:
    assert finding_class_for(
        RelationshipLevel.INDEPENDENTLY_REPRODUCED) == "finding"
    assert finding_class_for(
        RelationshipLevel.DEMONSTRATED) == "finding"
    assert finding_class_for(
        RelationshipLevel.SUPPORTED) == "candidate"
    assert finding_class_for(
        RelationshipLevel.HYPOTHETICAL) == "hypothesis"


def test_validation_refuses_a_mapping_instead_of_a_chain() -> None:
    with pytest.raises(ChainValidationError, match="ChainHypothesis"):
        validate_chain({"chain_id": "x"}, evidence={})
