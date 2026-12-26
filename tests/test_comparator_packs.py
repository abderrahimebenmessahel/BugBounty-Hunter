"""Deterministic comparator packs: expectation, control, ownership, eligibility."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.comparison_registry import (  # noqa: E402
    ComparisonContext, PackClassification, evaluate_comparison_pack,
    pack_for)
from agent.semantic_contracts import (  # noqa: E402
    ResourceOwnership, ResourceProvisioning, ResourceReference,
    ResourceState, classify_public_response)

CAP = "controlled_principal_object_observation"
TARGET = "https://api.example.test/api/accounts/alice"


def _resource(*, principal: str = "alice",
              ownership: ResourceOwnership = ResourceOwnership.OWNER_SPECIFIC,
              reference: str = "evidence-alice") -> ResourceReference:
    return ResourceReference(
        resource_id="resource-account-alice",
        resource_type="account",
        ownership=ownership,
        populated_state=ResourceState.POPULATED,
        program_id="prog-w3",
        principal_ref=principal,
        source_reference=reference,
        provisioning=ResourceProvisioning.UNKNOWN)


def _classify(*, status: int = 200, length: int = 120,
              markers=("json_payload",), resource=None):
    return classify_public_response(
        status_code=status, body_length=length,
        structural_markers=markers, resource=resource).to_dict()


def _obs(*, capability: str = CAP, target: str = TARGET,
         digest: str = "a" * 64, raw: str = "r" * 64, status: int = 200,
         length: int = 120, markers=("json_payload",),
         auth: str = "lauth-a", ref: str = "credential-ref-a",
         evidence: str = "evidence-a", classification=None,
         provenance=None) -> dict:
    return {
        "evidence_id": evidence,
        "capability_id": capability,
        "target_url": target,
        "normalized_body_digest": digest,
        "body_digest": raw,
        "body_length": length,
        "response_status": status,
        "status_code": status,
        "authorization_id": auth,
        "credential_reference": ref,
        "structural_markers": list(markers),
        "content_type": "application/json",
        "semantic_classification": (
            classification if classification is not None
            else _classify(status=status, length=length, markers=markers)),
        "application_provenance": (
            provenance if provenance is not None else {
                "source_evidence": evidence,
                "extraction_method": "authorized_operation",
                "confidence": 1.0,
                "eligibility_reason": "the program evidence named this input"}),
    }


def _owner_observations():
    resource = _resource()
    baseline = _obs(evidence="evidence-alice", auth="lauth-alice",
                    ref="credential-ref-alice",
                    classification=_classify(resource=resource))
    variant = _obs(evidence="evidence-bob", auth="lauth-bob",
                   ref="credential-ref-bob",
                   classification=_classify(resource=resource))
    control_a = _obs(evidence="evidence-control-a", auth="lauth-alice-1",
                     ref="credential-ref-alice",
                     classification=_classify(resource=resource))
    control_b = _obs(evidence="evidence-control-b", auth="lauth-alice-2",
                     ref="credential-ref-alice",
                     classification=_classify(resource=resource))
    return baseline, variant, control_a, control_b


def _pack(baseline, variant, control_a, control_b, expectation,
          context=None):
    return evaluate_comparison_pack(
        baseline=baseline, variant=variant,
        control_baseline=control_a, control_variant=control_b,
        expectation=expectation, context=context)


def test_a_comparison_must_declare_what_must_be_true() -> None:
    baseline, variant, control_a, control_b = _owner_observations()
    result = _pack(baseline, variant, control_a, control_b, "digest_differs")
    assert result.classification == PackClassification.INVALID.value
    assert "must declare" in result.reason


def test_the_pack_registry_is_closed_and_named() -> None:
    assert pack_for(CAP) is not None
    assert pack_for("controlled_reflection_context_observation") is None


def test_owner_scoped_identical_content_is_a_semantic_candidate() -> None:
    baseline, variant, control_a, control_b = _owner_observations()
    result = _pack(baseline, variant, control_a, control_b, "owner_scoped")
    assert result.classification == PackClassification.CANDIDATE.value
    assert result.treatment.verdict == "SAME", (
        "the candidate rests on the declared owner scope, not on a digest "
        "difference")
    assert result.control.verdict == "SAME"
    assert result.eligible_for_reproduction is True
    assert result.second_context_requirement
    reference = result.reference
    assert reference is not None
    assert reference.outcome.value == "different"
    assert reference.fields == ("ownership_specificity",)
    assert reference.comparator == "principal_differential_v1"


def test_owner_scoped_denial_is_expected_not_a_finding() -> None:
    baseline, variant, control_a, control_b = _owner_observations()
    variant["response_status"] = 403
    variant["status_code"] = 403
    variant["body_length"] = 60
    variant["structural_markers"] = ["error_envelope", "json_payload"]
    variant["semantic_classification"] = _classify(
        status=403, length=60, markers=("error_envelope", "json_payload"))
    result = _pack(baseline, variant, control_a, control_b, "owner_scoped")
    assert result.classification == PackClassification.EXPECTED.value
    assert result.eligible_for_reproduction is False
    assert result.reference is None


def test_different_owner_scoped_content_cannot_establish_whose_data_it_is() -> (
        None):
    baseline, variant, control_a, control_b = _owner_observations()
    variant["normalized_body_digest"] = "b" * 64
    variant["semantic_classification"] = _classify(
        resource=_resource(principal="bob", reference="evidence-bob-own"))
    result = _pack(baseline, variant, control_a, control_b, "owner_scoped")
    assert result.classification == PackClassification.INCONCLUSIVE.value
    assert result.eligible_for_reproduction is False


def test_a_variant_that_must_be_denied_but_reads_owner_content_is_candidate() -> (
        None):
    baseline, variant, control_a, control_b = _owner_observations()
    result = _pack(baseline, variant, control_a, control_b, "variant_denied")
    assert result.classification == PackClassification.CANDIDATE.value
    assert result.reference.fields == ("access_decision",)


def test_a_variant_that_must_be_denied_but_reads_generic_content_is_not() -> (
        None):
    baseline, variant, control_a, control_b = _owner_observations()
    variant["semantic_classification"] = _classify(
        resource=_resource(principal="", ownership=ResourceOwnership.GENERIC,
                           reference="evidence-generic"))
    result = _pack(baseline, variant, control_a, control_b, "variant_denied")
    assert result.classification == PackClassification.INCONCLUSIVE.value
    assert "2xx is not proof" in result.reason


def test_a_denied_baseline_has_no_permitted_side_to_compare() -> None:
    baseline, variant, control_a, control_b = _owner_observations()
    baseline["response_status"] = 403
    baseline["status_code"] = 403
    baseline["body_length"] = 60
    baseline["structural_markers"] = ["error_envelope", "json_payload"]
    baseline["semantic_classification"] = _classify(
        status=403, length=60, markers=("error_envelope", "json_payload"))
    result = _pack(baseline, variant, control_a, control_b, "variant_denied")
    assert result.classification == PackClassification.INVALID.value
    assert "baseline observation is itself denied" in result.reason


def test_a_variant_that_must_be_denied_and_is_denied_is_expected() -> None:
    baseline, variant, control_a, control_b = _owner_observations()
    variant["response_status"] = 401
    variant["status_code"] = 401
    variant["body_length"] = 40
    variant["structural_markers"] = ["error_envelope", "json_payload"]
    variant["semantic_classification"] = _classify(
        status=401, length=40, markers=("error_envelope", "json_payload"))
    result = _pack(baseline, variant, control_a, control_b, "variant_denied")
    assert result.classification == PackClassification.EXPECTED.value


def test_normalized_identical_content_is_not_a_candidate() -> None:
    public = _resource(principal="", ownership=ResourceOwnership.PUBLIC,
                       reference="evidence-notice")
    baseline = _obs(
        target="https://api.example.test/api/notices", raw="r" * 64,
        length=120, evidence="evidence-notice-a", auth="lauth-a",
        ref="credential-ref-a",
        classification=_classify(length=120, resource=public))
    variant = _obs(
        target="https://api.example.test/api/notices", raw="s" * 64,
        length=121, evidence="evidence-notice-b", auth="lauth-b",
        ref="credential-ref-b",
        classification=_classify(length=121, resource=public))
    control_a = _obs(
        target="https://api.example.test/api/notices", raw="t" * 64,
        length=120, evidence="evidence-control-a", auth="lauth-a-1",
        ref="credential-ref-a",
        classification=_classify(length=120, resource=public))
    control_b = _obs(
        target="https://api.example.test/api/notices", raw="u" * 64,
        length=122, evidence="evidence-control-b", auth="lauth-a-2",
        ref="credential-ref-a",
        classification=_classify(length=122, resource=public))
    result = _pack(baseline, variant, control_a, control_b,
                   "identical_expected")
    assert result.treatment.verdict == "SAME"
    assert result.classification == PackClassification.NO_SECURITY_DIFFERENCE.value
    assert result.eligible_for_reproduction is False
    assert result.reference is None


def test_a_real_normalized_delta_is_a_candidate_when_identity_is_expected() -> (
        None):
    public = _resource(principal="", ownership=ResourceOwnership.PUBLIC,
                       reference="evidence-notice")
    baseline = _obs(
        target="https://api.example.test/api/notices",
        digest="a" * 64, evidence="evidence-notice-a",
        classification=_classify(resource=public))
    variant = _obs(
        target="https://api.example.test/api/notices",
        digest="b" * 64, evidence="evidence-notice-b", auth="lauth-b",
        ref="credential-ref-b", classification=_classify(resource=public))
    control_a = _obs(
        target="https://api.example.test/api/notices",
        digest="a" * 64, evidence="evidence-control-a", auth="lauth-a-1",
        ref="credential-ref-a", classification=_classify(resource=public))
    control_b = _obs(
        target="https://api.example.test/api/notices",
        digest="a" * 64, evidence="evidence-control-b", auth="lauth-a-2",
        ref="credential-ref-a", classification=_classify(resource=public))
    result = _pack(baseline, variant, control_a, control_b,
                   "identical_expected")
    assert result.classification == PackClassification.CANDIDATE.value
    assert result.reference.fields == ("normalized_body_digest",)


def test_the_parameter_variant_pack_grades_two_input_variants() -> None:
    capability = "controlled_duplicate_parameter_observation"
    target = "https://api.example.test/api/search?q=a&q=b"
    public = _resource(principal="", ownership=ResourceOwnership.PUBLIC,
                       reference="evidence-search")
    variant_a = _obs(
        capability=capability, target=target, digest="a" * 64,
        evidence="evidence-variant-a", auth="lauth-a1",
        ref="credential-ref-a", classification=_classify(resource=public))
    variant_b = _obs(
        capability=capability, target=target, digest="b" * 64,
        evidence="evidence-variant-b", auth="lauth-a2",
        ref="credential-ref-a", classification=_classify(resource=public))
    control_a = _obs(
        capability=capability, target=target, digest="a" * 64,
        evidence="evidence-control-a", auth="lauth-a3",
        ref="credential-ref-a", classification=_classify(resource=public))
    control_b = _obs(
        capability=capability, target=target, digest="a" * 64,
        evidence="evidence-control-b", auth="lauth-a4",
        ref="credential-ref-a", classification=_classify(resource=public))
    result = _pack(variant_a, variant_b, control_a, control_b,
                   "identical_expected")
    assert result.comparator == "parameter_variant_v1"
    assert result.classification == PackClassification.CANDIDATE.value
    assert result.reference.fields == ("normalized_body_digest",)
    assert result.eligible_for_reproduction is True
    # The same variants with indistinguishable content are not a candidate.
    same = _obs(
        capability=capability, target=target, digest="a" * 64,
        evidence="evidence-variant-c", auth="lauth-a5",
        ref="credential-ref-a", classification=_classify(resource=public))
    quiet = _pack(variant_a, same, control_a, control_b,
                  "identical_expected")
    assert quiet.classification ==         PackClassification.NO_SECURITY_DIFFERENCE.value


def test_a_failed_negative_control_blocks_candidacy() -> None:
    baseline, variant, control_a, control_b = _owner_observations()
    control_b["normalized_body_digest"] = "z" * 64
    result = _pack(baseline, variant, control_a, control_b, "owner_scoped")
    assert result.classification == PackClassification.INCONCLUSIVE.value
    assert "negative control" in result.reason
    assert result.eligible_for_reproduction is False


def test_a_control_must_repeat_one_principal() -> None:
    baseline, variant, control_a, control_b = _owner_observations()
    control_b["credential_reference"] = "credential-ref-other"
    result = _pack(baseline, variant, control_a, control_b, "owner_scoped")
    assert result.classification == PackClassification.INVALID.value
    assert "same credential reference" in result.reason


def test_model_derived_provenance_cannot_be_compared() -> None:
    baseline, variant, control_a, control_b = _owner_observations()
    variant["application_provenance"] = {
        "source_evidence": "model-guess",
        "extraction_method": "model",
        "origin": "model"}
    result = _pack(baseline, variant, control_a, control_b, "owner_scoped")
    assert result.classification == PackClassification.INVALID.value
    assert "provenance" in result.reason


def test_a_smuggled_classification_is_refused() -> None:
    baseline, variant, control_a, control_b = _owner_observations()
    # A classification for a 200 response attached to a 403 observation.
    variant["response_status"] = 403
    variant["status_code"] = 403
    variant["semantic_classification"] = _classify(resource=_resource())
    result = _pack(baseline, variant, control_a, control_b, "owner_scoped")
    assert result.classification == PackClassification.INVALID.value
    assert "does not describe" in result.reason or "invalid" in result.reason


def test_the_typed_context_must_name_the_same_comparison() -> None:
    baseline, variant, control_a, control_b = _owner_observations()
    good = ComparisonContext(
        capability_id=CAP, target_url=TARGET,
        baseline_authorization_id="lauth-alice",
        variant_authorization_id="lauth-bob",
        baseline_credential_reference="credential-ref-alice",
        variant_credential_reference="credential-ref-bob")
    result = _pack(baseline, variant, control_a, control_b, "owner_scoped",
                   context=good)
    assert result.classification == PackClassification.CANDIDATE.value
    bad = ComparisonContext(
        capability_id=CAP, target_url=TARGET,
        baseline_credential_reference="credential-ref-someone-else")
    result = _pack(baseline, variant, control_a, control_b, "owner_scoped",
                   context=bad)
    assert result.classification == PackClassification.INVALID.value
    assert "different baseline principal" in result.reason


def test_an_incomplete_comparator_names_the_missing_evidence() -> None:
    baseline = _obs(capability="controlled_reflection_context_observation")
    variant = _obs(capability="controlled_reflection_context_observation",
                   evidence="evidence-b")
    control_a = _obs(capability="controlled_reflection_context_observation",
                     evidence="evidence-c", auth="lauth-c", ref="credential-ref-c")
    control_b = _obs(capability="controlled_reflection_context_observation",
                     evidence="evidence-d", auth="lauth-d", ref="credential-ref-c")
    result = _pack(baseline, variant, control_a, control_b,
                   "identical_expected")
    assert result.classification == PackClassification.INVALID.value
    assert "evidence contract is incomplete" in result.reason
    assert "reflection-context profile" in result.reason
