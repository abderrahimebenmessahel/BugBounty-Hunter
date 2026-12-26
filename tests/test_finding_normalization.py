"""Workstream B: one canonical finding representation for every engine.

Six analytical outputs are normalized into :class:`models.finding.Finding`.
The tests below pin the two rules that make the representation safe:

* nothing is inferred -- a source that states no precondition produces no
  precondition, and the record says which fields it could not establish;
* nothing is promoted -- the normalized record carries the epistemic class the
  policy assigns to its source, and the policy refuses a record that claims
  more than its source was entitled to.

Every test is offline and constructs its own synthetic records.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent.attack_surface_intelligence import ResearchHypothesis
from agent.capability_aware_test_construction import Capability
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.controlled_execution import ControlledOperationCategory
from agent.evidence_correlation import CorrelatedFinding
from agent.finding_class_policy import (
    FindingClass, classify_finding_class, confirmable_ceiling,
)
from agent.finding_normalizer import (
    NormalizationError, SUPPORTED_SOURCE_TYPES, normalize_finding,
    normalize_findings,
)
from agent.highvalue_planner import (
    EvidenceProvenance, HighValueCandidate, HighValueCapability,
)
from agent.research_planning import EvidenceReference, EvidenceType
from agent.security_test_case import (
    SecurityTestCase, SecurityTestCaseOrigin, TestCaseValidationStatus,
)
from agent.trusted_capability_semantics import (
    SemanticStatus, SemanticType, TrustedSemanticArtifact, TrustedSemanticSource,
)
from agent.vulnerability_intelligence import (
    VulnerabilityCandidate, VulnerabilityCategory, VulnerabilityStatus,
)
from models.finding import Confidence, Finding, FindingStatus, Severity

PROGRAM = "normalization-program"

# The six fields the chain contract is made of.
CHAIN_FIELDS = ("preconditions", "trust_boundary", "attacker_capability",
                "security_control_assumptions", "dependencies", "uncertainty")


# ------------------------------------------------------------------ fixtures


def _evidence_reference(value="observed marker"):
    return EvidenceReference(evidence_type=EvidenceType.SOURCE_FACT,
                             source_field="facts", source_value=value,
                             program_id=PROGRAM)


def correlated_finding():
    return CorrelatedFinding(
        finding_id="corr-1", program_id=PROGRAM,
        category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
        title="Correlated: disclosure", description="two observations agree",
        source_references=["EvidenceResult:res-1", "EvidenceResult:res-2"],
        supporting_evidence=["marker-alpha", "marker-beta"],
        pattern_references=["PatternMatch:pm-1"],
        correlation_rationale="the same marker appears in both results",
        confidence=0.8, requires_verification=True,
        provenance_notes="synthetic fixture")


def vulnerability_candidate():
    return VulnerabilityCandidate(
        candidate_id="cand-1", program_id=PROGRAM,
        category=VulnerabilityCategory.POTENTIAL_XSS_INDICATOR,
        title="Reflected marker", description="a marker was reflected",
        supporting_evidence=["marker-alpha"],
        evidence_references=[_evidence_reference()],
        confidence=0.55, status=VulnerabilityStatus.PENDING_VERIFICATION,
        verification_required=True, provenance_notes="synthetic fixture")


def high_value_candidate():
    return HighValueCandidate(
        candidate_id="hv-1", program_id=PROGRAM,
        capability=HighValueCapability.PARAMETER_POLLUTION,
        target_reference="https://api.example.test/recorded",
        evidence_references=("recorded:url-1",),
        reason="a recorded parameter name repeats",
        required_authorization="human_approval_and_envelope",
        authorization_details=("one GET",), execution_route="http_get_evidence_check",
        expected_request_count=1, invalidation_conditions=("scope loss",),
        provenance_class=EvidenceProvenance.SIMULATED_OFFLINE,
        human_approval_required=True)


def research_hypothesis():
    return ResearchHypothesis(
        hypothesis_id="hyp-1", program_id=PROGRAM,
        capability=Capability.PRIVILEGE_DIFFERENTIAL,
        supporting_evidence=("recorded:url-1",), status="supported")


def evidence_result():
    return EvidenceResult(
        result_id="res-1", controlled_request_id="req-1", bounded_plan_id="plan-1",
        program_id=PROGRAM, operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
        execution_rationale="one bounded local observation",
        status=EvidenceResultStatus.COMPLETED,
        status_rationale="the observation completed",
        evidence_collected=["marker-alpha"],
        decision="proceed", reviewer="operator",
        title="Observed marker", description="a marker was observed",
        category="information_disclosure", rationale="a baseline observation",
        evidence_references=[{"kind": "recorded", "id": "url-1"}],
        authorized_scope_summary="domains: api.example.test",
        applicable_restrictions=["GET only"])


def security_test_case():
    return SecurityTestCase(
        test_case_id="tc-1", program_id=PROGRAM, hypothesis_id="hyp-1",
        operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
        test_objective="Does the recorded parameter repeat?",
        test_parameters={"q": "value", "page": "2"},
        authorized_scope_summary="domains: api.example.test",
        applicable_restrictions=["GET only"],
        evidence_references=[_evidence_reference()],
        validation_status=TestCaseValidationStatus.VALID,
        validation_rationale="the case is bound to an admitted record",
        generated_by="security_test_generator",
        generation_timestamp="2026-10-23T00:00:00+00:00",
        provenance_notes="synthetic fixture",
        case_origin=SecurityTestCaseOrigin.VULNERABILITY_HYPOTHESIS,
        source_binding="hypothesis:hyp-1")


def trusted_semantic_artifact():
    """A replayed Phase 31 record: the existing form of admitted evidence."""
    return TrustedSemanticArtifact(
        artifact_id="art-1", program_id=PROGRAM,
        candidate_binding="binding-1", capability="blind_ssrf",
        semantic_type=SemanticType.PARAMETER_SEMANTICS,
        source_evidence_ids=("recorded:url-1",),
        provenance_reference="prov-1",
        source=TrustedSemanticSource.RECORDED_EVIDENCE,
        scope_fingerprint="synthetic-scope-fingerprint-for-analysis-only",
        status=SemanticStatus.RECORDED)


ALL_SOURCES = {
    "TrustedSemanticArtifact": trusted_semantic_artifact,
    "CorrelatedFinding": correlated_finding,
    "VulnerabilityCandidate": vulnerability_candidate,
    "HighValueCandidate": high_value_candidate,
    "ResearchHypothesis": research_hypothesis,
    "EvidenceResult": evidence_result,
    "SecurityTestCase": security_test_case,
}


# ------------------------------------------------------- 1. source coverage


def test_every_supported_source_type_normalizes():
    assert set(SUPPORTED_SOURCE_TYPES()) == set(ALL_SOURCES)


@pytest.mark.parametrize("name", sorted(ALL_SOURCES))
def test_each_source_type_normalizes_into_the_canonical_record(name):
    source = ALL_SOURCES[name]()
    record = normalize_finding(source)
    assert isinstance(record, Finding)
    assert record.program_id == PROGRAM
    assert record.source_type == name
    assert record.source_id
    assert record.finding_id.startswith("fnd-")
    # The record is classified exactly as its source is.
    assert (record.epistemic_class
            == classify_finding_class(source).finding_class.value)


@pytest.mark.parametrize("name", sorted(ALL_SOURCES))
def test_normalization_preserves_the_source_unchanged(name):
    source = ALL_SOURCES[name]()
    before = source.to_dict() if hasattr(source, "to_dict") else repr(source)
    normalize_finding(source)
    after = source.to_dict() if hasattr(source, "to_dict") else repr(source)
    assert before == after


# ------------------------------------------------------- 2. round-trip


@pytest.mark.parametrize("name", sorted(ALL_SOURCES))
def test_all_six_chain_fields_survive_a_serialization_round_trip(name):
    record = normalize_finding(ALL_SOURCES[name]())
    restored = Finding.from_json(record.to_json())
    for field in CHAIN_FIELDS:
        assert getattr(restored, field) == getattr(record, field), field


def test_a_populated_record_round_trips_every_chain_field():
    record = Finding(
        program_id=PROGRAM,
        preconditions=["the service account is valid"],
        trust_boundary="internet to internal api",
        attacker_capability="unauthenticated GET",
        security_control_assumptions=["the WAF allows the path"],
        dependencies=["svc-a"],
        uncertainty="the second hop is unverified",
    )
    restored = Finding.from_dict(record.to_dict())
    assert restored.preconditions == ["the service account is valid"]
    assert restored.trust_boundary == "internet to internal api"
    assert restored.attacker_capability == "unauthenticated GET"
    assert restored.security_control_assumptions == ["the WAF allows the path"]
    assert restored.dependencies == ["svc-a"]
    assert restored.uncertainty == "the second hop is unverified"
    assert json.loads(record.to_json())["preconditions"] == restored.preconditions


# --------------------------------------------- 3. provenance and references


def test_provenance_and_evidence_references_are_preserved():
    record = normalize_finding(correlated_finding())
    assert record.evidence_refs == ["EvidenceResult:res-1", "EvidenceResult:res-2"]
    assert record.source_references == ["EvidenceResult:res-1", "EvidenceResult:res-2",
                                       "PatternMatch:pm-1"]
    assert record.supporting_evidence == ["marker-alpha", "marker-beta"]
    assert "correlation_requires_verification: True" in record.provenance_notes
    assert "synthetic fixture" in record.provenance_notes
    assert record.epistemic_basis


def test_candidate_evidence_references_survive_as_canonical_references():
    record = normalize_finding(vulnerability_candidate())
    assert len(record.evidence_refs) == 1
    reference = json.loads(record.evidence_refs[0])
    assert reference["source_value"] == "observed marker"
    assert reference["program_id"] == PROGRAM
    assert record.supporting_evidence == ["marker-alpha"]


def test_evidence_result_provenance_is_carried():
    record = normalize_finding(evidence_result())
    assert "evidence_status: completed" in record.provenance_notes
    assert "operation_category: local_validation" in record.provenance_notes
    assert record.supporting_evidence == ["marker-alpha"]
    assert record.title == "Observed marker"
    assert record.vuln_category == "information_disclosure"


def test_high_value_candidate_preconditions_keep_their_origin():
    record = normalize_finding(high_value_candidate())
    assert "authorization: human_approval_and_envelope" in record.preconditions
    assert "approval: human_approval_required" in record.preconditions
    assert "invalidation: scope loss" in record.preconditions
    assert "provenance_class: simulated_offline" in record.provenance_notes
    assert record.asset == "https://api.example.test/recorded"


def test_security_test_case_carries_its_scope_and_parameter_names_only():
    record = normalize_finding(security_test_case())
    assert record.title == "Does the recorded parameter repeat?"
    assert "test_parameter_keys: page, q" in record.analyst_notes
    # The parameter *values* are request content and never accumulate here.
    assert "value" not in record.analyst_notes.replace("test_parameter_keys", "")
    assert record.created_at == "2026-10-23T00:00:00+00:00"
    assert record.updated_at == "2026-10-23T00:00:00+00:00"


# --------------------------------------------------- 4. unsupported inputs


@pytest.mark.parametrize("value", [
    {"program_id": PROGRAM}, "not a record", 42, None, object(),
])
def test_unknown_source_types_fail_closed(value):
    with pytest.raises(NormalizationError):
        normalize_finding(value)


def test_an_unsupported_sequence_is_refused():
    with pytest.raises(NormalizationError):
        normalize_findings({"not": "a sequence"})


# --------------------------------------------- 5. nothing becomes invented


@pytest.mark.parametrize("name", sorted(ALL_SOURCES))
def test_missing_chain_fields_stay_empty_and_are_declared(name):
    record = normalize_finding(ALL_SOURCES[name]())
    for field in ("trust_boundary", "attacker_capability"):
        assert getattr(record, field) == "", field
    assert record.security_control_assumptions == []
    assert record.dependencies == []
    # The record says which fields the source did not establish.
    assert "not established by the source record" in record.uncertainty
    assert "trust_boundary" in record.uncertainty
    assert "attacker_capability" in record.uncertainty


def test_a_source_without_severity_does_not_get_one():
    for name in ALL_SOURCES:
        record = normalize_finding(ALL_SOURCES[name]())
        assert record.severity is Severity.UNKNOWN, name


def test_a_source_without_confidence_does_not_get_one():
    for name in ("HighValueCandidate", "ResearchHypothesis", "EvidenceResult",
                 "SecurityTestCase"):
        record = normalize_finding(ALL_SOURCES[name]())
        assert record.confidence is Confidence.UNKNOWN, name


def test_a_source_without_a_title_does_not_get_one():
    record = normalize_finding(research_hypothesis())
    assert record.title == ""
    assert record.vuln_category == Capability.PRIVILEGE_DIFFERENTIAL.value


# --------------------------------------------------- 6. nothing is promoted


@pytest.mark.parametrize("name", sorted(ALL_SOURCES))
def test_normalization_never_promotes_the_epistemic_class(name):
    source = ALL_SOURCES[name]()
    record = normalize_finding(source)
    source_class = classify_finding_class(source).finding_class
    assert record.epistemic_class == source_class.value
    assert classify_finding_class(record).finding_class is source_class


@pytest.mark.parametrize("name", sorted(ALL_SOURCES))
def test_normalization_never_confirms(name):
    record = normalize_finding(ALL_SOURCES[name]())
    assert record.epistemic_class != FindingClass.CONFIRMED.value
    assert record.status is not FindingStatus.CONFIRMED
    assert record.status in (FindingStatus.DRAFT, FindingStatus.REJECTED)


@pytest.mark.parametrize("name", sorted(ALL_SOURCES))
def test_normalization_never_reaches_confirmation_eligibility(name):
    """The confirmation ceiling of the source is unchanged by normalization."""
    from agent.trust_gate import ConfirmationTrustPolicy

    policy = ConfirmationTrustPolicy()
    record = normalize_finding(ALL_SOURCES[name]())
    assert record.epistemic_class != FindingClass.CONFIRMED.value
    # The ceiling a category may reach is a property of the policy, not of
    # the record: normalizing cannot widen it.
    assert confirmable_ceiling("information_disclosure", policy,
                                "http_get_evidence_check") is FindingClass.CONFIRMED
    assert confirmable_ceiling("idor", policy,
                                "http_get_evidence_check") is FindingClass.POTENTIAL


def test_a_hand_built_record_cannot_promote_itself():
    forged = Finding(program_id=PROGRAM, source_type="CorrelatedFinding",
                     source_id="forged", epistemic_class=FindingClass.CONFIRMED.value)
    with pytest.raises(ValueError, match="ceiling"):
        classify_finding_class(forged)


def test_a_hand_built_record_from_an_unknown_source_is_unclassifiable():
    forged = Finding(program_id=PROGRAM, source_type="SomethingElse",
                     source_id="forged", epistemic_class=FindingClass.FINDING.value)
    with pytest.raises(ValueError, match="unknown source type"):
        classify_finding_class(forged)


def test_a_record_without_a_derived_class_is_unclassifiable():
    plain = Finding(program_id=PROGRAM)
    with pytest.raises(ValueError):
        classify_finding_class(plain)


# ------------------------------------------------------- 7. compatibility


def test_the_legacy_record_shape_still_round_trips():
    original = Finding(program_id="bc-42", asset="api.example.com",
                       vuln_category="injection", title="SQL Injection",
                       severity=Severity.HIGH, confidence=Confidence.HIGH,
                       analyst_notes="Reproducible via poc.py")
    restored = Finding.from_json(original.to_json())
    assert restored.program_id == "bc-42"
    assert restored.severity is Severity.HIGH
    assert restored.confidence is Confidence.HIGH
    assert restored.status is FindingStatus.DRAFT
    assert "poc.py" in restored.analyst_notes


def test_a_rejected_candidate_stays_rejected():
    source = vulnerability_candidate()
    rejected = VulnerabilityCandidate(
        candidate_id=source.candidate_id, program_id=source.program_id,
        category=source.category, title=source.title, description=source.description,
        supporting_evidence=source.supporting_evidence,
        evidence_references=source.evidence_references, confidence=source.confidence,
        status=VulnerabilityStatus.FALSE_POSITIVE,
        verification_required=source.verification_required,
        provenance_notes=source.provenance_notes)
    record = normalize_finding(rejected)
    assert record.status is FindingStatus.REJECTED
    assert record.epistemic_class == FindingClass.CANDIDATE.value


def test_normalization_is_deterministic():
    first = normalize_finding(correlated_finding())
    second = normalize_finding(correlated_finding())
    assert first.finding_id == second.finding_id
    assert first.to_dict()["epistemic_class"] == second.to_dict()["epistemic_class"]


def test_two_different_sources_never_share_an_identity():
    ids = {normalize_finding(ALL_SOURCES[name]()).finding_id
           for name in ALL_SOURCES}
    assert len(ids) == len(ALL_SOURCES)


# ---------------------------------------------------------- 8. boundaries


def test_the_normalizer_has_no_execution_or_network_surface():
    import agent.finding_normalizer as module

    source = Path(module.__file__).read_text(encoding="utf-8")
    for banned in ("import requests", "import httpx", "import socket", "import urllib",
                   "subprocess", "os.system", "ControlledExecutionGate",
                   "HttpGetEvidenceAdapter", "LiveValidationRunner",
                   "CampaignAuthorizationEnvelope", "validate_live_authorization",
                   "def execute", "def authorize"):
        assert banned not in source, banned
