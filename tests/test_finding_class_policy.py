"""Spec section 13: the seven finding classes stay distinct, and ceilings hold.

The Server-header POTENTIAL from the functional-page experiment is the anchor:
a retained ``Server: nginx`` header line produced an INFORMATION_DISCLOSURE
candidate.  This module proves that the candidate is classified as a
CANDIDATE, that its assessment ceilings at POTENTIAL unless a trusted
operation contract is satisfied, and that no presentation layer can relabel
an observation as a finding or a hypothesis as a finding.

All inputs are in-process fixtures; no request is made and nothing is admitted.
"""
from __future__ import annotations

import pytest

from agent.attack_surface_intelligence import (
    SemanticEvidenceGap, SemanticObservation, SemanticStatus,
)
from agent.campaign_manager import CampaignState
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.differential_assessment import DifferentialVerdictStatus
from agent.evidence_correlation import CorrelatedFinding
from agent.finding_class_policy import (
    FORBIDDEN_AS_FINDING, PERMITTED_PROMOTIONS, FindingClass,
    assert_promotion, classify_finding_class, confirmable_ceiling,
    promotion_allowed,
)
from agent.research_intelligence_core import ResearchHypothesis
from agent.trust_gate import DEFAULT_CONFIRMATION_TRUST_POLICY
from agent.trusted_capability_semantics import (
    SemanticStatus as ArtifactSemanticStatus, TrustedSemanticSource,
)
from agent.vulnerability_assessment import VulnerabilityAssessmentStatus
from agent.vulnerability_intelligence import (
    VulnerabilityCandidate, VulnerabilityCategory, VulnerabilityStatus,
)
from agent.controlled_execution import ControlledOperationCategory

PROGRAM = "13291"


# ---------------------------------------------------------------------------
# The seven classes are mutually exclusive and classify by structure.
# ---------------------------------------------------------------------------

def test_the_seven_classes_are_distinct():
    values = [item.value for item in FindingClass]
    assert sorted(values) == sorted({
        "observation", "hypothesis", "candidate", "finding",
        "potential", "confirmed", "needs_more_evidence"})
    assert len(set(values)) == 7


def test_evidence_result_is_an_observation():
    result = EvidenceResult(result_id="res-1", controlled_request_id="req-1",
                            bounded_plan_id="plan-1", program_id=PROGRAM,
                            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
                            execution_rationale="r", status=EvidenceResultStatus.COMPLETED,
                            status_rationale="ok")
    classification = classify_finding_class(result)
    assert classification.finding_class is FindingClass.OBSERVATION
    assert "never a security claim" in classification.basis


def test_structural_semantic_observation_is_an_observation():
    node = SemanticObservation(
        program_id=PROGRAM, scope_fingerprint="s", snapshot_id="sn",
        node_type="parameter", identity="param-page",
        semantic_status=SemanticStatus.STRUCTURAL_FACT,
        evidence_class="retained_observed_link",
        derivation_rule="structural", derivation_rule_version="v1",
        source_reference_id="ref-1", source_result_digest="d1",
        evidence_origin="retained_observed_link")
    assert classify_finding_class(node).finding_class is FindingClass.OBSERVATION


def test_semantic_evidence_gap_is_needs_more_evidence():
    gap = SemanticEvidenceGap(
        gap_id="sgap-1", program_id=PROGRAM, scope_fingerprint="s",
        snapshot_id="sn", category="duplicate_parameter_semantics_unavailable",
        required_semantic_type="duplicate_parameter_semantics",
        subject_id="param-page", reason="not established",
        source_references=("ref-1",))
    assert classify_finding_class(gap).finding_class is FindingClass.NEEDS_MORE_EVIDENCE


def test_research_hypothesis_is_never_a_finding():
    hypothesis = ResearchHypothesis("shyp-1", PROGRAM, None, ("ref-1",), "supported")
    assert classify_finding_class(hypothesis).finding_class is FindingClass.HYPOTHESIS


def test_correlated_finding_is_a_finding_not_a_confirmation():
    finding = CorrelatedFinding(finding_id="cf-1", program_id=PROGRAM,
                                category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
                                title="t", description="d", source_references=["c-1"],
                                supporting_evidence=["e-1"], pattern_references=[],
                                correlation_rationale="r", confidence=0.5,
                                requires_verification=True, provenance_notes="n")
    classification = classify_finding_class(finding)
    assert classification.finding_class is FindingClass.FINDING
    assert "correlation is not confirmation" in classification.basis


def test_vulnerability_candidate_is_a_candidate():
    candidate = VulnerabilityCandidate(
        candidate_id="vc-1", program_id=PROGRAM,
        category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
        title="Server Header Disclosure", description="d",
        supporting_evidence=("Server: nginx",),
        provenance_notes="n", confidence=0.4,
        status=VulnerabilityStatus.PENDING_VERIFICATION)
    assert classify_finding_class(candidate).finding_class is FindingClass.CANDIDATE


@pytest.mark.parametrize("status,expected", [
    (VulnerabilityAssessmentStatus.POTENTIAL, FindingClass.POTENTIAL),
    (VulnerabilityAssessmentStatus.CONFIRMED, FindingClass.CONFIRMED),
    (VulnerabilityAssessmentStatus.NEEDS_MORE_EVIDENCE, FindingClass.NEEDS_MORE_EVIDENCE),
    (VulnerabilityAssessmentStatus.INCONCLUSIVE, FindingClass.NEEDS_MORE_EVIDENCE),
    (VulnerabilityAssessmentStatus.REJECTED, FindingClass.NEEDS_MORE_EVIDENCE),
])
def test_assessment_verdicts_map_to_their_class(status, expected):
    from types import SimpleNamespace

    verdict = SimpleNamespace(status=status)
    assert classify_finding_class(verdict).finding_class is expected


@pytest.mark.parametrize("member,expected", [
    (CampaignState.NEEDS_MORE_EVIDENCE, FindingClass.NEEDS_MORE_EVIDENCE),
    (DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE, FindingClass.NEEDS_MORE_EVIDENCE),
    (DifferentialVerdictStatus.POTENTIAL, FindingClass.POTENTIAL),
    (DifferentialVerdictStatus.CONFIRMED, FindingClass.CONFIRMED),
])
def test_state_machine_members_name_their_own_class(member, expected):
    assert classify_finding_class(member).finding_class is expected


def test_unclassifiable_object_is_refused():
    class _Alien:
        pass

    with pytest.raises(ValueError, match="none of the seven finding classes"):
        classify_finding_class(_Alien())


def test_enum_member_naming_no_class_is_refused():
    with pytest.raises(ValueError, match="names no finding class"):
        classify_finding_class(ControlledOperationCategory.HTTP_HEAD_CHECK)


def test_self_declared_label_is_ignored():
    """Wording cannot promote an object; structure decides."""
    finding = CorrelatedFinding(finding_id="cf-2", program_id=PROGRAM,
                                category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
                                title="CONFIRMED Server Header Disclosure",
                                description="this is definitely confirmed",
                                source_references=["c-2"], supporting_evidence=["e-2"],
                                pattern_references=[], correlation_rationale="r",
                                confidence=0.9, requires_verification=True,
                                provenance_notes="n")
    assert classify_finding_class(finding).finding_class is FindingClass.FINDING


# ---------------------------------------------------------------------------
# The promotion ceiling.
# ---------------------------------------------------------------------------

def test_observation_cannot_be_promoted_to_finding():
    assert promotion_allowed(FindingClass.OBSERVATION, FindingClass.FINDING) is False
    assert promotion_allowed(FindingClass.OBSERVATION, FindingClass.HYPOTHESIS) is True


def test_hypothesis_can_never_become_a_finding():
    assert promotion_allowed(FindingClass.HYPOTHESIS, FindingClass.FINDING) is False
    assert FindingClass.HYPOTHESIS.value in FORBIDDEN_AS_FINDING


def test_candidate_to_finding_is_permitted():
    assert promotion_allowed(FindingClass.CANDIDATE, FindingClass.FINDING) is True


def test_finding_to_confirmed_is_permitted_but_still_requires_verification():
    assert promotion_allowed(FindingClass.FINDING, FindingClass.CONFIRMED) is True


def test_finding_to_potential_is_permitted_as_a_downgrade():
    assert promotion_allowed(FindingClass.FINDING, FindingClass.POTENTIAL) is True


def test_confirmed_cannot_be_promoted_further():
    for target in FindingClass:
        if target is FindingClass.CONFIRMED:
            continue
        assert promotion_allowed(FindingClass.CONFIRMED, target) is False


def test_same_class_is_allowed_as_a_no_op():
    for item in FindingClass:
        assert promotion_allowed(item, item) is True


def test_assert_promotion_names_the_forbidden_pair():
    with pytest.raises(ValueError, match="observation -> confirmed"):
        assert_promotion(FindingClass.OBSERVATION, FindingClass.CONFIRMED)


def test_every_permitted_pair_is_between_two_real_classes():
    for source, target in PERMITTED_PROMOTIONS:
        assert FindingClass(source) in FindingClass
        assert FindingClass(target) in FindingClass
        assert source != target


# ---------------------------------------------------------------------------
# A trusted semantic artifact is a bound observation, not a claim.  Before this
# branch existed the policy fail-closed REFUSED it: safe, but a presentation
# layer holding one could not place it deterministically.
# ---------------------------------------------------------------------------

def _artifact(source, marker=""):
    # ``invalid`` status is refused by the artifact's own constructor, so only
    # a RECORDED artifact can exist to classify -- which is the point: an
    # artifact is always evidence about what was seen.
    from agent.trusted_capability_semantics import TrustedSemanticArtifact
    return TrustedSemanticArtifact(
        artifact_id="sem-0000000000000000",
        program_id=PROGRAM,
        candidate_binding="DuplicateParameterSemantics:param-0000000000000000",
        capability="controlled_duplicate_parameter_observation",
        semantic_type="duplicate_parameter_semantics",
        source_evidence_ids=("external-evidence-aaaaaaaaaaaaaaaa",),
        provenance_reference=(("synthetic-test-only:" if marker else "phase31:")
                              + "0123456789abcdef"),
        source=source,
        scope_fingerprint="" if marker else "7b8835516de4a41a")


@pytest.mark.parametrize("source", list(TrustedSemanticSource))
def test_trusted_semantic_artifact_is_an_observation(source):
    classification = classify_finding_class(_artifact(source))
    assert classification.finding_class is FindingClass.OBSERVATION
    assert classification.object_id == "sem-0000000000000000"


def test_a_trusted_semantic_artifact_cannot_be_promoted_to_finding():
    artifact = _artifact(TrustedSemanticSource.RECORDED_EVIDENCE)
    classified = classify_finding_class(artifact)
    assert promotion_allowed(classified.finding_class,
                             FindingClass.CONFIRMED) is False
    with pytest.raises(ValueError, match="observation -> confirmed"):
        assert_promotion(classified.finding_class, FindingClass.CONFIRMED)


def test_a_synthetic_fixture_artifact_is_still_only_an_observation():
    # A test-fixture origin must not push the artifact above observation.
    artifact = _artifact(TrustedSemanticSource.TRUSTED_TEST_FIXTURE,
                         marker="synthetic")
    assert classify_finding_class(artifact).finding_class is FindingClass.OBSERVATION



# ---------------------------------------------------------------------------
# The Server-header POTENTIAL's ceiling under the real confirmation policy.
# ---------------------------------------------------------------------------

def test_server_header_category_is_confirmable_in_principle():
    """INFORMATION_DISCLOSURE is confirmable, so the ceiling is not structural."""
    assert DEFAULT_CONFIRMATION_TRUST_POLICY.is_confirmable(
        VulnerabilityCategory.INFORMATION_DISCLOSURE.value) is True


def test_ceiling_is_potential_without_a_trusted_operation():
    """A confirmable category still ceilings at POTENTIAL with no trusted op."""
    assert confirmable_ceiling(
        VulnerabilityCategory.INFORMATION_DISCLOSURE.value,
        DEFAULT_CONFIRMATION_TRUST_POLICY) is FindingClass.POTENTIAL


def test_ceiling_is_potential_with_an_untrusted_operation():
    assert confirmable_ceiling(
        VulnerabilityCategory.INFORMATION_DISCLOSURE.value,
        DEFAULT_CONFIRMATION_TRUST_POLICY,
        ControlledOperationCategory.PARAMETER_DISCOVERY.value) is FindingClass.POTENTIAL


def test_ceiling_is_confirmed_only_with_a_trusted_operation():
    assert confirmable_ceiling(
        VulnerabilityCategory.INFORMATION_DISCLOSURE.value,
        DEFAULT_CONFIRMATION_TRUST_POLICY,
        ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK.value) is FindingClass.CONFIRMED


def test_non_confirmable_category_ceiling_is_potential():
    """A category no bounded operation can verify never reaches CONFIRMED."""
    assert confirmable_ceiling(
        VulnerabilityCategory.POTENTIAL_XSS_INDICATOR.value,
        DEFAULT_CONFIRMATION_TRUST_POLICY,
        ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK.value) is FindingClass.POTENTIAL


def test_unknown_category_fails_closed_to_potential():
    assert confirmable_ceiling(
        "not-a-real-category", DEFAULT_CONFIRMATION_TRUST_POLICY,
        ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK.value) is FindingClass.POTENTIAL


def test_empty_operation_fails_closed_to_potential():
    assert confirmable_ceiling(
        VulnerabilityCategory.INFORMATION_DISCLOSURE.value,
        DEFAULT_CONFIRMATION_TRUST_POLICY, "") is FindingClass.POTENTIAL
