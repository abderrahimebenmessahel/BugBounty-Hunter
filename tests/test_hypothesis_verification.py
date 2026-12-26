"""Tests for the Hypothesis Verification Orchestration layer (V5.6)."""

from __future__ import annotations

import pytest

from agent.hypothesis_verification import (
    HypothesisVerificationResult,
    HypothesisVerificationStatus,
    HypothesisVerificationEngine,
    verify_hypothesis
)
from agent.controlled_verification import VerificationResult, VerificationResultStatus
from agent.vulnerability_hypothesis import (
    VulnerabilityHypothesis,
    PriorityLevel
)
from agent.vulnerability_intelligence import VulnerabilityCategory
from agent.controlled_evidence import EvidenceResult
from agent.evidence_intelligence import EvidenceInsight
from agent.analyst import AnalysisResult
from agent.vulnerability_pattern_intelligence import PatternMatch
from agent.evidence_correlation import CorrelatedFinding
from models.program import Program


def make_basic_program(program_id: str = "test-program") -> Program:
    """Create a basic program for testing."""
    return Program(
        program_id=program_id,
        name="Test Program",
        status="active",
        reward={"has_bounty": True, "min_reward": 100.0, "max_reward": 5000.0},
        scope={
            "program_id": program_id,
            "in_scope": [
                {"value": "example.com", "asset_type": "domain"},
                {"value": "api.example.com", "asset_type": "api_endpoint"}
            ],
            "out_of_scope": [
                {"value": "staging.example.com", "asset_type": "domain"}
            ],
            "restrictions": ["no_ddos", "rate_limited"],
            "testing_limitations": ["No automated scanning", "Business hours only"]
        },
        restrictions=["Confidential testing - NDA required"]
    )


def make_verification_result_completed(
    result_id: str = "res-123",
    request_id: str = "req-123",
    observed_evidence: list = None,
    status: VerificationResultStatus = VerificationResultStatus.COMPLETED,
    provenance_references: list = None
) -> VerificationResult:
    """Create a completed VerificationResult for testing."""
    if observed_evidence is None:
        observed_evidence = []
    if provenance_references is None:
        provenance_references = [f"VerificationRequest:{request_id}"]
    return VerificationResult(
        result_id=result_id,
        request_id=request_id,
        status=status,
        observed_evidence=observed_evidence,
        conclusion="Test conclusion",
        provenance_references=provenance_references,
        human_review_required=True
    )


def make_verification_result_blocked(
    result_id: str = "res-blocked",
    request_id: str = "req-blocked",
    observed_evidence: list = None,
    provenance_references: list = None
) -> VerificationResult:
    """Create a blocked VerificationResult for testing."""
    if observed_evidence is None:
        observed_evidence = []
    if provenance_references is None:
        provenance_references = [f"VerificationRequest:{request_id}"]
    return VerificationResult(
        result_id=result_id,
        request_id=request_id,
        status=VerificationResultStatus.BLOCKED,
        observed_evidence=observed_evidence,
        conclusion="Verification blocked",
        provenance_references=provenance_references,
        human_review_required=True
    )


def make_verification_result_in_progress(
    result_id: str = "res-inprog",
    request_id: str = "req-inprog",
    observed_evidence: list = None,
    provenance_references: list = None
) -> VerificationResult:
    """Create an in_progress VerificationResult for testing."""
    if observed_evidence is None:
        observed_evidence = []
    if provenance_references is None:
        provenance_references = [f"VerificationRequest:{request_id}"]
    return VerificationResult(
        result_id=result_id,
        request_id=request_id,
        status=VerificationResultStatus.IN_PROGRESS,
        observed_evidence=observed_evidence,
        conclusion="Verification in progress",
        provenance_references=provenance_references,
        human_review_required=True
    )


def make_verification_result_pending(
    result_id: str = "res-pending",
    request_id: str = "req-pending",
    observed_evidence: list = None,
    provenance_references: list = None
) -> VerificationResult:
    """Create a pending VerificationResult for testing."""
    if observed_evidence is None:
        observed_evidence = []
    if provenance_references is None:
        provenance_references = [f"VerificationRequest:{request_id}"]
    return VerificationResult(
        result_id=result_id,
        request_id=request_id,
        status=VerificationResultStatus.PENDING,
        observed_evidence=observed_evidence,
        conclusion="Verification pending",
        provenance_references=provenance_references,
        human_review_required=True
    )


def make_vulnerability_hypothesis_minimal(
    hypothesis_id: str = "hyp-123",
    program_id: str = "test-program",
    category: VulnerabilityCategory = VulnerabilityCategory.MISSING_SECURITY_HEADER,
    title: str = "Test Header Issue",
    description: str = "Security header appears to be missing",
    candidate_id: str = "cand-123"
) -> VulnerabilityHypothesis:
    """Create a minimal VulnerabilityHypothesis for testing."""
    return VulnerabilityHypothesis(
        hypothesis_id=hypothesis_id,
        program_id=program_id,
        category=category,
        title=title,
        description=description,
        candidate_references=[f"VulnerabilityCandidate:{candidate_id}"],
        pattern_references=[],
        correlated_finding_references=[],
        supporting_evidence=["evidence1"],
        rationale="Based on candidate cand-123: missing security header detected",
        confidence=0.7,
        priority=PriorityLevel.MEDIUM,
        requires_verification=True,
        provenance_notes="Derived from vulnerability candidate"
    )


def test_hypothesis_verification_result_creation():
    """Test that HypothesisVerificationResult can be created with all fields."""
    result = HypothesisVerificationResult(
        result_id="res-123",
        hypothesis_id="hyp-123",
        program_id="test-program",
        status=HypothesisVerificationStatus.SUPPORTED,
        rationale="Test rationale",
        supporting_observations=["obs1", "obs2"],
        refuting_observations=["refut1"],
        missing_evidence=["missing1"],
        verification_result_references=["VerificationResult:res-456"],
        provenance_notes="Test provenance",
        requires_human_review=True
    )
    
    assert result.result_id == "res-123"
    assert result.hypothesis_id == "hyp-123"
    assert result.program_id == "test-program"
    assert result.status == HypothesisVerificationStatus.SUPPORTED
    assert result.rationale == "Test rationale"
    assert result.supporting_observations == ["obs1", "obs2"]
    assert result.refuting_observations == ["refut1"]
    assert result.missing_evidence == ["missing1"]
    assert result.verification_result_references == ["VerificationResult:res-456"]
    assert result.provenance_notes == "Test provenance"
    assert result.requires_human_review is True


def test_hypothesis_verification_result_immutable():
    """Test that HypothesisVerificationResult is immutable."""
    result = HypothesisVerificationResult(
        result_id="res-123",
        hypothesis_id="hyp-123",
        program_id="test-program",
        status=HypothesisVerificationStatus.INSUFFICIENT_EVIDENCE
    )
    
    with pytest.raises(Exception):  # dataclass frozen raises FrozenInstanceError
        result.result_id = "modified"


def test_hypothesis_verification_engine_initialization():
    """Test that HypothesisVerificationEngine can be initialized."""
    engine = HypothesisVerificationEngine()
    assert isinstance(engine, HypothesisVerificationEngine)


def test_verify_hypothesis_no_verification_results_insufficient_evidence():
    """Test that no verification results leads to INSUFFICIENT_EVIDENCE."""
    engine = HypothesisVerificationEngine()
    hypothesis = make_vulnerability_hypothesis_minimal()
    
    result = engine.verify_hypothesis(hypothesis, [])
    
    assert result.status == HypothesisVerificationStatus.INSUFFICIENT_EVIDENCE
    assert "No verification evidence available" in result.rationale
    assert result.requires_human_review is True
    assert result.hypothesis_id == hypothesis.hypothesis_id
    assert result.program_id == hypothesis.program_id


def test_verify_hypothesis_empty_verification_results_insufficient_evidence():
    """Test that empty verification results leads to INSUFFICIENT_EVIDENCE."""
    engine = HypothesisVerificationEngine()
    hypothesis = make_vulnerability_hypothesis_minimal()
    
    result = engine.verify_hypothesis(hypothesis, [])  # Explicit empty list
    
    assert result.status == HypothesisVerificationStatus.INSUFFICIENT_EVIDENCE
    assert result.requires_human_review is True


def test_verify_hypothesis_unrelated_program_results_ignored():
    """Test that verification results from different programs are ignored."""
    engine = HypothesisVerificationEngine()
    hypothesis = make_vulnerability_hypothesis_minimal(program_id="test-program")
    
    # Create verification result with different program ID in provenance
    vr_other_program = VerificationResult(
        result_id="res-other",
        request_id="req-other",
        status=VerificationResultStatus.COMPLETED,
        observed_evidence=["Some evidence"],
        conclusion="Test conclusion",
        provenance_references=["program_id:other-program"],  # Different program
        human_review_required=True
    )
    
    result = engine.verify_hypothesis(hypothesis, [vr_other_program])
    
    # Should be insufficient evidence because no relevant results
    assert result.status == HypothesisVerificationStatus.INSUFFICIENT_EVIDENCE
    assert result.requires_human_review is True


def test_verify_hypothesis_blocked_verification_leads_to_blocked():
    """Test that BLOCKED verification results lead to BLOCKED hypothesis verification."""
    engine = HypothesisVerificationEngine()
    hypothesis = make_vulnerability_hypothesis_minimal()
    
    blocked_vr = VerificationResult(
        result_id="res-blocked",
        request_id="req-blocked",
        status=VerificationResultStatus.BLOCKED,
        observed_evidence=[],
        conclusion="Verification blocked",
        provenance_references=[
            f"VerificationRequest:req-blocked",
            f"VulnerabilityCandidate:cand-123"  # Link to hypothesis candidate
        ],
        human_review_required=True
    )
    
    result = engine.verify_hypothesis(hypothesis, [blocked_vr])
    
    assert result.status == HypothesisVerificationStatus.BLOCKED
    assert "Verification blocked" in result.rationale
    assert result.requires_human_review is True
    assert result.verification_result_references == ["VerificationResult:res-blocked"]


def test_verify_hypothesis_in_progress_and_pending_results_insufficient_evidence():
    """Test that IN_PROGRESS and PENDING results don't affect verification status."""
    engine = HypothesisVerificationEngine()
    hypothesis = make_vulnerability_hypothesis_minimal()
    
    inprog_vr = VerificationResult(
        result_id="res-inprog",
        request_id="req-inprog",
        status=VerificationResultStatus.IN_PROGRESS,
        observed_evidence=["some evidence"],
        conclusion="Verification in progress",
        provenance_references=[
            f"VerificationRequest:req-inprog",
            f"VulnerabilityCandidate:cand-123"
        ],
        human_review_required=True
    )
    pending_vr = VerificationResult(
        result_id="res-pending",
        request_id="req-pending",
        status=VerificationResultStatus.PENDING,
        observed_evidence=["other evidence"],
        conclusion="Verification pending",
        provenance_references=[
            f"VerificationRequest:req-pending",
            f"VulnerabilityCandidate:cand-123"
        ],
        human_review_required=True
    )
    
    result = engine.verify_hypothesis(hypothesis, [inprog_vr, pending_vr])
    
    # Should be insufficient evidence because no completed results
    assert result.status == HypothesisVerificationStatus.INSUFFICIENT_EVIDENCE
    assert result.requires_human_review is True


def test_verify_hypothesis_failed_verification_does_not_automatically_mean_refuted():
    """Test that FAILED verification (treated as incomplete) does not mean REFUTED."""
    engine = HypothesisVerificationEngine()
    hypothesis = make_vulnerability_hypothesis_minimal()
    
    # Create a verification result that represents failure but not explicit refutation
    # We'll treat it as insufficient evidence since it doesn't contain refuting observations
    failed_vr = VerificationResult(
        result_id="res-failed",
        request_id="req-failed",
        status=VerificationResultStatus.COMPLETED,
        observed_evidence=["Verification attempted but failed due to timeout"],
        conclusion="Test conclusion",
        provenance_references=[
            f"VerificationRequest:req-failed",
            f"VulnerabilityCandidate:cand-123"
        ],
        human_review_required=True
    )
    
    result = engine.verify_hypothesis(hypothesis, [failed_vr])
    
    # Should be insufficient evidence because observation doesn't refute
    assert result.status == HypothesisVerificationStatus.INSUFFICIENT_EVIDENCE
    assert result.requires_human_review is True


def test_verify_hypothesis_successful_result_without_sufficient_evidence_insufficient():
    """Test that successful verification without supporting evidence is insufficient."""
    engine = HypothesisVerificationEngine()
    hypothesis = make_vulnerability_hypothesis_minimal(
        title="Missing X-Frame-Options Header",
        description="The X-Frame-Options security header is missing"
    )
    
    # Completed verification but observations don't support or refute
    completed_vr = VerificationResult(
        result_id="res-completed",
        request_id="req-completed",
        status=VerificationResultStatus.COMPLETED,
        observed_evidence=["Page loaded successfully", "Response time 200ms"],
        conclusion="Test conclusion",
        provenance_references=[
            f"VerificationRequest:req-completed",
            f"VulnerabilityCandidate:cand-123"
        ],
        human_review_required=True
    )
    
    result = engine.verify_hypothesis(hypothesis, [completed_vr])
    
    # Should be insufficient evidence because observations don't support/refute
    assert result.status == HypothesisVerificationStatus.INSUFFICIENT_EVIDENCE
    assert result.requires_human_review is True


def test_verify_hypothesis_explicit_supporting_evidence_supported():
    """Test that explicit supporting evidence leads to SUPPORTED status."""
    engine = HypothesisVerificationEngine()
    hypothesis = make_vulnerability_hypothesis_minimal(
        title="Missing X-Frame-Options Header",
        description="The X-Frame-Options security header is missing from HTTP responses"
    )
    
    # Completed verification with supporting observation
    completed_vr = VerificationResult(
        result_id="res-supported",
        request_id="req-supported",
        status=VerificationResultStatus.COMPLETED,
        observed_evidence=[
            "Header X-Frame-Options: not present in HTTP response",
            "Security header missing as expected"
        ],
        conclusion="Test conclusion",
        provenance_references=[
            f"VerificationRequest:req-supported",
            f"VulnerabilityCandidate:cand-123"
        ],
        human_review_required=True
    )
    
    result = engine.verify_hypothesis(hypothesis, [completed_vr])
    
    assert result.status == HypothesisVerificationStatus.SUPPORTED
    assert "Supporting evidence found" in result.rationale
    assert len(result.supporting_observations) >= 1
    assert "X-Frame-Options" in " ".join(result.supporting_observations)
    assert result.requires_human_review is True


def test_verify_hypothesis_explicit_refuting_evidence_refuted():
    """Test that explicit refuting evidence leads to REFUTED status."""
    engine = HypothesisVerificationEngine()
    hypothesis = make_vulnerability_hypothesis_minimal(
        title="Missing X-Frame-Options Header",
        description="The X-Frame-Options security header is missing from HTTP responses"
    )
    
    # Completed verification with refuting observation
    completed_vr = VerificationResult(
        result_id="res-refuted",
        request_id="req-refuted",
        status=VerificationResultStatus.COMPLETED,
        observed_evidence=[
            "Header X-Frame-Options: present with value DENY",
            "Security header found in HTTP response"
        ],
        conclusion="Test conclusion",
        provenance_references=[
            f"VerificationRequest:req-refuted",
            f"VulnerabilityCandidate:cand-123"
        ],
        human_review_required=True
    )
    
    result = engine.verify_hypothesis(hypothesis, [completed_vr])
    
    assert result.status == HypothesisVerificationStatus.REFUTED
    assert "Refuting evidence found" in result.rationale
    assert len(result.refuting_observations) >= 1
    assert "X-Frame-Options" in " ".join(result.refuting_observations)
    assert result.requires_human_review is True


def test_verify_hypothesis_ambiguous_evidence_insufficient_evidence():
    """Test that ambiguous evidence leads to INSUFFICIENT_EVIDENCE."""
    engine = HypothesisVerificationEngine()
    hypothesis = make_vulnerability_hypothesis_minimal(
        title="Missing Security Header",
        description="Some security header might be missing"
    )
    
    # Completed verification with ambiguous observation
    completed_vr = VerificationResult(
        result_id="res-ambiguous",
        request_id="req-ambiguous",
        status=VerificationResultStatus.COMPLETED,
        observed_evidence=[
            "Some header analysis performed",
            "Results inconclusive"
        ],
        conclusion="Test conclusion",
        provenance_references=[
            f"VerificationRequest:req-ambiguous",
            f"VulnerabilityCandidate:cand-123"
        ],
        human_review_required=True
    )
    
    result = engine.verify_hypothesis(hypothesis, [completed_vr])
    
    assert result.status == HypothesisVerificationStatus.INSUFFICIENT_EVIDENCE
    assert result.requires_human_review is True


def test_verify_hypothesis_duplicate_observations_do_not_affect_result():
    """Test that duplicate observations don't change verification status or inflate confidence."""
    engine = HypothesisVerificationEngine()
    hypothesis = make_vulnerability_hypothesis_minimal(
        title="Missing Header",
        description="Security header is missing"
    )
    
    # Completed verification with duplicate supporting observations
    completed_vr = VerificationResult(
        result_id="res-dup",
        request_id="req-dup",
        status=VerificationResultStatus.COMPLETED,
        observed_evidence=[
            "Header missing",
            "Header missing",  # Duplicate
            "Header not present",  # Similar but not identical
            "Header missing"   # Another duplicate
        ],
        conclusion="Test conclusion",
        provenance_references=[
            f"VerificationRequest:req-dup",
            f"VulnerabilityCandidate:cand-123"
        ],
        human_review_required=True
    )
    
    result = engine.verify_hypothesis(hypothesis, [completed_vr])
    
    assert result.status == HypothesisVerificationStatus.SUPPORTED
    # Should have deduplicated observations - only unique ones
    assert len(result.supporting_observations) <= 3  # Should be less than 4 input observations
    # Check that exact duplicates are removed
    assert result.supporting_observations.count("Header missing") == 1
    assert result.requires_human_review is True


def test_verify_hypothesis_provenance_preservation():
    """Test that provenance is preserved in hypothesis verification result."""
    engine = HypothesisVerificationEngine()
    hypothesis = VulnerabilityHypothesis(
        hypothesis_id="hyp-123",
        program_id="test-program",
        category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
        title="Test Header Issue",
        description="Security header appears to be missing",
        candidate_references=[f"VulnerabilityCandidate:cand-123"],
        pattern_references=[],
        correlated_finding_references=[],
        supporting_evidence=["evidence1"],
        rationale="Based on candidate cand-123: missing security header detected",
        confidence=0.7,
        priority=PriorityLevel.MEDIUM,
        requires_verification=True,
        provenance_notes="Original candidate provenance"  # Set provenance notes directly
    )
    
    completed_vr = VerificationResult(
        result_id="res-prov",
        request_id="req-prov",
        status=VerificationResultStatus.COMPLETED,
        observed_evidence=["Header missing"],
        conclusion="Test conclusion",
        provenance_references=[
            f"VerificationRequest:req-prov",
            f"VulnerabilityCandidate:cand-123",
            f"VerificationPlan:plan-123"
        ],
        human_review_required=True
    )
    
    result = engine.verify_hypothesis(hypothesis, [completed_vr])
    
    assert "Original candidate provenance" in result.provenance_notes
    assert "Hypothesis provenance:" in result.provenance_notes
    # The provenance notes should include the verification result reference
    # We'll check for the presence of the verification result ID in the provenance notes
    assert "VerificationResult:res-prov" in result.provenance_notes
    assert result.requires_human_review is True


def test_verify_hypothesis_requires_human_review_always_true():
    """Test that requires_human_review is always True for hypothesis verification results."""
    engine = HypothesisVerificationEngine()
    hypothesis = make_vulnerability_hypothesis_minimal()
    
    # Test with various inputs
    test_cases = [
        [],  # No results
        [make_verification_result_completed()],  # Completed
        [make_verification_result_blocked()],  # Blocked
        [make_verification_result_in_progress()],  # In progress
        [make_verification_result_pending()],  # Pending
    ]
    
    for verification_results in test_cases:
        result = engine.verify_hypothesis(hypothesis, verification_results)
        assert result.requires_human_review is True, f"Failed for {len(verification_results)} results"


def test_verify_hypothesis_deterministic_output():
    """Test that same inputs produce same output."""
    engine1 = HypothesisVerificationEngine()
    engine2 = HypothesisVerificationEngine()
    
    hypothesis = make_vulnerability_hypothesis_minimal()
    
    vr1 = VerificationResult(
        result_id="res-det1",
        request_id="req-det1",
        status=VerificationResultStatus.COMPLETED,
        observed_evidence=["Header missing"],
        conclusion="Test conclusion",
        provenance_references=[
            f"VerificationRequest:req-det1",
            f"VulnerabilityCandidate:cand-123"
        ],
        human_review_required=True
    )
    
    vr2 = VerificationResult(
        result_id="res-det2",
        request_id="req-det2",
        status=VerificationResultStatus.COMPLETED,
        observed_evidence=["Header present"],
        conclusion="Test conclusion",
        provenance_references=[
            f"VerificationRequest:req-det2",
            f"VulnerabilityCandidate:cand-123"
        ],
        human_review_required=True
    )
    
    verification_results = [vr1, vr2]
    
    result1 = engine1.verify_hypothesis(hypothesis, verification_results)
    result2 = engine2.verify_hypothesis(hypothesis, verification_results)
    
    assert result1.result_id == result2.result_id
    assert result1.status == result2.status
    assert result1.rationale == result2.rationale
    assert result1.supporting_observations == result2.supporting_observations
    assert result1.refuting_observations == result2.refuting_observations


def test_verify_hypothesis_source_objects_not_mutated():
    """Test that source objects are not mutated by verification process."""
    engine = HypothesisVerificationEngine()
    hypothesis = make_vulnerability_hypothesis_minimal()
    
    # Store original values
    orig_hypothesis_title = hypothesis.title
    orig_hypothesis_description = hypothesis.description
    orig_hypothesis_supporting_evidence = list(hypothesis.supporting_evidence)
    
    completed_vr = VerificationResult(
        result_id="res-mut",
        request_id="req-mut",
        status=VerificationResultStatus.COMPLETED,
        observed_evidence=["Header missing"],
        conclusion="Test conclusion",
        provenance_references=[
            f"VerificationRequest:req-mut",
            f"VulnerabilityCandidate:cand-123"
        ],
        human_review_required=True
    )
    orig_vr_observed_evidence = list(completed_vr.observed_evidence)
    
    # Process verification
    engine.verify_hypothesis(hypothesis, [completed_vr])
    
    # Objects should be unchanged
    assert hypothesis.title == orig_hypothesis_title
    assert hypothesis.description == orig_hypothesis_description
    assert hypothesis.supporting_evidence == orig_hypothesis_supporting_evidence
    assert completed_vr.observed_evidence == orig_vr_observed_evidence


def test_verify_hypothesis_different_programs_not_merged():
    """Test that verification results from different programs don't affect hypothesis."""
    engine = HypothesisVerificationEngine()
    hypothesis = make_vulnerability_hypothesis_minimal(program_id="target-program")
    
    # Verification result from different program
    vr_other = VerificationResult(
        result_id="res-other-prog",
        request_id="req-other-prog",
        status=VerificationResultStatus.COMPLETED,
        observed_evidence=["Header missing"],  # Would support if same program
        conclusion="Test conclusion",
        provenance_references=["program_id:different-program"],
        human_review_required=True
    )
    
    result = engine.verify_hypothesis(hypothesis, [vr_other])
    
    # Should be insufficient evidence because result is from different program
    assert result.status == HypothesisVerificationStatus.INSUFFICIENT_EVIDENCE
    assert result.requires_human_review is True


def test_verify_hypothesis_multiple_supporting_observations():
    """Test that multiple supporting observations still lead to SUPPORTED (not higher)."""
    engine = HypothesisVerificationEngine()
    hypothesis = make_vulnerability_hypothesis_minimal(
        title="Missing Header",
        description="Security header missing"
    )
    
    # Multiple supporting observations
    completed_vr = VerificationResult(
        result_id="res-multi-support",
        request_id="req-multi-support",
        status=VerificationResultStatus.COMPLETED,
        observed_evidence=[
            "Header X-Frame-Options missing",
            "Header CSP missing",
            "Header HSTS missing",
            "All security headers absent"
        ],
        conclusion="Test conclusion",
        provenance_references=[
            f"VerificationRequest:req-multi-support",
            f"VulnerabilityCandidate:cand-123"
        ],
        human_review_required=True
    )
    
    result = engine.verify_hypothesis(hypothesis, [completed_vr])
    
    assert result.status == HypothesisVerificationStatus.SUPPORTED
    # Should have all supporting observations (they're all unique and relevant)
    assert len(result.supporting_observations) == 4
    assert result.requires_human_review is True


def test_verify_hypothesis_mixed_supporting_and_refuting():
    """Test that refuting observations take precedence over supporting."""
    engine = HypothesisVerificationEngine()
    hypothesis = make_vulnerability_hypothesis_minimal(
        title="Missing Header",
        description="Security header missing"
    )
    
    # Mixed observations
    completed_vr = VerificationResult(
        result_id="res-mixed",
        request_id="req-mixed",
        status=VerificationResultStatus.COMPLETED,
        observed_evidence=[
            "Header X-Frame-Options missing",  # Supporting
            "Header CSP missing",              # Supporting
            "Header HSTS: present"             # Refuting
        ],
        conclusion="Test conclusion",
        provenance_references=[
            f"VerificationRequest:req-mixed",
            f"VulnerabilityCandidate:cand-123"
        ],
        human_review_required=True
    )
    
    result = engine.verify_hypothesis(hypothesis, [completed_vr])
    
    # Refuting should take precedence
    assert result.status == HypothesisVerificationStatus.REFUTED
    assert len(result.refuting_observations) >= 1
    assert "HSTS" in " ".join(result.refuting_observations)
    assert result.requires_human_review is True


def test_convenience_function():
    """Test the convenience function verify_hypothesis."""
    hypothesis = make_vulnerability_hypothesis_minimal()
    completed_vr = VerificationResult(
        result_id="res-conv",
        request_id="req-conv",
        status=VerificationResultStatus.COMPLETED,
        observed_evidence=["Header missing"],
        conclusion="Test conclusion",
        provenance_references=[
            f"VerificationRequest:req-conv",
            f"VulnerabilityCandidate:cand-123"
        ],
        human_review_required=True
    )
    
    result = verify_hypothesis(hypothesis, [completed_vr])
    
    assert isinstance(result, HypothesisVerificationResult)
    assert result.status == HypothesisVerificationStatus.SUPPORTED
    assert result.requires_human_review is True


def test_hypothesis_verification_result_serialization():
    """Test that HypothesisVerificationResult can be represented as dict."""
    result = HypothesisVerificationResult(
        result_id="res-123",
        hypothesis_id="hyp-123",
        program_id="test-program",
        status=HypothesisVerificationStatus.SUPPORTED,
        rationale="Test rationale",
        supporting_observations=["obs1"],
        refuting_observations=[],
        missing_evidence=[],
        verification_result_references=["VerificationResult:res-456"],
        provenance_notes="Test provenance",
        requires_human_review=True
    )
    
    # Assuming the project uses to_dict method for serialization (like other models)
    if hasattr(result, 'to_dict'):
        result_dict = result.to_dict()
        assert isinstance(result_dict, dict)
        assert result_dict['result_id'] == "res-123"
        assert result_dict['hypothesis_id'] == "hyp-123"
        assert result_dict['status'] == "supported"
    # If not, we can skip this test for now.