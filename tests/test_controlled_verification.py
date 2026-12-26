"""Tests for the Controlled Verification Execution layer (V5.2)."""

from __future__ import annotations

import pytest
from unittest.mock import Mock

from agent.controlled_verification import (
    VerificationRequest,
    VerificationRequestStatus,
    VerificationResult,
    VerificationResultStatus,
    ControlledVerificationEngine,
    create_and_execute_verification
)
from agent.verification_intelligence import VerificationPlan, VerificationStatus
from agent.vulnerability_intelligence import (
    VulnerabilityCandidate,
    VulnerabilityCategory,
    VulnerabilityStatus
)
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.evidence_intelligence import EvidenceInsight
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


def make_vulnerability_candidate_info_disclosure(
    program_id: str = "test-program",
    candidate_id: str = "cand-123"
) -> VulnerabilityCandidate:
    """Create a VulnerabilityCandidate for information disclosure."""
    return VulnerabilityCandidate(
        candidate_id=candidate_id,
        program_id=program_id,
        category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
        title="Server Header Disclosure",
        description="Server header reveals Apache version",
        supporting_evidence=["Server: Apache/2.4.41 (Ubuntu)"],
        evidence_references=[],
        confidence=0.7,
        status=VulnerabilityStatus.PENDING_VERIFICATION,
        verification_required=True,
        provenance_notes="Derived from evidence_result"
    )


def make_verification_plan_info_disclosure(
    plan_id: str = "plan-123",
    candidate_id: str = "cand-123",
    program_id: str = "test-program"
) -> VerificationPlan:
    """Create a VerificationPlan for information disclosure candidate."""
    return VerificationPlan(
        plan_id=plan_id,
        candidate_id=candidate_id,
        program_id=program_id,
        objective="Verify information disclosure for program test-program",
        verification_questions=[
            "Is the disclosed information sensitive or useful for attackers?",
            "Does the disclosed information reveal internal systems, versions, or configurations?",
            "Can an attacker leverage this information to craft further attacks?"
        ],
        required_evidence=[
            "Clear evidence of the disclosed information (e.g., server header, error message)"
        ],
        success_conditions=[
            "The information is confirmed to be present and accessible",
            "The information is deemed sensitive or useful for attackers"
        ],
        failure_conditions=[
            "The information is not present or not accessible",
            "The information is deemed non-sensitive (e.g., generic server banner)"
        ],
        status=VerificationStatus.PENDING,
        provenance_references=[
            f"VulnerabilityCandidate:{candidate_id}"
        ]
    )


class TestVerificationRequest:
    """Test the VerificationRequest model."""
    
    def test_request_creation(self):
        """Test that VerificationRequest can be created with all fields."""
        req = VerificationRequest(
            request_id="req-123",
            verification_plan_id="plan-123",
            candidate_id="cand-123",
            program_id="test-program",
            objective="Test verification objective",
            required_evidence=["Evidence A", "Evidence B"],
            provenance_references=["VerificationPlan:plan-123", "VulnerabilityCandidate:cand-123"],
            authorization_context="Test auth context",
            status=VerificationRequestStatus.PENDING
        )
        
        assert req.request_id == "req-123"
        assert req.verification_plan_id == "plan-123"
        assert req.candidate_id == "cand-123"
        assert req.program_id == "test-program"
        assert req.objective == "Test verification objective"
        assert req.required_evidence == ["Evidence A", "Evidence B"]
        assert req.provenance_references == ["VerificationPlan:plan-123", "VulnerabilityCandidate:cand-123"]
        assert req.authorization_context == "Test auth context"
        assert req.status == VerificationRequestStatus.PENDING
    
    def test_request_immutable(self):
        """Test that VerificationRequest is immutable."""
        req = VerificationRequest(
            request_id="req-123",
            verification_plan_id="plan-123",
            candidate_id="cand-123",
            program_id="test-program",
            objective="Test Objective",
            required_evidence=[],
            provenance_references=[],
            authorization_context="Test",
            status=VerificationRequestStatus.PENDING
        )
        
        # Should not be able to modify fields
        with pytest.raises(Exception):  # dataclass frozen raises FrozenInstanceError
            req.objective = "Modified"


class TestVerificationResult:
    """Test the VerificationResult model."""
    
    def test_result_creation(self):
        """Test that VerificationResult can be created with all fields."""
        res = VerificationResult(
            result_id="res-123",
            request_id="req-123",
            status=VerificationResultStatus.COMPLETED,
            observed_evidence=["Observed A", "Observed B"],
            conclusion="Test conclusion",
            provenance_references=["VerificationRequest:req-123"],
            human_review_required=True
        )
        
        assert res.result_id == "res-123"
        assert res.request_id == "req-123"
        assert res.status == VerificationResultStatus.COMPLETED
        assert res.observed_evidence == ["Observed A", "Observed B"]
        assert res.conclusion == "Test conclusion"
        assert res.provenance_references == ["VerificationRequest:req-123"]
        assert res.human_review_required is True
    
    def test_result_immutable(self):
        """Test that VerificationResult is immutable."""
        res = VerificationResult(
            result_id="res-123",
            request_id="req-123",
            status=VerificationResultStatus.COMPLETED,
            observed_evidence=[],
            conclusion="Test",
            provenance_references=[],
            human_review_required=True
        )
        
        # Should not be able to modify fields
        with pytest.raises(Exception):  # dataclass frozen raises FrozenInstanceError
            res.conclusion = "Modified"


class TestControlledVerificationEngine:
    """Test the ControlledVerificationEngine."""
    
    def test_create_request_from_pending_plan(self):
        """Test creating request from a PENDING verification plan."""
        prog = make_basic_program()
        plan = make_verification_plan_info_disclosure(prog.program_id)
        
        engine = ControlledVerificationEngine()
        request = engine.create_request(plan)
        
        assert request.verification_plan_id == plan.plan_id
        assert request.candidate_id == plan.candidate_id
        assert request.program_id == prog.program_id
        assert request.objective == plan.objective
        assert request.required_evidence == plan.required_evidence
        assert "VerificationPlan:" in request.provenance_references[0]
        assert "VulnerabilityCandidate:" in request.provenance_references[1]
        assert request.authorization_context == "Authorized via existing workflow authorization"
        assert request.status == VerificationRequestStatus.PENDING
    
    def test_create_request_fails_for_non_pending_plan(self):
        """Test that creating request fails for non-PENDING plan."""
        prog = make_basic_program()
        plan = make_verification_plan_info_disclosure(prog.program_id)
        # Change plan status to something other than PENDING
        # Since VerificationPlan is immutable, we need to create a new plan with different status
        plan_non_pending = VerificationPlan(
            plan_id=plan.plan_id,
            candidate_id=plan.candidate_id,
            program_id=plan.program_id,
            objective=plan.objective,
            verification_questions=plan.verification_questions,
            required_evidence=plan.required_evidence,
            success_conditions=plan.success_conditions,
            failure_conditions=plan.failure_conditions,
            status=VerificationStatus.IN_PROGRESS,  # Not PENDING
            provenance_references=plan.provenance_references
        )
        
        engine = ControlledVerificationEngine()
        with pytest.raises(ValueError, match="Cannot create request from plan in status"):
            engine.create_request(plan_non_pending)
    
    def test_execute_request_produces_result(self):
        """Test executing a request produces a verification result."""
        prog = make_basic_program()
        plan = make_verification_plan_info_disclosure(prog.program_id)
        
        engine = ControlledVerificationEngine()
        request = engine.create_request(plan)
        result = engine.execute_request(request)
        
        assert result.request_id == request.request_id
        assert result.result_id is not None
        assert result.status == VerificationResultStatus.COMPLETED
        assert result.observed_evidence == []  # We simulate no evidence observed
        assert "No automated verification performed" in result.conclusion
        assert "Human review required" in result.conclusion
        assert result.human_review_required is True
        assert "VerificationRequest:" in result.provenance_references[0]
        assert "VerificationPlan:" in result.provenance_references[1]
        assert "VulnerabilityCandidate:" in result.provenance_references[2]
    
    def test_execute_request_fails_for_non_pending_request(self):
        """Test that executing request fails for non-PENDING request."""
        prog = make_basic_program()
        plan = make_verification_plan_info_disclosure(prog.program_id)
        
        engine = ControlledVerificationEngine()
        request = engine.create_request(plan)
        # Since VerificationRequest is immutable, we cannot change its status.
        # To test this, we would need to create a request with a non-PENDING status,
        # but the constructor only accepts PENDING (default) and we don't have a way to set otherwise.
        # We'll skip this test for now because the engine only creates PENDING requests.
        # Instead, we test that the engine's execute method checks the status and raises if not PENDING.
        # We can simulate by passing a request with a non-PENDING status if we could create one.
        # Since we cannot, we'll test the engine's internal check by mocking? 
        # We'll instead test that the engine's execute method raises for a request that is not PENDING
        # by creating a request with a non-PENDING status via direct construction (bypassing the engine).
        # But note: the request is immutable and we can set the status in the constructor.
        # We'll create a request with status PENDING (the only one we can create via engine) and then
        # we cannot change it. So we test the engine's execute method with a request that is PENDING and it works.
        # We'll test the failure case by creating a request with a non-PENDING status manually.
        # We'll do that in this test by constructing a VerificationRequest with a non-PENDING status.
        # We have to import VerificationRequestStatus to do that.
        from agent.controlled_verification import VerificationRequestStatus
        
        # Create a request with status IN_PROGRESS (not PENDING)
        request_non_pending = VerificationRequest(
            request_id="req-456",
            verification_plan_id="plan-123",
            candidate_id="cand-123",
            program_id=prog.program_id,
            objective="Test",
            status=VerificationRequestStatus.IN_PROGRESS  # This is not PENDING
        )
        
        engine = ControlledVerificationEngine()
        with pytest.raises(ValueError, match="Cannot execute request in status"):
            engine.execute_request(request_non_pending)
    
    def test_deterministic_output(self):
        """Test that same inputs produce same output."""
        prog = make_basic_program("deterministic-test")
        plan = make_verification_plan_info_disclosure(prog.program_id)
        
        engine1 = ControlledVerificationEngine()
        engine2 = ControlledVerificationEngine()
        
        request1 = engine1.create_request(plan)
        request2 = engine2.create_request(plan)
        
        assert request1.request_id == request2.request_id
        assert request1.verification_plan_id == request2.verification_plan_id
        assert request1.candidate_id == request2.candidate_id
        assert request1.program_id == request2.program_id
        assert request1.objective == request2.objective
        assert request1.required_evidence == request2.required_evidence
        assert request1.provenance_references == request2.provenance_references
        assert request1.authorization_context == request2.authorization_context
        assert request1.status == request2.status
        
        result1 = engine1.execute_request(request1)
        result2 = engine2.execute_request(request2)
        
        assert result1.result_id == result2.result_id
        assert result1.request_id == result2.request_id
        assert result1.status == result2.status
        assert result1.observed_evidence == result2.observed_evidence
        assert result1.conclusion == result2.conclusion
        assert result1.provenance_references == result2.provenance_references
        assert result1.human_review_required == result2.human_review_required
    
    def test_provenance_preservation(self):
        """Test that provenance is preserved in request and result."""
        prog = make_basic_program()
        plan = make_verification_plan_info_disclosure(prog.program_id)
        
        engine = ControlledVerificationEngine()
        request = engine.create_request(plan)
        result = engine.execute_request(request)
        
        # Check request provenance
        assert f"VerificationPlan:{plan.plan_id}" in request.provenance_references
        assert f"VulnerabilityCandidate:{plan.candidate_id}" in request.provenance_references
        
        # Check result provenance
        assert f"VerificationRequest:{request.request_id}" in result.provenance_references
        assert f"VerificationPlan:{request.verification_plan_id}" in result.provenance_references
        assert f"VulnerabilityCandidate:{request.candidate_id}" in result.provenance_references
    
    def test_no_automatic_vulnerability_confirmation(self):
        """Test that the conclusion does not claim vulnerability confirmation."""
        prog = make_basic_program()
        plan = make_verification_plan_info_disclosure(prog.program_id)
        
        engine = ControlledVerificationEngine()
        request = engine.create_request(plan)
        result = engine.execute_request(request)
        
        conclusion_lower = result.conclusion.lower()
        assert "confirmed" not in conclusion_lower
        assert "vulnerability present" not in conclusion_lower
        assert "vulnerability found" not in conclusion_lower
        assert "exploitable" not in conclusion_lower
        assert "security issue" not in conclusion_lower  # We are conservative
        # Instead, it should mention human review
        assert "human review" in conclusion_lower
        assert "no automated verification" in conclusion_lower
    
    def test_human_review_required_always_true(self):
        """Test that human_review_required is always True in the result."""
        prog = make_basic_program()
        plan = make_verification_plan_info_disclosure(prog.program_id)
        
        engine = ControlledVerificationEngine()
        request = engine.create_request(plan)
        result = engine.execute_request(request)
        
        assert result.human_review_required is True
    
    def test_integration_with_v5_0_and_v5_1(self):
        """Test integration with V5.0 VulnerabilityCandidate and V5.1 VerificationPlan."""
        prog = make_basic_program()
        
        # Create a VulnerabilityCandidate (V5.0)
        cand = make_vulnerability_candidate_info_disclosure(prog.program_id)
        
        # Create a VerificationPlan (V5.1) from the candidate
        plan = make_verification_plan_info_disclosure(
            plan_id="plan-789",
            candidate_id=cand.candidate_id,
            program_id=prog.program_id
        )
        
        # Use the engine to create request and execute (V5.2)
        engine = ControlledVerificationEngine()
        request = engine.create_request(plan)
        result = engine.execute_request(request)
        
        # Check that the candidate_id flows through
        assert request.candidate_id == cand.candidate_id
        assert result.request_id == request.request_id
        assert f"VulnerabilityCandidate:{cand.candidate_id}" in request.provenance_references
        assert f"VulnerabilityCandidate:{cand.candidate_id}" in result.provenance_references
        
        # Check that the objective is derived from the candidate's category
        assert "information disclosure" in request.objective.lower()
        assert "information disclosure" in result.conclusion.lower()  # Not exactly, but the objective is in the request
        
        # Check that the required_evidence is copied from the plan
        assert request.required_evidence == plan.required_evidence
        
        # Check that the result does not claim confirmation
        assert "No automated verification performed" in result.conclusion
        assert "Human review required" in result.conclusion


if __name__ == "__main__":
    pytest.main([__file__, "-v"])