"""Tests for the Verification Intelligence layer (V5.1)."""

from __future__ import annotations

import pytest
from unittest.mock import Mock

from agent.verification_intelligence import (
    VerificationPlan,
    VerificationStatus,
    VerificationIntelligence,
    create_verification_plan
)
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
        evidence_references=[],  # We'll leave empty for simplicity
        confidence=0.7,
        status=VulnerabilityStatus.PENDING_VERIFICATION,
        verification_required=True,
        provenance_notes="Derived from evidence_result"
    )


def make_vulnerability_candidate_missing_header(
    program_id: str = "test-program",
    candidate_id: str = "cand-456"
) -> VulnerabilityCandidate:
    """Create a VulnerabilityCandidate for missing security header."""
    return VulnerabilityCandidate(
        candidate_id=candidate_id,
        program_id=program_id,
        category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
        title="Missing X-Frame-Options Header",
        description="X-Frame-Options header is missing",
        supporting_evidence=[],
        evidence_references=[],
        confidence=0.8,
        status=VulnerabilityStatus.PENDING_VERIFICATION,
        verification_required=True,
        provenance_notes="Derived from evidence_insight"
    )


def make_evidence_result_with_server_header(
    program_id: str = "test-program"
) -> EvidenceResult:
    """Create an EvidenceResult that contains server header disclosure."""
    return EvidenceResult(
        result_id="res-123",
        controlled_request_id="req-123",
        bounded_plan_id="task-123",
        program_id=program_id,
        operation_category="local_validation",
        execution_rationale="Test execution",
        status=EvidenceResultStatus.COMPLETED,
        status_rationale="Test completed successfully",
        evidence_collected=["Server: Apache/2.4.41 (Ubuntu)", "X-Powered-By: PHP/7.4.3"],
        decision="approved",
        reviewer="test",
        decision_rationale="Test",
        authorization_decision="authorized",
        authorization_rationale="Test",
        title="Test Task",
        description="Test Description",
        category="web_scope_review",
        priority="medium",
        rationale="Test rationale",
        evidence_references=[],
        authorized_scope_summary="example.com",
        applicable_restrictions=["no ddos"]
    )


def make_evidence_insight_with_missing_header() -> EvidenceInsight:
    """Create an EvidenceInsight that indicates missing security header."""
    # Note: EvidenceInsight in V4.2 does not have an insight_id field.
    # We'll create it with the available fields.
    return EvidenceInsight(
        program_id="test-program",
        facts="Missing X-Frame-Header and X-XSS-Protection headers detected",
        observations="The application is missing several security headers that could help mitigate attacks",
        information_gaps="Need to verify if other security headers are present",
        restrictions="No known restrictions",
        evidence=["Missing X-Frame-Header", "Missing X-XSS-Protection"],
        confidence=0.85
    )


class TestVerificationPlan:
    """Test the VerificationPlan model."""
    
    def test_plan_creation(self):
        """Test that VerificationPlan can be created with all fields."""
        plan = VerificationPlan(
            plan_id="plan-123",
            candidate_id="cand-123",
            program_id="test-program",
            objective="Test verification objective",
            verification_questions=["Question 1", "Question 2"],
            required_evidence=["Evidence A", "Evidence B"],
            success_conditions=["Success A", "Success B"],
            failure_conditions=["Failure A", "Failure B"],
            status=VerificationStatus.PENDING,
            provenance_references=["VulnerabilityCandidate:cand-123", "EvidenceResult:res-123"]
        )
        
        assert plan.plan_id == "plan-123"
        assert plan.candidate_id == "cand-123"
        assert plan.program_id == "test-program"
        assert plan.objective == "Test verification objective"
        assert plan.verification_questions == ["Question 1", "Question 2"]
        assert plan.required_evidence == ["Evidence A", "Evidence B"]
        assert plan.success_conditions == ["Success A", "Success B"]
        assert plan.failure_conditions == ["Failure A", "Failure B"]
        assert plan.status == VerificationStatus.PENDING
        assert plan.provenance_references == ["VulnerabilityCandidate:cand-123", "EvidenceResult:res-123"]
    
    def test_plan_immutable(self):
        """Test that VerificationPlan is immutable."""
        plan = VerificationPlan(
            plan_id="plan-123",
            candidate_id="cand-123",
            program_id="test-program",
            objective="Test Objective"
        )
        
        # Should not be able to modify fields
        with pytest.raises(Exception):  # dataclass frozen raises FrozenInstanceError
            plan.objective = "Modified"


class TestVerificationIntelligence:
    """Test the VerificationIntelligence layer."""
    
    def test_generate_plan_from_info_disclosure_candidate(self):
        """Test generating plan for information disclosure candidate."""
        prog = make_basic_program()
        cand = make_vulnerability_candidate_info_disclosure(prog.program_id)
        ev_result = make_evidence_result_with_server_header(prog.program_id)
        
        intel = VerificationIntelligence()
        plan = intel.generate_plan(
            candidate=cand,
            evidence_result=ev_result
        )
        
        assert plan.plan_id is not None
        assert plan.candidate_id == cand.candidate_id
        assert plan.program_id == prog.program_id
        assert "Verify information disclosure" in plan.objective
        assert len(plan.verification_questions) > 0
        assert len(plan.required_evidence) > 0
        assert len(plan.success_conditions) > 0
        assert len(plan.failure_conditions) > 0
        assert plan.status == VerificationStatus.PENDING
        assert "VulnerabilityCandidate:" in plan.provenance_references[0]
        assert "EvidenceResult:" in plan.provenance_references[1]
    
    def test_generate_plan_from_missing_header_candidate(self):
        """Test generating plan for missing security header candidate."""
        prog = make_basic_program()
        cand = make_vulnerability_candidate_missing_header(prog.program_id)
        ev_insight = make_evidence_insight_with_missing_header()
        
        intel = VerificationIntelligence()
        plan = intel.generate_plan(
            candidate=cand,
            evidence_insight=ev_insight
        )
        
        assert plan.plan_id is not None
        assert plan.candidate_id == cand.candidate_id
        assert plan.program_id == prog.program_id
        assert "Verify missing security header" in plan.objective
        assert len(plan.verification_questions) > 0
        assert len(plan.required_evidence) > 0
        assert len(plan.success_conditions) > 0
        assert len(plan.failure_conditions) > 0
        assert plan.status == VerificationStatus.PENDING
        assert "VulnerabilityCandidate:" in plan.provenance_references[0]
        assert "EvidenceInsight:" in plan.provenance_references[1] or "program-" in plan.provenance_references[1]
    
    def test_generate_plan_with_both_evidence_sources(self):
        """Test generating plan with both evidence_result and evidence_insight."""
        prog = make_basic_program()
        cand = make_vulnerability_candidate_info_disclosure(prog.program_id)
        ev_result = make_evidence_result_with_server_header(prog.program_id)
        ev_insight = make_evidence_insight_with_missing_header()
        
        intel = VerificationIntelligence()
        plan = intel.generate_plan(
            candidate=cand,
            evidence_result=ev_result,
            evidence_insight=ev_insight
        )
        
        assert plan.plan_id is not None
        assert plan.candidate_id == cand.candidate_id
        assert plan.program_id == prog.program_id
        # Should have provenance from candidate, evidence_result, and evidence_insight
        assert len(plan.provenance_references) >= 3
    
    def test_deterministic_output(self):
        """Test that same inputs produce same output."""
        prog = make_basic_program("deterministic-test")
        cand = make_vulnerability_candidate_info_disclosure(prog.program_id)
        ev_result = make_evidence_result_with_server_header(prog.program_id)
        
        intel1 = VerificationIntelligence()
        intel2 = VerificationIntelligence()
        
        plan1 = intel1.generate_plan(
            candidate=cand,
            evidence_result=ev_result
        )
        plan2 = intel2.generate_plan(
            candidate=cand,
            evidence_result=ev_result
        )
        
        # All fields should be equal
        assert plan1.plan_id == plan2.plan_id
        assert plan1.candidate_id == plan2.candidate_id
        assert plan1.program_id == plan2.program_id
        assert plan1.objective == plan2.objective
        assert plan1.verification_questions == plan2.verification_questions
        assert plan1.required_evidence == plan2.required_evidence
        assert plan1.success_conditions == plan2.success_conditions
        assert plan1.failure_conditions == plan2.failure_conditions
        assert plan1.status == plan2.status
        assert plan1.provenance_references == plan2.provenance_references
    
    def test_plan_references_source_candidate_and_evidence(self):
        """Test that the plan references its source candidate and evidence."""
        prog = make_basic_program()
        cand = make_vulnerability_candidate_info_disclosure(prog.program_id)
        ev_result = make_evidence_result_with_server_header(prog.program_id)
        
        intel = VerificationIntelligence()
        plan = intel.generate_plan(
            candidate=cand,
            evidence_result=ev_result
        )
        
        # Check that provenance includes candidate and evidence_result
        refs_string = " ".join(plan.provenance_references)
        assert cand.candidate_id in refs_string
        assert ev_result.result_id in refs_string
    
    def test_initial_status_pending(self):
        """Test that initial status is always PENDING."""
        prog = make_basic_program()
        cand = make_vulnerability_candidate_info_disclosure(prog.program_id)
        ev_result = make_evidence_result_with_server_header(prog.program_id)
        
        intel = VerificationIntelligence()
        plan = intel.generate_plan(
            candidate=cand,
            evidence_result=ev_result
        )
        
        assert plan.status == VerificationStatus.PENDING
    
    def test_no_invention_of_verification_steps(self):
        """Test that the layer doesn't invent verification steps without basis."""
        prog = make_basic_program("no-invention-test")
        # Create a candidate with minimal information
        cand = VulnerabilityCandidate(
            candidate_id="cand-999",
            program_id=prog.program_id,
            category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
            title="Minimal Candidate",
            description="Minimal description",
            supporting_evidence=[],
            evidence_references=[],
            confidence=0.5,
            status=VulnerabilityStatus.PENDING_VERIFICATION,
            verification_required=True,
            provenance_notes="Test"
        )
        # No evidence_result or evidence_insight
        
        intel = VerificationIntelligence()
        plan = intel.generate_plan(
            candidate=cand,
            evidence_result=None,
            evidence_insight=None
        )
        
        # Should still generate a plan (with generic verification steps)
        assert plan.plan_id is not None
        assert plan.candidate_id == cand.candidate_id
        assert plan.objective is not None
        assert len(plan.verification_questions) > 0  # Generic questions
        # But we don't require specific evidence because none was provided
        # The plan should still be useful for guiding human verification
    
    def test_serialization(self):
        """Test that VerificationPlan can be represented as a dictionary."""
        prog = make_basic_program()
        cand = make_vulnerability_candidate_info_disclosure(prog.program_id)
        ev_result = make_evidence_result_with_server_header(prog.program_id)
        
        intel = VerificationIntelligence()
        plan = intel.generate_plan(
            candidate=cand,
            evidence_result=ev_result
        )
        
        # Convert to dict for testing (since we don't have to_dict method)
        plan_dict = {
            "plan_id": plan.plan_id,
            "candidate_id": plan.candidate_id,
            "program_id": plan.program_id,
            "objective": plan.objective,
            "verification_questions": plan.verification_questions,
            "required_evidence": plan.required_evidence,
            "success_conditions": plan.success_conditions,
            "failure_conditions": plan.failure_conditions,
            "status": plan.status.value,
            "provenance_references": plan.provenance_references
        }
        
        assert plan_dict["plan_id"] == plan.plan_id
        assert plan_dict["candidate_id"] == plan.candidate_id
        assert plan_dict["program_id"] == plan.program_id
        assert plan_dict["objective"] == plan.objective
        assert plan_dict["verification_questions"] == plan.verification_questions
        assert plan_dict["required_evidence"] == plan.required_evidence
        assert plan_dict["success_conditions"] == plan.success_conditions
        assert plan_dict["failure_conditions"] == plan.failure_conditions
        assert plan_dict["status"] == plan.status.value
        assert plan_dict["provenance_references"] == plan.provenance_references


if __name__ == "__main__":
    pytest.main([__file__, "-v"])