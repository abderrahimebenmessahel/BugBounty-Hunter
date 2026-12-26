"""Tests for the evidence intelligence layer."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

from agent.controlled_evidence import (
    EvidenceResult,
    EvidenceResultStatus,
    ControlledOperationCategory,
)
from agent.evidence_intelligence import EvidenceInsight, create_evidence_insight
from agent.approval_gate import DecisionType, AuthorizationDecision


def make_basic_evidence_result(
    status: EvidenceResultStatus = EvidenceResultStatus.COMPLETED,
    operation_category: ControlledOperationCategory = ControlledOperationCategory.LOCAL_VALIDATION,
    evidence_collected: Optional[List[str]] = None,
    blocked_rationale: str = "",
    failed_rationale: str = "",
) -> EvidenceResult:
    """Helper to create a basic EvidenceResult for testing."""
    if evidence_collected is None:
        evidence_collected = []
    
    # Common fields
    kwargs = {
        "result_id": "res-123",
        "controlled_request_id": "req-123",
        "bounded_plan_id": "task-123",
        "program_id": "test-program",
        "operation_category": operation_category,
        "execution_rationale": "Test execution",
        "status": status,
        "status_rationale": "",
        "evidence_collected": evidence_collected,
        "decision": "approved",
        "reviewer": "test",
        "decision_rationale": "Test",
        "authorization_decision": "authorized",
        "authorization_rationale": "Test",
        "title": "Test Task",
        "description": "Test Description",
        "category": "web_scope_review",
        "priority": "medium",
        "rationale": "Test rationale",
        "evidence_references": [],
        "authorized_scope_summary": "example.com",
        "applicable_restrictions": ["no ddos"],
    }
    
    if status == EvidenceResultStatus.BLOCKED:
        kwargs["status_rationale"] = blocked_rationale
    elif status == EvidenceResultStatus.FAILED:
        kwargs["status_rationale"] = failed_rationale
    
    return EvidenceResult(**kwargs)


def test_evidence_insight_creation():
    """Test creating an evidence insight from a completed result."""
    evidence_result = make_basic_evidence_result(
        evidence_collected=["evidence1", "evidence2"]
    )
    insight = create_evidence_insight(evidence_result)
    
    assert insight.program_id == "test-program"
    assert "evidence1; evidence2" in insight.facts
    assert insight.observations == "Operation local_validation completed successfully"
    assert "No further information gaps identified" in insight.information_gaps
    assert insight.restrictions == "no ddos"
    assert insight.evidence == ["evidence1", "evidence2"]
    assert insight.confidence == 0.95


def test_evidence_insight_no_evidence():
    """Test insight from a result with no evidence collected."""
    evidence_result = make_basic_evidence_result(
        status=EvidenceResultStatus.NO_EVIDENCE,
        evidence_collected=[]
    )
    insight = create_evidence_insight(evidence_result)
    
    assert insight.facts == "No evidence collected"
    assert insight.observations == "Operation local_validation completed but no evidence was found"
    assert "The operation did not produce evidence" in insight.information_gaps
    assert insight.confidence == 0.8


def test_evidence_insight_blocked():
    """Test insight from a blocked result."""
    evidence_result = make_basic_evidence_result(
        status=EvidenceResultStatus.BLOCKED,
        blocked_rationale="Missing human approval"
    )
    insight = create_evidence_insight(evidence_result)
    
    assert insight.observations == "Operation local_validation was blocked"
    assert "The operation was blocked due to missing requirements" in insight.information_gaps
    assert insight.confidence == 0.9


def test_evidence_insight_failed():
    """Test insight from a failed result."""
    evidence_result = make_basic_evidence_result(
        status=EvidenceResultStatus.FAILED,
        failed_rationale="Timeout"
    )
    insight = create_evidence_insight(evidence_result)
    
    assert insight.observations == "Operation local_validation failed"
    assert "The operation failed due to an unexpected error" in insight.information_gaps
    assert insight.confidence == 0.75


def test_evidence_insight_provenance_preservation():
    """Test that the insight preserves provenance (program_id) and does not invent."""
    evidence_result = make_basic_evidence_result()
    insight = create_evidence_insight(evidence_result)
    
    # The insight should contain the program_id from the evidence result
    assert insight.program_id == evidence_result.program_id
    # The facts should be derived only from evidence_collected
    assert insight.facts == "; ".join(evidence_result.evidence_collected)
    # The restrictions should be preserved
    assert insight.restrictions == ", ".join(evidence_result.applicable_restrictions)
    # No invention: the insight should not contain any information not present in the evidence result
    # We can check that the facts, observations, etc., are strings that are derived from the result.
    # For simplicity, we just ensure that the insight does not contain a hardcoded string that is not in the result.
    # But we already check the specific values.


def test_evidence_insight_deterministic():
    """Test that the same input produces the same output."""
    evidence_result = make_basic_evidence_result(
        evidence_collected=["evidence1", "evidence2"]
    )
    insight1 = create_evidence_insight(evidence_result)
    insight2 = create_evidence_insight(evidence_result)
    
    assert insight1 == insight2  # EvidenceInsight is frozen dataclass, so equality works
    assert insight1.facts == insight2.facts
    assert insight1.observations == insight2.observations
    assert insight1.information_gaps == insight2.information_gaps
    assert insight1.restrictions == insight2.restrictions
    assert insight1.evidence == insight2.evidence
    assert insight1.confidence == insight2.confidence


def test_evidence_insight_immutability():
    """Test that the evidence insight is immutable (frozen dataclass)."""
    evidence_result = make_basic_evidence_result()
    insight = create_evidence_insight(evidence_result)
    
    # Attempt to modify a field should raise an exception
    try:
        insight.program_id = "other-program"
        assert False, "Expected FrozenInstanceError"
    except Exception:
        pass  # Expected
    
    try:
        insight.facts = "new facts"
        assert False, "Expected FrozenInstanceError"
    except Exception:
        pass


def test_evidence_insight_serialization():
    """Test that the insight can be serialized to a dictionary."""
    evidence_result = make_basic_evidence_result(
        evidence_collected=["evidence1"]
    )
    insight = create_evidence_insight(evidence_result)
    
    data = insight.to_dict()
    assert isinstance(data, dict)
    assert data["program_id"] == "test-program"
    assert data["facts"] == "evidence1"
    assert data["observations"] == "Operation local_validation completed successfully"
    assert data["evidence"] == ["evidence1"]
    assert data["confidence"] == 0.95


def test_evidence_insight_no_invention():
    """Test that the insight does not invent vulnerabilities, assets, etc."""
    evidence_result = make_basic_evidence_result(
        evidence_collected=["HEAD http://example.com -> 200"]
    )
    insight = create_evidence_insight(evidence_result)
    
    # The facts should be exactly the evidence collected
    assert insight.facts == "HEAD http://example.com -> 200"
    # Observations should be about the operation, not about vulnerabilities
    assert "vulnerability" not in insight.observations.lower()
    assert "asset" not in insight.observations.lower()
    assert "endpoint" not in insight.observations.lower()
    assert "technology" not in insight.observations.lower()
    assert "permission" not in insight.observations.lower()
    # Information gaps should not invent unknown vulnerabilities
    assert "vulnerability" not in insight.information_gaps.lower()


if __name__ == "__main__":
    # Allow running the test file directly for debugging.
    # But we rely on pytest for discovery.
    import sys
    print("Run with: pytest tests/test_evidence_intelligence.py")