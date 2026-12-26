"""Tests for the external evidence adapter contract."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from agent.controlled_execution import (
    ControlledResearchRequest,
    ControlledOperationCategory,
)
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.external_adapter import ExternalEvidenceAdapter
from agent.approval_gate import DecisionType, AuthorizationDecision


class MockExternalAdapter(ExternalEvidenceAdapter):
    """A mock external adapter for testing.

    Supports a single operation category: WEB_SCANNING.
    Returns a canned EvidenceResult with some evidence.
    """

    def __init__(self, supported_operation: str = ControlledOperationCategory.WEB_SCANNING.value):
        self._supported_operation = supported_operation
        self.collected_requests: List[ControlledResearchRequest] = []

    def supports_operation(self, operation_category: str) -> bool:
        return operation_category == self._supported_operation

    def collect_evidence(
        self, request: ControlledResearchRequest
    ):
        # Record the request for testing
        self.collected_requests.append(request)
        
        # Build a canned evidence result
        # We must copy the provenance from the request
        evidence_collected = [
            f"Mock external operation {request.operation_category.value} executed",
            f"Target: {request.title}",
        ]
        
        return EvidenceResult(
            result_id=f"mock-res-{request.request_id}",
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.COMPLETED,
            status_rationale="Mock external adapter executed successfully",
            evidence_collected=evidence_collected,
            # Copy all provenance from request
            decision=request.decision.value,
            reviewer=request.reviewer,
            decision_rationale=request.decision_rationale,
            authorization_decision=request.authorization_decision.value,
            authorization_rationale=request.authorization_rationale,
            title=request.title,
            description=request.description,
            category=request.category,
            priority=request.priority,
            rationale=request.rationale,
            evidence_references=[ref.to_dict() for ref in request.evidence_references],
            authorized_scope_summary=request.authorized_scope_summary,
            applicable_restrictions=request.applicable_restrictions.copy(),
        ), None


def test_external_adapter_protocol():
    """Test that the mock adapter implements the ExternalEvidenceAdapter protocol."""
    adapter = MockExternalAdapter()
    assert isinstance(adapter, ExternalEvidenceAdapter)
    assert adapter.supports_operation(ControlledOperationCategory.WEB_SCANNING.value)
    assert not adapter.supports_operation(ControlledOperationCategory.LOCAL_VALIDATION.value)


def test_external_adapter_delegation():
    """Test that the ControlledEvidenceExecutor delegates to an external adapter."""
    from agent.controlled_evidence import ControlledEvidenceExecutor

    # Create a mock adapter
    adapter = MockExternalAdapter()
    # Create an executor with the adapter
    executor = ControlledEvidenceExecutor(adapters=[adapter])

    # Create a controlled research request for an external operation
    request = ControlledResearchRequest(
        request_id="req-123",
        bounded_plan_id="task-123",
        program_id="test-program",
        decision=DecisionType.APPROVED,
        reviewer="test",
        decision_rationale="test",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="test",
        title="Test Task",
        description="Test Description",
        category="web_scope_review",
        priority="medium",
        rationale="Test rationale",
        evidence_references=[],
        authorized_scope_summary="example.com",
        applicable_restrictions=["no ddos"],
        operation_category=ControlledOperationCategory.WEB_SCANNING,  # Not a local operation
        execution_rationale="Testing external adapter",
    )

    # Execute the request
    result, _ = executor.collect_evidence(request)

    # Check that the adapter was called
    assert len(adapter.collected_requests) == 1
    assert adapter.collected_requests[0] == request

    # Check the result
    assert result.status == EvidenceResultStatus.COMPLETED
    assert "Mock external adapter executed successfully" in result.status_rationale
    assert len(result.evidence_collected) == 2
    assert "Mock external operation web_scanning executed" in result.evidence_collected[0]
    assert "Target: Test Task" in result.evidence_collected[1]
    # Provenance should be preserved
    assert result.decision == "approved"
    assert result.program_id == "test-program"


def test_external_adapter_fallback_to_blocked():
    """Test that if no adapter supports the operation, it is blocked."""
    from agent.controlled_evidence import ControlledEvidenceExecutor

    # Create an executor with no adapters
    executor = ControlledEvidenceExecutor(adapters=[])

    # Create a controlled research request for an external operation
    request = ControlledResearchRequest(
        request_id="req-123",
        bounded_plan_id="task-123",
        program_id="test-program",
        decision=DecisionType.APPROVED,
        reviewer="test",
        decision_rationale="test",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="test",
        title="Test Task",
        description="Test Description",
        category="web_scope_review",
        priority="medium",
        rationale="Test rationale",
        evidence_references=[],
        authorized_scope_summary="example.com",
        applicable_restrictions=["no ddos"],
        operation_category=ControlledOperationCategory.WEB_SCANNING,  # Not a local operation
        execution_rationale="Testing external adapter",
    )

    # Execute the request
    result, _ = executor.collect_evidence(request)

    # Check that it is blocked
    assert result.status == EvidenceResultStatus.BLOCKED
    assert "Unsupported operation category: web_scanning" in result.status_rationale
    # Provenance should still be preserved
    assert result.decision == "approved"
    assert result.program_id == "test-program"