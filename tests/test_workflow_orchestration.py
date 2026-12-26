"""Tests for the research workflow orchestration layer (V4.3)."""

from __future__ import annotations

import pytest
from unittest.mock import Mock

from agent.workflow_orchestration import (
    WorkflowState,
    ResearchWorkflow,
    WorkflowOrchestrator,
    run_research_workflow
)
from agent.research_planning import (
    ResearchPlanner,
    ResearchTask,
    ResearchTaskCategory,
    ResearchTaskPriority,
    ResearchTaskStatus
)
from agent.analyst import AnalysisResult, Analyst, StubAnalyst
from agent.approval_gate import (
    AuthorizationGate,
    ResearchTaskDecision,
    AuthorizationDecision,
    DecisionType
)
from agent.controlled_execution import (
    ControlledExecutionGate,
    ControlledResearchRequest,
    ControlledOperationCategory,
    ExecutionValidationResult
)
from agent.controlled_evidence import (
    ControlledEvidenceExecutor,
    EvidenceResult,
    EvidenceResultStatus
)
from agent.evidence_intelligence import EvidenceInsight
from models.program import Program, ProgramStatus, RewardInfo
from models.scope import Scope, ScopeAsset, AssetType, ScopeRestriction
from recommendation import ProgramRecommender, Recommendation
from ingestion.transport import PROVENANCE_TOKEN_FACTORY


def _create_test_provenance_token(test_name: str = "test") -> "ProvenanceToken":
    """Create a test provenance token with EXECUTION_AUTHORIZED classification.
    
    Uses HttpBugcrowdTransport which is registered as EXECUTION_AUTHORIZED
    in the TrustedTransportRegistry.
    """
    return PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", f"test-{test_name}")


def make_basic_program(program_id: str = "test-program") -> Program:
    """Create a basic program for testing."""
    return Program(
        program_id=program_id,
        name="Test Program",
        status=ProgramStatus.ACTIVE,
        reward=RewardInfo(has_bounty=True, min_reward=100.0, max_reward=5000.0),
        scope=Scope(
            program_id=program_id,
            in_scope=[
                ScopeAsset("example.com", AssetType.DOMAIN),
                ScopeAsset("api.example.com", AssetType.API_ENDPOINT)
            ],
            out_of_scope=[
                ScopeAsset("staging.example.com", AssetType.DOMAIN)
            ],
            restrictions=[ScopeRestriction.NO_DDOS, ScopeRestriction.RATE_LIMITED],
            testing_limitations=["No automated scanning", "Business hours only"]
        ),
        restrictions=["Confidential testing - NDA required"]
    )


def make_analysis_result(program_id: str = "test-program") -> AnalysisResult:
    """Create a basic analysis result for testing."""
    return AnalysisResult(
        program_id=program_id,
        facts=f"Program ID: {program_id}, Status: ACTIVE, Has Bounty: True",
        observations="Single domain and API endpoint suggest a focused target",
        information_gaps="Missing detailed asset descriptions and authentication details",
        restrictions="Scope restrictions: no ddos, rate limited. Program restrictions: NDA required",
        areas_of_interest="Web application and API security testing recommended",
        confidence=0.8,
        evidence=[f"program_id={program_id}", "status=ACTIVE", "has_bounty=True"],
        analyst_type="scope-analyst",
        model="test-model"
    )


def make_recommendation(program_id: str = "test-program", score: float = 75.0) -> Recommendation:
    """Create a basic recommendation for testing."""
    return Recommendation(
        program_id=program_id,
        score=score,
        rank=1,
        reasons=["Good opportunity score", "Defined scope and bounty"]
    )


class TestWorkflowOrchestrator:
    """Test the WorkflowOrchestrator class."""
    
    def test_orchestrator_initialization(self):
        """Test that the orchestrator can be initialized with defaults."""
        orchestrator = WorkflowOrchestrator()
        assert orchestrator is not None
        assert orchestrator.research_planner is not None
        assert orchestrator.analyst is not None
        assert orchestrator.authorization_gate is not None
        assert orchestrator.controlled_execution_gate is not None
        assert orchestrator.evidence_executor is not None
        assert orchestrator.program_recommender is not None
    
    def test_create_workflow(self):
        """Test creating a new research workflow."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program()
        
        workflow = orchestrator.create_workflow(program, provenance_token=_create_test_provenance_token("create_workflow"))
        
        assert workflow.state == WorkflowState.CREATED
        assert workflow.program_id == program.program_id
        assert workflow.program == program
        assert workflow.workflow_id is not None
        assert len(workflow.execution_history) == 0
        
        # Check that it was tracked
        retrieved = orchestrator.get_workflow(workflow.workflow_id)
        assert retrieved == workflow
    
    def test_create_workflow_with_options(self):
        """Test creating workflow with recommendation and analysis options."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program()
        
        # Test with both recommendation and analysis
        workflow = orchestrator.create_workflow(
            program,
            generate_recommendation=True,
            run_analysis=True
        )
        
        assert workflow.state == WorkflowState.CREATED
        assert workflow.recommendation is not None
        assert workflow.analysis_result is not None
        
        # Test with only recommendation
        workflow2 = orchestrator.create_workflow(
            program,
            generate_recommendation=True,
            run_analysis=False
        )
        
        assert workflow2.state == WorkflowState.CREATED
        assert workflow2.recommendation is not None
        assert workflow2.analysis_result is None
        
        # Test with only analysis
        workflow3 = orchestrator.create_workflow(
            program,
            generate_recommendation=False,
            run_analysis=True
        )
        
        assert workflow3.state == WorkflowState.CREATED
        assert workflow3.recommendation is None
        assert workflow3.analysis_result is not None
    
    def test_plan_research_tasks_transition(self):
        """Test transitioning from CREATED to PLANNED state."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program()
        
        # Create workflow
        workflow = orchestrator.create_workflow(program, provenance_token=_create_test_provenance_token("plan_transition"))
        assert workflow.state == WorkflowState.CREATED
        
        # Plan research tasks
        new_workflow = orchestrator.plan_research_tasks(workflow)
        
        assert new_workflow.state == WorkflowState.PLANNED
        assert new_workflow.workflow_id == workflow.workflow_id  # Same ID
        assert len(new_workflow.research_tasks) > 0  # Should have planned tasks
        assert "planned_research_tasks" in new_workflow.execution_history
        
        # Original workflow should be unchanged (immutability)
        assert workflow.state == WorkflowState.CREATED
        assert len(workflow.research_tasks) == 0
    
    def test_plan_research_tasks_invalid_transition(self):
        """Test that planning fails from invalid states."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program()
        
        # Create workflow and advance to PLANNED
        workflow = orchestrator.create_workflow(program, provenance_token=_create_test_provenance_token("plan_invalid"))
        workflow = orchestrator.plan_research_tasks(workflow)
        assert workflow.state == WorkflowState.PLANNED
        
        # Try to plan again - should fail
        with pytest.raises(ValueError, match="Cannot plan research tasks from state"):
            orchestrator.plan_research_tasks(workflow)
    
    def test_await_human_approval_transition(self):
        """Test transitioning from PLANNED to AWAITING_APPROVAL state."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program()
        
        # Create workflow and plan tasks
        workflow = orchestrator.create_workflow(program, provenance_token=_create_test_provenance_token("await_approval"))
        workflow = orchestrator.plan_research_tasks(workflow)
        assert workflow.state == WorkflowState.PLANNED
        
        # Await human approval
        new_workflow = orchestrator.await_human_approval(workflow)
        
        assert new_workflow.state == WorkflowState.AWAITING_APPROVAL
        assert new_workflow.workflow_id == workflow.workflow_id
        assert "awaiting_human_approval" in new_workflow.execution_history
        
        # Original workflow unchanged
        assert workflow.state == WorkflowState.PLANNED
    
    def test_record_human_decision_approved(self):
        """Test recording an approved human decision."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program()
        
        # Create workflow through planning
        workflow = orchestrator.create_workflow(program, provenance_token=_create_test_provenance_token("human_decision_approved"))
        workflow = orchestrator.plan_research_tasks(workflow)
        workflow = orchestrator.await_human_approval(workflow)
        assert workflow.state == WorkflowState.AWAITING_APPROVAL
        assert len(workflow.research_tasks) > 0
        
        # Record human approval on first task
        task = workflow.research_tasks[0]
        new_workflow = orchestrator.record_human_decision(
            workflow,
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="human-reviewer-1",
            rationale="Looks good for testing"
        )
        
        assert new_workflow.state == WorkflowState.APPROVED
        assert new_workflow.task_decision is not None
        assert new_workflow.task_decision.task_id == task.task_id
        assert new_workflow.task_decision.decision == DecisionType.APPROVED
        assert new_workflow.task_decision.reviewer == "human-reviewer-1"
        assert new_workflow.task_decision.rationale == "Looks good for testing"
        assert "human_decision_approved" in new_workflow.execution_history
        
        # Original workflow unchanged
        assert workflow.state == WorkflowState.AWAITING_APPROVAL
        assert workflow.task_decision is None
    
    def test_record_human_decision_rejected(self):
        """Test recording a rejected human decision."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program()
        
        # Create workflow through planning
        workflow = orchestrator.create_workflow(program, provenance_token=_create_test_provenance_token("human_decision_rejected"))
        workflow = orchestrator.plan_research_tasks(workflow)
        workflow = orchestrator.await_human_approval(workflow)
        assert workflow.state == WorkflowState.AWAITING_APPROVAL
        
        # Record human rejection on first task
        task = workflow.research_tasks[0]
        new_workflow = orchestrator.record_human_decision(
            workflow,
            task_id=task.task_id,
            decision=DecisionType.REJECTED,
            reviewer="human-reviewer-1",
            rationale="Not appropriate for testing"
        )
        
        assert new_workflow.state == WorkflowState.BLOCKED  # Rejected leads to blocked
        assert new_workflow.task_decision is not None
        assert new_workflow.task_decision.decision == DecisionType.REJECTED
        assert "human_decision_rejected" in new_workflow.execution_history
    
    def test_record_human_decision_invalid_transition(self):
        """Test that recording decision fails from invalid states."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program()
        
        # Create workflow but don't advance to AWAITING_APPROVAL
        workflow = orchestrator.create_workflow(program, provenance_token=_create_test_provenance_token("human_decision_invalid"))
        assert workflow.state == WorkflowState.CREATED
        
        # Try to record decision - should fail
        with pytest.raises(ValueError, match="Cannot record human decision from state"):
            orchestrator.record_human_decision(
                workflow,
                task_id="task-123",
                decision=DecisionType.APPROVED,
                reviewer="test",
                rationale="test"
            )
    
    def test_authorize_task_success(self):
        """Test successful authorization leading to EXECUTING state."""
        # Create a mock authorization gate
        mock_auth_gate = Mock()
        mock_auth_gate.authorize.return_value = AuthorizationDecision.AUTHORIZED
        
        orchestrator = WorkflowOrchestrator(authorization_gate=mock_auth_gate)
        program = make_basic_program()
        
        # Create workflow through human approval
        workflow = orchestrator.create_workflow(program, provenance_token=_create_test_provenance_token("authorize_success"))
        workflow = orchestrator.plan_research_tasks(workflow)
        workflow = orchestrator.await_human_approval(workflow)
        
        # Approve first task
        task = workflow.research_tasks[0]
        workflow = orchestrator.record_human_decision(
            workflow,
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="human-reviewer-1",
            rationale="Looks good"
        )
        assert workflow.state == WorkflowState.APPROVED
        
        # Authorize the task
        new_workflow = orchestrator.authorize_task(workflow)
        
        # Should succeed and move to EXECUTING
        assert new_workflow.state == WorkflowState.EXECUTING
        assert new_workflow.bounded_research_plan is not None
        assert new_workflow.controlled_research_request is not None
        assert "authorized_and_created_controlled_request" in new_workflow.execution_history
        
        # Verify the gate was called
        mock_auth_gate.authorize.assert_called_once()
    
    def test_authorize_task_failure(self):
        """Test failed authorization leading to BLOCKED state."""
        # Create a mock authorization gate that returns BLOCKED
        mock_auth_gate = Mock()
        mock_auth_gate.authorize.return_value = AuthorizationDecision.BLOCKED
        
        orchestrator = WorkflowOrchestrator(authorization_gate=mock_auth_gate)
        program = make_basic_program()
        
        # Create workflow through human approval
        workflow = orchestrator.create_workflow(program, provenance_token=_create_test_provenance_token("authorize_failure"))
        workflow = orchestrator.plan_research_tasks(workflow)
        workflow = orchestrator.await_human_approval(workflow)
        
        # Approve first task
        task = workflow.research_tasks[0]
        workflow = orchestrator.record_human_decision(
            workflow,
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="human-reviewer-1",
            rationale="Looks good"
        )
        assert workflow.state == WorkflowState.APPROVED
        
        # Authorize the task
        new_workflow = orchestrator.authorize_task(workflow)
        
        # Should fail and move to BLOCKED
        assert new_workflow.state == WorkflowState.BLOCKED
        assert new_workflow.bounded_research_plan is None  # No plan created on failure
        assert new_workflow.controlled_research_request is None
        assert "authorization_blocked" in str(new_workflow.execution_history).lower()
    
    def test_authorize_task_invalid_transition(self):
        """Test that authorization fails from invalid states."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program()
        
        # Create workflow but don't advance to APPROVED
        workflow = orchestrator.create_workflow(program, provenance_token=_create_test_provenance_token("authorize_invalid"))
        workflow = orchestrator.plan_research_tasks(workflow)
        workflow = orchestrator.await_human_approval(workflow)
        assert workflow.state == WorkflowState.AWAITING_APPROVAL  # Not approved yet
        
        # Try to authorize - should fail
        with pytest.raises(ValueError, match="Cannot authorize from state"):
            orchestrator.authorize_task(workflow)
    
    def test_execute_controlled_research_success(self):
        """Test successful controlled research execution."""
        # Create mocks
        mock_auth_gate = Mock()
        mock_auth_gate.authorize.return_value = AuthorizationDecision.AUTHORIZED
        
        mock_evidence_executor = Mock()
        mock_evidence_result = EvidenceResult(
            result_id="res-123",
            controlled_request_id="req-123",
            bounded_plan_id="task-123",
            program_id="test-program",
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            execution_rationale="Test execution",
            status=EvidenceResultStatus.COMPLETED,
            status_rationale="Test completed successfully",
            evidence_collected=["evidence1", "evidence2"],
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
        mock_evidence_executor.collect_evidence.return_value = (mock_evidence_result, None)
        
        orchestrator = WorkflowOrchestrator(
            authorization_gate=mock_auth_gate,
            evidence_executor=mock_evidence_executor
        )
        program = make_basic_program()
        
        # Create workflow through authorization (mocked)
        workflow = orchestrator.create_workflow(program, provenance_token=_create_test_provenance_token("execute_success"))
        workflow = orchestrator.plan_research_tasks(workflow)
        workflow = orchestrator.await_human_approval(workflow)
        
        # Approve first task
        task = workflow.research_tasks[0]
        workflow = orchestrator.record_human_decision(
            workflow,
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="human-reviewer-1",
            rationale="Looks good"
        )
        assert workflow.state == WorkflowState.APPROVED
        
        # Mock authorization to succeed
        workflow = orchestrator.authorize_task(workflow)
        
        # Execute controlled research
        new_workflow = orchestrator.execute_controlled_research(workflow)
        
        # Should succeed and move to EVIDENCE_COLLECTED
        assert new_workflow.state == WorkflowState.EVIDENCE_COLLECTED
        assert new_workflow.evidence_result is not None
        assert new_workflow.evidence_result.status == EvidenceResultStatus.COMPLETED
        assert "evidence_collected" in new_workflow.execution_history
        
        # Verify the executor was called
        mock_evidence_executor.collect_evidence.assert_called_once()
    
    def test_execute_controlled_research_validation_failure(self):
        """Test failed execution validation leading to BLOCKED state."""
        program = make_basic_program()
        # Create mocks
        mock_auth_gate = Mock()
        mock_auth_gate.authorize.return_value = AuthorizationDecision.AUTHORIZED
        
        mock_controlled_execution_gate = Mock()
        mock_controlled_execution_gate.validate_request.return_value = ExecutionValidationResult.UNAUTHORIZED_PLAN
        # Configure create_controlled_request to return a mock ControlledResearchRequest
        mock_request = Mock()
        mock_request.evidence_references = []  # empty list to avoid iteration error
        # Set other attributes accessed by collect_evidence
        mock_request.request_id = "req-123"
        mock_request.operation_category = ControlledOperationCategory.LOCAL_VALIDATION
        mock_request.bounded_plan_id = "task-123"
        mock_request.program_id = program.program_id
        mock_request.decision = DecisionType.APPROVED
        mock_request.reviewer = "test"
        mock_request.decision_rationale = "test"
        mock_request.authorization_decision = AuthorizationDecision.AUTHORIZED
        mock_request.authorization_rationale = "test"
        mock_request.title = "Test Task"
        mock_request.description = "Test Description"
        mock_request.category = "web_scope_review"
        mock_request.priority = "medium"
        mock_request.rationale = "Test rationale"
        mock_request.authorized_scope_summary = "example.com"
        mock_request.applicable_restrictions = ["no ddos"]
        mock_controlled_execution_gate.create_controlled_request.return_value = mock_request
        
        orchestrator = WorkflowOrchestrator(
            authorization_gate=mock_auth_gate,
            controlled_execution_gate=mock_controlled_execution_gate
        )
        
        # Create workflow through execution state (mocked)
        workflow = orchestrator.create_workflow(program, provenance_token=_create_test_provenance_token("execute_failure"))
        workflow = orchestrator.plan_research_tasks(workflow)
        workflow = orchestrator.await_human_approval(workflow)
        
        # Approve first task
        task = workflow.research_tasks[0]
        workflow = orchestrator.record_human_decision(
            workflow,
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="human-reviewer-1",
            rationale="Looks good"
        )
        
        # Mock authorization to succeed
        workflow = orchestrator.authorize_task(workflow)
        
        assert workflow.state == WorkflowState.EXECUTING
        
        # Try to execute - should fail validation
        new_workflow = orchestrator.execute_controlled_research(workflow)
        
        # Should fail and move to BLOCKED
        assert new_workflow.state == WorkflowState.BLOCKED
        assert new_workflow.evidence_result is None
        assert "execution_validation_failed" in new_workflow.execution_history[-1]
        assert "unauthorized_plan" in new_workflow.error_rationale
    
    def test_generate_evidence_insight_success(self):
        """Test successful evidence insight generation."""
        # Create mocks
        mock_auth_gate = Mock()
        mock_auth_gate.authorize.return_value = AuthorizationDecision.AUTHORIZED
        
        mock_controlled_execution_gate = Mock()
        mock_controlled_execution_gate.validate_request.return_value = ExecutionValidationResult.VALID
        
        mock_evidence_executor = Mock()
        mock_evidence_result = EvidenceResult(
            result_id="res-123",
            controlled_request_id="req-123",
            bounded_plan_id="task-123",
            program_id="test-program",
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            execution_rationale="Test execution",
            status=EvidenceResultStatus.COMPLETED,
            status_rationale="Test completed successfully",
            evidence_collected=["HEAD http://example.com -> 200"],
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
        mock_evidence_executor.collect_evidence.return_value = (mock_evidence_result, None)
        
        orchestrator = WorkflowOrchestrator(
            authorization_gate=mock_auth_gate,
            controlled_execution_gate=mock_controlled_execution_gate,
            evidence_executor=mock_evidence_executor
        )
        program = make_basic_program()
        
        # Create workflow through evidence collection (mocked)
        workflow = orchestrator.create_workflow(program)
        workflow = orchestrator.plan_research_tasks(workflow)
        workflow = orchestrator.await_human_approval(workflow)
        
        # Approve first task
        task = workflow.research_tasks[0]
        workflow = orchestrator.record_human_decision(
            workflow,
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="human-reviewer-1",
            rationale="Looks good"
        )
        
        # Mock authorization to succeed
        workflow = orchestrator.authorize_task(workflow)
        
        # Mock execution to succeed
        workflow = orchestrator.execute_controlled_research(workflow)
        
        assert workflow.state == WorkflowState.EVIDENCE_COLLECTED
        assert workflow.evidence_result is not None
        
        # Generate evidence insight
        new_workflow = orchestrator.generate_evidence_insight(workflow)
        
        # Should succeed and move to COMPLETED
        assert new_workflow.state == WorkflowState.COMPLETED
        assert new_workflow.evidence_insight is not None
        assert isinstance(new_workflow.evidence_insight, EvidenceInsight)
        assert "evidence_insight_generated" in new_workflow.execution_history
        
        # Verify insight contains expected data
        assert new_workflow.evidence_insight.program_id == program.program_id
        assert "HEAD http://example.com -> 200" in new_workflow.evidence_insight.facts
        assert new_workflow.evidence_insight.confidence == 0.95  # For COMPLETED with evidence
    
    def test_generate_evidence_insight_invalid_transition(self):
        """Test that insight generation fails from invalid states."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program()
        
        # Create workflow but don't advance to EVIDENCE_COLLECTED
        workflow = orchestrator.create_workflow(program)
        assert workflow.state == WorkflowState.CREATED
        
        # Try to generate insight - should fail
        with pytest.raises(ValueError, match="Cannot generate insight from state"):
            orchestrator.generate_evidence_insight(workflow)
    
    def test_workflow_immutability_through_transitions(self):
        """Test that workflow objects are immutable through state transitions."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program()
        
        # Create workflow
        original_workflow = orchestrator.create_workflow(program)
        original_state = original_workflow.state
        original_id = original_workflow.workflow_id
        original_program_id = original_workflow.program_id
        
        # Plan tasks
        planned_workflow = orchestrator.plan_research_tasks(original_workflow)
        
        # Original should be unchanged
        assert original_workflow.state == original_state
        assert original_workflow.workflow_id == original_id
        assert original_workflow.program_id == original_program_id
        assert len(original_workflow.research_tasks) == 0
        
        # New workflow should have progressed
        assert planned_workflow.state == WorkflowState.PLANNED
        assert planned_workflow.workflow_id == original_id  # Same ID
        assert planned_workflow.program_id == original_program_id
        assert len(planned_workflow.research_tasks) > 0
    
    def test_get_workflow(self):
        """Test retrieving workflows by ID."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program()
        
        workflow = orchestrator.create_workflow(program)
        workflow_id = workflow.workflow_id
        
        # Should be able to retrieve it
        retrieved = orchestrator.get_workflow(workflow_id)
        assert retrieved == workflow
        
        # Should return None for non-existent ID
        assert orchestrator.get_workflow("non-existent-id") is None
    
    def test_reset_tracking(self):
        """Test resetting workflow tracking."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program()
        
        # Create a workflow
        workflow = orchestrator.create_workflow(program)
        workflow_id = workflow.workflow_id
        
        # Verify it's tracked
        assert orchestrator.get_workflow(workflow_id) is not None
        
        # Reset tracking
        orchestrator.reset_tracking()
        
        # Should no longer be retrievable
        assert orchestrator.get_workflow(workflow_id) is None


class TestConvenienceFunction:
    """Test the convenience function for running workflows."""
    
    def test_run_research_workflow_minimal(self):
        """Test running a minimal workflow with convenience function."""
        program = make_basic_program()
        
        # Run without auto-approve/authorize
        workflow = run_research_workflow(
            program,
            generate_recommendation=True,
            run_analysis=True,
            auto_approve=False,
            auto_authorize=False
        )
        
        # Should be in AWAITING_APPROVAL state (planned but not approved)
        assert workflow.state == WorkflowState.AWAITING_APPROVAL
        assert workflow.program_id == program.program_id
        assert workflow.recommendation is not None
        assert workflow.analysis_result is not None
        assert len(workflow.research_tasks) > 0
        assert workflow.task_decision is None  # Not approved yet
    
    def test_run_research_workflow_auto_approve(self):
        """Test running workflow with auto-approve."""
        program = make_basic_program()
        
        # Run with auto-approve but without auto-authorize
        workflow = run_research_workflow(
            program,
            generate_recommendation=True,
            run_analysis=True,
            auto_approve=True,
            auto_authorize=False
        )
        
        # Should be in APPROVED state (approved but not authorized)
        assert workflow.state == WorkflowState.APPROVED
        assert workflow.task_decision is not None
        assert workflow.task_decision.decision == DecisionType.APPROVED
        assert workflow.bounded_research_plan is None  # Not authorized yet
        assert workflow.controlled_research_request is None  # Not executed yet
    
    def test_run_research_workflow_auto_approve_and_authorize(self):
        """Test running workflow with both auto-approve and auto-authorize."""
        program = make_basic_program()
        
        # Run with both auto-approve and auto-authorize
        workflow = run_research_workflow(
            program,
            generate_recommendation=True,
            run_analysis=True,
            auto_approve=True,
            auto_authorize=True
        )
        
        # Should progress through to evidence collection or completion
        # Depending on how the mocks work in the convenience function
        assert workflow.state in [
            WorkflowState.APPROVED, 
            WorkflowState.EXECUTING, 
            WorkflowState.EVIDENCE_COLLECTED,
            WorkflowState.COMPLETED
        ]
        
        # Should have gone through the approval process
        assert workflow.task_decision is not None
        assert workflow.task_decision.decision == DecisionType.APPROVED
    
    def test_convenience_function_preserves_immutability(self):
        """Test that the convenience function doesn't mutate input objects."""
        program = make_basic_program()
        
        # Store original values
        original_name = program.name
        original_status = program.status
        original_scope_in_scope_len = len(program.scope.in_scope) if program.scope else 0
        
        # Run workflow
        workflow = run_research_workflow(
            program,
            generate_recommendation=True,
            run_analysis=True,
            auto_approve=False,
            auto_authorize=False
        )
        
        # Verify program unchanged
        assert program.name == original_name
        assert program.status == original_status
        assert len(program.scope.in_scope) if program.scope else 0 == original_scope_in_scope_len


class TestWorkflowIntegration:
    """Test integration with existing architecture components."""
    
    def test_workflow_preserves_provenance(self):
        """Test that workflow preserves provenance through all stages."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program()
        
        # Track the program ID through the workflow
        original_program_id = program.program_id
        
        workflow = orchestrator.create_workflow(program)
        assert workflow.program_id == original_program_id
        
        workflow = orchestrator.plan_research_tasks(workflow)
        assert workflow.program_id == original_program_id
        
        workflow = orchestrator.await_human_approval(workflow)
        assert workflow.program_id == original_program_id
        
        # Even if we block it, program ID should be preserved
        workflow = orchestrator.record_human_decision(
            workflow,
            task_id=workflow.research_tasks[0].task_id if workflow.research_tasks else "task-123",
            decision=DecisionType.REJECTED,
            reviewer="test",
            rationale="Test rejection"
        )
        assert workflow.program_id == original_program_id
        assert workflow.state == WorkflowState.BLOCKED
    
    def test_workflow_deterministic_behavior(self):
        """Test that same inputs produce same workflow progression."""
        orchestrator1 = WorkflowOrchestrator()
        orchestrator2 = WorkflowOrchestrator()
        
        program1 = make_basic_program("prog-1")
        program2 = make_basic_program("prog-1")  # Same program ID
        
        # Create workflows with same parameters
        workflow1 = orchestrator1.create_workflow(
            program1,
            generate_recommendation=True,
            run_analysis=True
        )
        
        workflow2 = orchestrator2.create_workflow(
            program2,
            generate_recommendation=True,
            run_analysis=True
        )
        
        # Initial states should be identical
        assert workflow1.state == workflow2.state
        assert workflow1.program_id == workflow2.program_id
        assert workflow1.recommendation is not None and workflow2.recommendation is not None
        assert workflow1.recommendation.score == workflow2.recommendation.score
        assert workflow1.analysis_result is not None and workflow2.analysis_result is not None
        assert workflow1.analysis_result.confidence == workflow2.analysis_result.confidence
        
        # Plan tasks
        workflow1 = orchestrator1.plan_research_tasks(workflow1)
        workflow2 = orchestrator2.plan_research_tasks(workflow2)
        
        # Should have same number of tasks
        assert len(workflow1.research_tasks) == len(workflow2.research_tasks)
        
        # Task details should be similar (task_id will differ due to UUID)
        for t1, t2 in zip(workflow1.research_tasks, workflow2.research_tasks):
            assert t1.program_id == t2.program_id
            assert t1.category == t2.category
            assert t1.priority == t2.priority
            assert t1.title == t2.title  # Should be deterministic
    
    def test_workflow_no_invention_of_information(self):
        """Test that workflow doesn't invent assets, endpoints, or technologies."""
        orchestrator = WorkflowOrchestrator()
        # Create a program with minimal scope to detect invention
        program = Program(
            program_id="no-invention-test",
            name="Test Program",
            status=ProgramStatus.ACTIVE,
            reward=RewardInfo(has_bounty=True),
            scope=Scope(
                program_id="no-invention-test",
                in_scope=[],  # Empty scope
                out_of_scope=[],
                restrictions=[],
                testing_limitations=[]
            )
        )
        
        workflow = orchestrator.create_workflow(program)
        workflow = orchestrator.plan_research_tasks(workflow)
        
        # Check that no task mentions specific forbidden terms that weren't in the program
        forbidden_terms = [
            "example.com", "api", "web", "database", "server", 
            "localhost", "127.0.0.1", "0.0.0.0", "admin", "login",
            "google", "microsoft", "amazon"  # Common invented terms
        ]
        
        for task in workflow.research_tasks:
            task_text = (task.title + " " + task.description + " " + task.rationale).lower()
            for term in forbidden_terms:
                assert term not in task_text, f"Forbidden term '{term}' found in task: {task.title}"
    
    def test_workflow_no_mutation_of_source_objects(self):
        """Test that workflow doesn't mutate source objects."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program()
        
        # Store original values
        original_program_name = program.name
        original_program_status = program.status
        original_scope_in_scope_len = len(program.scope.in_scope) if program.scope else 0
        original_program_restrictions_len = len(program.restrictions)
        
        # Run through several workflow steps
        workflow = orchestrator.create_workflow(program)
        workflow = orchestrator.plan_research_tasks(workflow)
        workflow = orchestrator.await_human_approval(workflow)
        
        if workflow.research_tasks:
            task = workflow.research_tasks[0]
            original_task_title = task.title
            original_task_description = task.description
            
            # Record a decision
            workflow = orchestrator.record_human_decision(
                workflow,
                task_id=task.task_id,
                decision=DecisionType.APPROVED,
                reviewer="test-reviewer",
                rationale="Test rationale"
            )
        
        # Verify source objects unchanged
        assert program.name == original_program_name
        assert program.status == original_program_status
        assert len(program.scope.in_scope) if program.scope else 0 == original_scope_in_scope_len
        assert len(program.restrictions) == original_program_restrictions_len
        
        if workflow.research_tasks:
            task = workflow.research_tasks[0]
            assert task.title == original_task_title
            assert task.description == original_task_description


class TestPerTestCaseApproval:
    """Tests for per-test-case human approval enforcement (V6.5 Phase 4.5)."""
    
    def make_ai_workflow(self) -> ResearchWorkflow:
        """Create a workflow ready for AI-generated test cases (no task_id)."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import AuthorizationGate
        from agent.controlled_execution import ControlledExecutionGate
        from agent.controlled_evidence import ControlledEvidenceExecutor
        
        mock_auth_gate = Mock()
        mock_auth_gate.authorize.return_value = AuthorizationDecision.AUTHORIZED
        
        orchestrator = WorkflowOrchestrator(authorization_gate=mock_auth_gate)
        program = make_basic_program()
        
        workflow = orchestrator.create_workflow(program, provenance_token=_create_test_provenance_token("ai_workflow"))
        workflow = orchestrator.plan_research_tasks(workflow)
        workflow = orchestrator.await_human_approval(workflow)
        
        task = workflow.research_tasks[0]
        workflow = orchestrator.record_human_decision(
            workflow,
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="human-reviewer-1",
            rationale="Looks good"
        )
        
        workflow = orchestrator.authorize_task(workflow)
        
        return workflow
    
    def test_ai_test_case_without_approval_fails_at_execution(self):
        """AI-generated test case without per-test-case approval fails at execution."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory
        from agent.controlled_evidence import EvidenceResultStatus
        
        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()
        
        # Create AI-generated test case (task_id=None)
        test_case = SecurityTestCase(
            test_case_id="ai-test-1",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,  # AI-generated
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_objective="AI proposal test",
            test_parameters={"check_type": "http_get_evidence", "target_url": "http://example.com"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        # Execute without per-test-case approval - should fail with BLOCKED status (missing approval caught)
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=["ai-test-1"])
        
        result = new_workflow.test_case_evidence_results["ai-test-1"]
        assert result.status == EvidenceResultStatus.BLOCKED
        assert "approval" in result.status_rationale.lower()
    
    def test_ai_test_case_with_approval_passes_at_execution(self):
        """AI-generated test case with per-test-case approval passes at execution."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory
        from agent.approval_gate import ResearchTaskDecision, DecisionType
        from agent.controlled_evidence import EvidenceResultStatus
        
        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()
        
        test_case = SecurityTestCase(
            test_case_id="ai-test-2",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,  # AI-generated
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="AI proposal test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        # Add per-test-case approval
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={
                "ai-test-2": ResearchTaskDecision(
                    task_id="ai-test-2",
                    decision=DecisionType.APPROVED,
                    reviewer="human-reviewer-1",
                    rationale="Approved for testing"
                )
            },
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=["ai-test-2"])
        
        result = new_workflow.test_case_evidence_results["ai-test-2"]
        assert result.status == EvidenceResultStatus.COMPLETED
    
    def test_v61_test_case_uses_workflow_approval(self):
        """V6.1 test case (with task_id) uses workflow approval."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory
        from agent.controlled_evidence import EvidenceResultStatus
        
        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()
        
        task_id = workflow.research_tasks[0].task_id
        
        # Create V6.1 test case (with task_id)
        test_case = SecurityTestCase(
            test_case_id="v61-test-1",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=task_id,  # V6.1 test case
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="V6.1 test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=["v61-test-1"])
        
        result = new_workflow.test_case_evidence_results["v61-test-1"]
        assert result.status == EvidenceResultStatus.COMPLETED
    
    def test_v61_test_case_without_workflow_approval_fails(self):
        """V6.1 test case without workflow approval fails."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory
        from agent.approval_gate import ResearchTaskDecision, DecisionType
        from agent.controlled_evidence import EvidenceResultStatus
        
        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()
        
        task_id = workflow.research_tasks[0].task_id
        
        # Create V6.1 test case but reject the task decision
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=ResearchTaskDecision(
                task_id=task_id,
                decision=DecisionType.REJECTED,
                reviewer="human-reviewer-1",
                rationale="Not approved"
            ),
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases,
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        test_case = SecurityTestCase(
            test_case_id="v61-test-2",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=task_id,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="V6.1 test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=["v61-test-2"])
        
        result = new_workflow.test_case_evidence_results["v61-test-2"]
        assert result.status == EvidenceResultStatus.BLOCKED
        assert "approval" in result.status_rationale.lower()
    
    def test_approve_security_test_case_method(self):
        """Test approve_security_test_case() method correctly records decision."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory
        
        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()
        
        test_case = SecurityTestCase(
            test_case_id="ai-test-3",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="AI proposal test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={},
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        # Approve the test case (always approves, no decision parameter)
        workflow = orchestrator.approve_security_test_case(
            workflow,
            test_case_id="ai-test-3",
            reviewer="human-reviewer-1",
            rationale="Approved"
        )
        
        assert "ai-test-3" in workflow.test_case_decisions
        assert workflow.test_case_decisions["ai-test-3"].decision == DecisionType.APPROVED
        assert workflow.test_case_decisions["ai-test-3"].reviewer == "human-reviewer-1"
        assert workflow.test_case_decisions["ai-test-3"].rationale == "Approved"
    
    def test_approve_security_test_case_rejects_invalid_id(self):
        """Test approve_security_test_case() rejects invalid test_case_id."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory
        
        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()
        
        test_case = SecurityTestCase(
            test_case_id="ai-test-4",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="AI proposal test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={},
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        # Try to approve non-existent test case
        try:
            orchestrator.approve_security_test_case(
                workflow,
                test_case_id="non-existent",
                reviewer="human-reviewer-1",
                rationale="Approved"
            )
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "not found" in str(e).lower()
    
    def test_test_case_decisions_serialization(self):
        """Test workflow.test_case_decisions serializes to dict correctly."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import ResearchTaskDecision, DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory
        
        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()
        
        test_case = SecurityTestCase(
            test_case_id="ai-test-5",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="AI proposal test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={
                "ai-test-5": ResearchTaskDecision(
                    task_id="ai-test-5",
                    decision=DecisionType.APPROVED,
                    reviewer="human-reviewer-1",
                    rationale="Approved"
                )
            },
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        data = workflow.to_dict()
        
        assert "test_case_decisions" in data
        assert "ai-test-5" in data["test_case_decisions"]
        decision_data = data["test_case_decisions"]["ai-test-5"]
        assert decision_data["task_id"] == "ai-test-5"
        assert decision_data["decision"] == "approved"
        assert decision_data["reviewer"] == "human-reviewer-1"
        assert decision_data["rationale"] == "Approved"
    
    def test_test_case_decisions_deserialization(self):
        """Test workflow.test_case_decisions deserializes from dict correctly."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import ResearchTaskDecision, DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory
        
        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()
        
        test_case = SecurityTestCase(
            test_case_id="ai-test-6",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="AI proposal test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={
                "ai-test-6": ResearchTaskDecision(
                    task_id="ai-test-6",
                    decision=DecisionType.APPROVED,
                    reviewer="human-reviewer-1",
                    rationale="Approved"
                )
            },
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        data = workflow.to_dict()
        reconstructed = ResearchWorkflow.from_dict(data)
        
        assert "ai-test-6" in reconstructed.test_case_decisions
        decision = reconstructed.test_case_decisions["ai-test-6"]
        assert isinstance(decision, ResearchTaskDecision)
        assert decision.task_id == "ai-test-6"
        assert decision.decision == DecisionType.APPROVED
        assert decision.reviewer == "human-reviewer-1"
        assert decision.rationale == "Approved"
    
    def test_test_case_decisions_survives_persistence_roundtrip(self):
        """Test test_case_decisions survives workflow persistence round-trip."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import ResearchTaskDecision, DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory
        
        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()
        
        test_case = SecurityTestCase(
            test_case_id="ai-test-7",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="AI proposal test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={
                "ai-test-7": ResearchTaskDecision(
                    task_id="ai-test-7",
                    decision=DecisionType.APPROVED,
                    reviewer="human-reviewer-1",
                    rationale="Approved"
                )
            },
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        # Round-trip
        data = workflow.to_dict()
        reconstructed = ResearchWorkflow.from_dict(data)
        data2 = reconstructed.to_dict()
        reconstructed2 = ResearchWorkflow.from_dict(data2)
        
        assert "ai-test-7" in reconstructed2.test_case_decisions
        decision = reconstructed2.test_case_decisions["ai-test-7"]
        assert decision.decision == DecisionType.APPROVED
        assert decision.reviewer == "human-reviewer-1"
        assert decision.rationale == "Approved"
    
    def test_per_test_case_approval_enforcement_at_execution(self):
        """Test per-test-case approval enforcement at _create_controlled_request_from_test_case."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory
        from agent.controlled_evidence import EvidenceResultStatus
        
        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()
        
        # Create two AI test cases - one approved, one not
        test_case_approved = SecurityTestCase(
            test_case_id="ai-approved",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Approved AI test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        test_case_not_approved = SecurityTestCase(
            test_case_id="ai-not-approved",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Not approved AI test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case_approved, test_case_not_approved],
            test_case_decisions={
                "ai-approved": ResearchTaskDecision(
                    task_id="ai-approved",
                    decision=DecisionType.APPROVED,
                    reviewer="human-reviewer-1",
                    rationale="Approved"
                )
            },
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        new_workflow = orchestrator.execute_security_test_cases(workflow)
        
        # Approved test case should complete
        assert new_workflow.test_case_evidence_results["ai-approved"].status == EvidenceResultStatus.COMPLETED
        
        # Not approved test case should fail
        assert new_workflow.test_case_evidence_results["ai-not-approved"].status == EvidenceResultStatus.BLOCKED
        assert "approval" in new_workflow.test_case_evidence_results["ai-not-approved"].status_rationale.lower()
    
    def test_ai_test_case_approval_binding_to_test_case_id(self):
        """Test AI test case approval decision binding to test_case_id."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory
        from agent.controlled_evidence import EvidenceResultStatus
        
        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()
        
        test_case = SecurityTestCase(
            test_case_id="ai-binding-test",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Binding test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={
                "ai-binding-test": ResearchTaskDecision(
                    task_id="ai-binding-test",
                    decision=DecisionType.APPROVED,
                    reviewer="human-reviewer-1",
                    rationale="Approved"
                )
            },
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=["ai-binding-test"])
        
        result = new_workflow.test_case_evidence_results["ai-binding-test"]
        assert result.status == EvidenceResultStatus.COMPLETED
        # Verify the decision used was the per-test-case one
        assert result.decision == DecisionType.APPROVED.value
        assert result.reviewer == "human-reviewer-1"
    
    def test_v61_test_case_approval_binding_to_task_id(self):
        """Test V6.1 test case approval decision binding to task_id."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory
        from agent.controlled_evidence import EvidenceResultStatus
        
        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()
        
        task_id = workflow.research_tasks[0].task_id
        
        test_case = SecurityTestCase(
            test_case_id="v61-binding-test",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=task_id,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="V6.1 binding test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=["v61-binding-test"])
        
        result = new_workflow.test_case_evidence_results["v61-binding-test"]
        assert result.status == EvidenceResultStatus.COMPLETED
        # Verify the decision used was the workflow-level one (from task)
        assert result.decision == DecisionType.APPROVED.value
        assert result.reviewer == workflow.task_decision.reviewer
    
    def test_mixed_workflow_ai_and_v61_different_approval_paths(self):
        """Test mixed workflow: AI test cases + V6.1 test cases with different approval paths."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory
        from agent.controlled_evidence import EvidenceResultStatus
        
        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()
        
        task_id = workflow.research_tasks[0].task_id
        
        # AI test case (task_id=None)
        ai_test_case = SecurityTestCase(
            test_case_id="ai-mixed-test",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="AI mixed test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        # V6.1 test case (with task_id)
        v61_test_case = SecurityTestCase(
            test_case_id="v61-mixed-test",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=task_id,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="V6.1 mixed test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [ai_test_case, v61_test_case],
            test_case_decisions={
                "ai-mixed-test": ResearchTaskDecision(
                    task_id="ai-mixed-test",
                    decision=DecisionType.APPROVED,
                    reviewer="human-reviewer-1",
                    rationale="AI approved"
                )
            },
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        new_workflow = orchestrator.execute_security_test_cases(workflow)
        
        # Both should complete - AI uses per-test-case, V6.1 uses workflow
        assert new_workflow.test_case_evidence_results["ai-mixed-test"].status == EvidenceResultStatus.COMPLETED
        assert new_workflow.test_case_evidence_results["v61-mixed-test"].status == EvidenceResultStatus.COMPLETED
    
    def test_approval_decision_persistence_in_to_dict(self):
        """Test approval decision persistence in ResearchWorkflow.to_dict()."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import ResearchTaskDecision, DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory
        
        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()
        
        test_case = SecurityTestCase(
            test_case_id="ai-persist-test",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Persistence test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={
                "ai-persist-test": ResearchTaskDecision(
                    task_id="ai-persist-test",
                    decision=DecisionType.APPROVED,
                    reviewer="human-reviewer-1",
                    rationale="Persisted approval"
                )
            },
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        data = workflow.to_dict()
        
        assert "test_case_decisions" in data
        assert "ai-persist-test" in data["test_case_decisions"]
        assert data["test_case_decisions"]["ai-persist-test"]["decision"] == "approved"
        assert data["test_case_decisions"]["ai-persist-test"]["rationale"] == "Persisted approval"
    
    def test_approval_decision_restoration_in_from_dict(self):
        """Test approval decision restoration in ResearchWorkflow.from_dict()."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import ResearchTaskDecision, DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory
        
        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()
        
        test_case = SecurityTestCase(
            test_case_id="ai-restore-test",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Restoration test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={
                "ai-restore-test": ResearchTaskDecision(
                    task_id="ai-restore-test",
                    decision=DecisionType.APPROVED,
                    reviewer="human-reviewer-1",
                    rationale="Restored approval"
                )
            },
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        data = workflow.to_dict()
        reconstructed = ResearchWorkflow.from_dict(data)
        
        assert "ai-restore-test" in reconstructed.test_case_decisions
        decision = reconstructed.test_case_decisions["ai-restore-test"]
        assert isinstance(decision, ResearchTaskDecision)
        assert decision.decision == DecisionType.APPROVED
        assert decision.rationale == "Restored approval"
    
    def test_duplicate_test_fingerprint_detection_still_works(self):
        """Test duplicate test_fingerprint detection still works with per-test-case approval."""
        from agent.ai_proposal import NextTestProposal, NextTestProposalValidator, NextTestProposalStatus
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import AuthorizationGate
        from models.program import Program, ProgramStatus, RewardInfo
        from models.scope import Scope, ScopeAsset, AssetType, ScopeRestriction
        from agent.vulnerability_hypothesis import VulnerabilityHypothesis, VulnerabilityCategory, PriorityLevel
        from agent.research_strategy import ResearchStrategy
        
        mock_auth_gate = Mock()
        mock_auth_gate.authorize.return_value = AuthorizationDecision.AUTHORIZED
        
        orchestrator = WorkflowOrchestrator(authorization_gate=mock_auth_gate)
        program = Program(
            program_id="test-program",
            name="Test Program",
            status=ProgramStatus.ACTIVE,
            reward=RewardInfo(has_bounty=True, min_reward=100.0, max_reward=5000.0),
            scope=Scope(
                program_id="test-program",
                in_scope=[ScopeAsset("example.com", AssetType.DOMAIN)],
                out_of_scope=[],
                restrictions=[ScopeRestriction.NO_DDOS],
                testing_limitations=[]
            ),
            restrictions=[]
        )
        
        # Create two proposals with same fingerprint
        proposal1 = NextTestProposal(
            proposal_id="prop-1",
            program_id="test-program",
            hypothesis_id="hyp-1",
            strategy_id="strat-1",
            parameter_id="param-1",
            source_evidence_id="ev-1",
            requested_test_profile="xss_reflection",
            requested_operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            observation_goal="Test XSS in param",
            rationale="Test",
            priority="high",
            uncertainty=0.5,
        )
        
        proposal2 = NextTestProposal(
            proposal_id="prop-2",
            program_id="test-program",
            hypothesis_id="hyp-1",
            strategy_id="strat-1",
            parameter_id="param-1",
            source_evidence_id="ev-1",
            requested_test_profile="xss_reflection",
            requested_operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            observation_goal="Test XSS in param",
            rationale="Test",
            priority="high",
            uncertainty=0.5,
        )
        
        # Same fingerprint
        assert proposal1.test_fingerprint == proposal2.test_fingerprint
        
        # Validator should detect duplicate
        hypothesis = VulnerabilityHypothesis(
            hypothesis_id="hyp-1",
            program_id="test-program",
            category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
            title="Test hypothesis",
            description="Test",
            confidence=0.8,
            priority=PriorityLevel.MEDIUM,
        )
        strategy = ResearchStrategy(
            strategy_id="strat-1",
            program_id="test-program",
            hypothesis_id="hyp-1",
            recommended_focus="Test",
            objective="Test",
            priority=PriorityLevel.MEDIUM,
            reasoning="Test",
        )
        
        validator = NextTestProposalValidator(program)
        status1 = validator.validate(proposal1, hypothesis, strategy, executed_test_fingerprints=set())
        assert status1 == NextTestProposalStatus.VALID
        
        status2 = validator.validate(proposal2, hypothesis, strategy, executed_test_fingerprints={proposal1.test_fingerprint})
        assert status2 == NextTestProposalStatus.INVALID_DUPLICATE
    
    def test_per_test_case_approval_respects_rejected(self):
        """Test per-test-case approval respects DecisionType.REJECTED."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import ResearchTaskDecision, DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory
        from agent.controlled_evidence import EvidenceResultStatus
        
        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()
        
        test_case = SecurityTestCase(
            test_case_id="ai-rejected-test",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Rejected AI test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )
        
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={
                "ai-rejected-test": ResearchTaskDecision(
                    task_id="ai-rejected-test",
                    decision=DecisionType.REJECTED,
                    reviewer="human-reviewer-1",
                    rationale="Rejected"
                )
            },
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=["ai-rejected-test"])
        
        result = new_workflow.test_case_evidence_results["ai-rejected-test"]
        assert result.status == EvidenceResultStatus.BLOCKED
        assert "approval" in result.status_rationale.lower()

    # =========================================================================
    # Phase 11 Step 1A: Focused tests for approve_security_test_case() core API
    # =========================================================================

    def test_approve_security_test_case_happy_path(self):
        """Test approve_security_test_case() happy path records decision correctly."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        test_case = SecurityTestCase(
            test_case_id="ai-happy-1",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Happy path test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={},
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        new_workflow = orchestrator.approve_security_test_case(
            workflow,
            test_case_id="ai-happy-1",
            reviewer="human-reviewer-1",
            rationale="Approved for testing"
        )

        assert "ai-happy-1" in new_workflow.test_case_decisions
        decision = new_workflow.test_case_decisions["ai-happy-1"]
        assert decision.decision == DecisionType.APPROVED
        assert decision.reviewer == "human-reviewer-1"
        assert decision.rationale == "Approved for testing"
        # State should be unchanged
        assert new_workflow.state == WorkflowState.EXECUTING

    def test_approve_security_test_case_missing_reviewer(self):
        """Test approve_security_test_case() rejects empty reviewer."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        test_case = SecurityTestCase(
            test_case_id="ai-missing-reviewer",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Missing reviewer test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={},
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        try:
            orchestrator.approve_security_test_case(
                workflow,
                test_case_id="ai-missing-reviewer",
                reviewer="",  # Empty reviewer
                rationale="Approved"
            )
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "reviewer" in str(e).lower()

    def test_approve_security_test_case_missing_rationale(self):
        """Test approve_security_test_case() rejects empty rationale."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        test_case = SecurityTestCase(
            test_case_id="ai-missing-rationale",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Missing rationale test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={},
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        try:
            orchestrator.approve_security_test_case(
                workflow,
                test_case_id="ai-missing-rationale",
                reviewer="human-reviewer-1",
                rationale=""  # Empty rationale
            )
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "rationale" in str(e).lower()

    def test_approve_security_test_case_invalid_test_case_id(self):
        """Test approve_security_test_case() rejects non-existent test_case_id."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        test_case = SecurityTestCase(
            test_case_id="ai-existing",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Existing test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={},
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        try:
            orchestrator.approve_security_test_case(
                workflow,
                test_case_id="non-existent-id",
                reviewer="human-reviewer-1",
                rationale="Approved"
            )
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "not found" in str(e).lower()

    def test_approve_security_test_case_cross_program(self):
        """Test approve_security_test_case() rejects cross-program test case."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        # Test case from different program
        test_case = SecurityTestCase(
            test_case_id="ai-cross-program",
            program_id="other-program",  # Different program!
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Cross program test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="other-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={},
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        try:
            orchestrator.approve_security_test_case(
                workflow,
                test_case_id="ai-cross-program",
                reviewer="human-reviewer-1",
                rationale="Approved"
            )
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "cross-program" in str(e).lower()

    def test_approve_security_test_case_non_valid(self):
        """Test approve_security_test_case() rejects non-VALID test case."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        test_case = SecurityTestCase(
            test_case_id="ai-invalid",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Invalid test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.INVALID_MISSING_PARAMETERS,
            validation_rationale="Missing required parameters",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={},
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        try:
            orchestrator.approve_security_test_case(
                workflow,
                test_case_id="ai-invalid",
                reviewer="human-reviewer-1",
                rationale="Approved"
            )
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "invalid test case" in str(e).lower()

    def test_approve_security_test_case_v61_test_case(self):
        """Test approve_security_test_case() rejects V6.1 test case (has task_id)."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        task_id = workflow.research_tasks[0].task_id

        test_case = SecurityTestCase(
            test_case_id="ai-v61-test",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=task_id,  # V6.1 test case has task_id
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="V6.1 test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={},
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        try:
            orchestrator.approve_security_test_case(
                workflow,
                test_case_id="ai-v61-test",
                reviewer="human-reviewer-1",
                rationale="Approved"
            )
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "v6.1 test case" in str(e).lower()

    def test_approve_security_test_case_already_approved(self):
        """Test approve_security_test_case() rejects already approved test case."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import ResearchTaskDecision, DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        test_case = SecurityTestCase(
            test_case_id="ai-already-approved",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Already approved test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={
                "ai-already-approved": ResearchTaskDecision(
                    task_id="ai-already-approved",
                    decision=DecisionType.APPROVED,
                    reviewer="human-reviewer-1",
                    rationale="Already approved"
                )
            },
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        try:
            orchestrator.approve_security_test_case(
                workflow,
                test_case_id="ai-already-approved",
                reviewer="human-reviewer-2",
                rationale="Approve again"
            )
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "already approved" in str(e).lower()

    def test_approve_security_test_case_already_rejected(self):
        """Test approve_security_test_case() rejects already rejected test case."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import ResearchTaskDecision, DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        test_case = SecurityTestCase(
            test_case_id="ai-already-rejected",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Already rejected test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={
                "ai-already-rejected": ResearchTaskDecision(
                    task_id="ai-already-rejected",
                    decision=DecisionType.REJECTED,
                    reviewer="human-reviewer-1",
                    rationale="Rejected"
                )
            },
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        try:
            orchestrator.approve_security_test_case(
                workflow,
                test_case_id="ai-already-rejected",
                reviewer="human-reviewer-2",
                rationale="Approve anyway"
            )
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "already rejected" in str(e).lower()

    # =========================================================================
    # Phase 11 Step 1A: Focused tests for reject_security_test_case() core API
    # =========================================================================

    def test_reject_security_test_case_happy_path(self):
        """Test reject_security_test_case() happy path records decision correctly."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        test_case = SecurityTestCase(
            test_case_id="ai-reject-1",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Reject happy path test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={},
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        new_workflow = orchestrator.reject_security_test_case(
            workflow,
            test_case_id="ai-reject-1",
            reviewer="human-reviewer-1",
            rationale="Not needed"
        )

        assert "ai-reject-1" in new_workflow.test_case_decisions
        decision = new_workflow.test_case_decisions["ai-reject-1"]
        assert decision.decision == DecisionType.REJECTED
        assert decision.reviewer == "human-reviewer-1"
        assert decision.rationale == "Not needed"
        # State should be unchanged
        assert new_workflow.state == WorkflowState.EXECUTING

    def test_reject_security_test_case_missing_reviewer(self):
        """Test reject_security_test_case() rejects empty reviewer."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        test_case = SecurityTestCase(
            test_case_id="ai-reject-missing-reviewer",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Missing reviewer test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={},
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        try:
            orchestrator.reject_security_test_case(
                workflow,
                test_case_id="ai-reject-missing-reviewer",
                reviewer="",  # Empty reviewer
                rationale="Rejected"
            )
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "reviewer" in str(e).lower()

    def test_reject_security_test_case_missing_rationale(self):
        """Test reject_security_test_case() rejects empty rationale."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        test_case = SecurityTestCase(
            test_case_id="ai-reject-missing-rationale",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Missing rationale test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={},
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        try:
            orchestrator.reject_security_test_case(
                workflow,
                test_case_id="ai-reject-missing-rationale",
                reviewer="human-reviewer-1",
                rationale=""  # Empty rationale
            )
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "rationale" in str(e).lower()

    def test_reject_security_test_case_invalid_test_case_id(self):
        """Test reject_security_test_case() rejects non-existent test_case_id."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        test_case = SecurityTestCase(
            test_case_id="ai-existing-reject",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Existing test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={},
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        try:
            orchestrator.reject_security_test_case(
                workflow,
                test_case_id="non-existent-id",
                reviewer="human-reviewer-1",
                rationale="Rejected"
            )
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "not found" in str(e).lower()

    def test_reject_security_test_case_cross_program(self):
        """Test reject_security_test_case() rejects cross-program test case."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        test_case = SecurityTestCase(
            test_case_id="ai-reject-cross-program",
            program_id="other-program",  # Different program!
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Cross program test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="other-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={},
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        try:
            orchestrator.reject_security_test_case(
                workflow,
                test_case_id="ai-reject-cross-program",
                reviewer="human-reviewer-1",
                rationale="Rejected"
            )
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "cross-program" in str(e).lower()

    def test_reject_security_test_case_non_valid(self):
        """Test reject_security_test_case() rejects non-VALID test case."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        test_case = SecurityTestCase(
            test_case_id="ai-reject-invalid",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Invalid test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.INVALID_MISSING_PARAMETERS,
            validation_rationale="Missing required parameters",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={},
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        try:
            orchestrator.reject_security_test_case(
                workflow,
                test_case_id="ai-reject-invalid",
                reviewer="human-reviewer-1",
                rationale="Rejected"
            )
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "invalid test case" in str(e).lower()

    def test_reject_security_test_case_v61_test_case(self):
        """Test reject_security_test_case() rejects V6.1 test case (has task_id)."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        task_id = workflow.research_tasks[0].task_id

        test_case = SecurityTestCase(
            test_case_id="ai-reject-v61",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=task_id,  # V6.1 test case has task_id
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="V6.1 test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={},
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        try:
            orchestrator.reject_security_test_case(
                workflow,
                test_case_id="ai-reject-v61",
                reviewer="human-reviewer-1",
                rationale="Rejected"
            )
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "v6.1 test case" in str(e).lower()

    def test_reject_security_test_case_already_rejected(self):
        """Test reject_security_test_case() rejects already rejected test case."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import ResearchTaskDecision, DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        test_case = SecurityTestCase(
            test_case_id="ai-reject-already-rejected",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Already rejected test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={
                "ai-reject-already-rejected": ResearchTaskDecision(
                    task_id="ai-reject-already-rejected",
                    decision=DecisionType.REJECTED,
                    reviewer="human-reviewer-1",
                    rationale="Already rejected"
                )
            },
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        try:
            orchestrator.reject_security_test_case(
                workflow,
                test_case_id="ai-reject-already-rejected",
                reviewer="human-reviewer-2",
                rationale="Reject again"
            )
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "already rejected" in str(e).lower()

    def test_reject_security_test_case_already_approved(self):
        """Test reject_security_test_case() rejects already approved test case."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.approval_gate import ResearchTaskDecision, DecisionType
        from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.controlled_execution import ControlledOperationCategory

        workflow = self.make_ai_workflow()
        orchestrator = WorkflowOrchestrator()

        test_case = SecurityTestCase(
            test_case_id="ai-reject-already-approved",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=None,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Already approved test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="http://example.com",
                    program_id="test-program",
                    analyst_type="test",
                )
            ],
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="All validation checks passed",
        )

        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.EXECUTING,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases + [test_case],
            test_case_decisions={
                "ai-reject-already-approved": ResearchTaskDecision(
                    task_id="ai-reject-already-approved",
                    decision=DecisionType.APPROVED,
                    reviewer="human-reviewer-1",
                    rationale="Already approved"
                )
            },
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )

        try:
            orchestrator.reject_security_test_case(
                workflow,
                test_case_id="ai-reject-already-approved",
                reviewer="human-reviewer-2",
                rationale="Reject anyway"
            )
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "already approved" in str(e).lower()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])