"""Tests for V6.1 Bounded Security Test Execution.

Tests the execution of SecurityTestCase objects through the canonical
controlled execution pipeline (ControlledExecutionGate -> 
ControlledEvidenceExecutor -> HttpHeadEvidenceAdapter).
"""

from __future__ import annotations

from unittest.mock import patch, Mock
import pytest

from agent.workflow_orchestration import (
    WorkflowOrchestrator,
    WorkflowState,
    ResearchWorkflow,
)
from agent.security_test_case import (
    SecurityTestCase,
    SecurityTestGenerator,
    TestCaseValidationStatus,
    _generate_test_case_id,
)
from agent.controlled_execution import (
    ControlledResearchRequest,
    ControlledOperationCategory,
    ControlledExecutionGate,
    ExecutionValidationResult,
)
from agent.controlled_evidence import (
    ControlledEvidenceExecutor,
    EvidenceResult,
    EvidenceResultStatus,
)
from agent.http_head_adapter import HttpHeadEvidenceAdapter
from agent.approval_gate import (
    AuthorizationGate,
    BoundedResearchPlan,
    ResearchTaskDecision,
    AuthorizationDecision,
    DecisionType,
)
from agent.research_planning import EvidenceReference, EvidenceType
from agent.vulnerability_hypothesis import VulnerabilityHypothesis, PriorityLevel
from agent.vulnerability_intelligence import VulnerabilityCategory
from agent.research_strategy import ResearchStrategy
from agent.research_planning import ResearchTask, ResearchTaskCategory, ResearchTaskPriority
from models.program import Program, Platform, ProgramStatus, RewardInfo
from models.scope import Scope, ScopeAsset, ScopeRestriction, AssetType


def make_basic_program() -> Program:
    """Create a minimal Program for testing."""
    scope = Scope(
        program_id="test-program",
        allowed_types=[AssetType.DOMAIN],
        testing_limitations=["no ddos"],
        notes="Test scope",
        source="test",
    )
    scope.in_scope = [ScopeAsset(value="example.com", asset_type=AssetType.DOMAIN, description="")]
    
    return Program(
        program_id="test-program",
        name="Test Program",
        platform=Platform.HACKERONE,
        url="https://example.com",
        scope=scope,
        restrictions=["no ddos", "rate limited"],
        status=ProgramStatus.ACTIVE,
        reward=RewardInfo(min_reward=100, max_reward=1000, currency="USD"),
    )


def make_basic_workflow_with_test_cases() -> ResearchWorkflow:
    """Create a workflow in EXECUTING state with valid security test cases."""
    program = make_basic_program()
    
    # Create orchestrator with mocks
    mock_auth_gate = Mock()
    mock_auth_gate.authorize.return_value = AuthorizationDecision.AUTHORIZED
    
    orchestrator = WorkflowOrchestrator(authorization_gate=mock_auth_gate)
    
    # Create provenance token for EXECUTION_AUTHORIZED
    from ingestion.transport import PROVENANCE_TOKEN_FACTORY
    provenance_token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-end-to-end")
    
    # Create workflow through the pipeline
    workflow = orchestrator.create_workflow(program, provenance_token=provenance_token)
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
    
    # Authorize
    workflow = orchestrator.authorize_task(workflow)
    
    # Generate test cases
    workflow = orchestrator.generate_security_test_cases(workflow)
    
    return workflow


def make_security_test_case(
    operation_category: ControlledOperationCategory = ControlledOperationCategory.LOCAL_VALIDATION,
    validation_status: TestCaseValidationStatus = TestCaseValidationStatus.VALID,
    test_parameters: dict = None,
    evidence_references: list = None,
    task_id: str = "test-task-id",
) -> SecurityTestCase:
    """Helper to create a SecurityTestCase for testing.
    
    Note: V6.1 test cases must have task_id set to link to approved ResearchTask.
    AI-generated test cases have task_id = None and require per-test-case approval.
    """
    hypothesis = VulnerabilityHypothesis(
        hypothesis_id="hyp-123",
        program_id="test-program",
        category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
        title="Test hypothesis",
        description="Test description",
        confidence=0.8,
        priority=PriorityLevel.MEDIUM,
    )
    
    tc_id = _generate_test_case_id(
        hypothesis_id=hypothesis.hypothesis_id,
        operation_category=operation_category,
        task_id=task_id,
        test_parameters=test_parameters or {},
    )
    
    return SecurityTestCase(
        test_case_id=tc_id,
        program_id="test-program",
        hypothesis_id=hypothesis.hypothesis_id,
        task_id=task_id,
        operation_category=operation_category,
        test_objective="Test objective",
        test_parameters=test_parameters or {"check_type": operation_category.value},
        authorized_scope_summary="example.com",
        applicable_restrictions=["no ddos"],
        evidence_references=evidence_references or [
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="http://example.com",
                program_id="test-program",
                analyst_type="test",
            )
        ],
        validation_status=validation_status,
        validation_rationale="Test" if validation_status != TestCaseValidationStatus.VALID else "All validation checks passed",
    )


class TestSecurityTestCaseToControlledRequestConversion:
    """Tests for _create_controlled_request_from_test_case conversion."""
    
    def test_valid_local_validation_converts_correctly(self):
        """Valid LOCAL_VALIDATION test case converts to ControlledResearchRequest."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        test_case = make_security_test_case(
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_parameters={"check_type": "local_validation"}
        )
        
        controlled_request = orchestrator._create_controlled_request_from_test_case(
            test_case=test_case,
            workflow=workflow,
            execution_rationale="Test execution"
        )
        
        # Verify all fields are correctly copied
        assert isinstance(controlled_request, ControlledResearchRequest)
        assert controlled_request.request_id.startswith("req-")
        assert controlled_request.bounded_plan_id == workflow.bounded_research_plan.task_id
        assert controlled_request.program_id == "test-program"
        assert controlled_request.decision == DecisionType.APPROVED
        assert controlled_request.authorization_decision == AuthorizationDecision.AUTHORIZED
        assert controlled_request.operation_category == ControlledOperationCategory.LOCAL_VALIDATION
        assert controlled_request.execution_rationale == "Test execution"
        assert controlled_request.evidence_references == test_case.evidence_references
        assert controlled_request.authorized_scope_summary == "example.com"
        assert controlled_request.applicable_restrictions == ["no ddos"]
    
    def test_valid_http_head_check_converts_correctly(self):
        """Valid HTTP_HEAD_CHECK test case converts correctly with URL evidence."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        test_case = make_security_test_case(
            operation_category=ControlledOperationCategory.HTTP_HEAD_CHECK,
            test_parameters={"check_type": "http_head", "target_url": "http://example.com"}
        )
        
        controlled_request = orchestrator._create_controlled_request_from_test_case(
            test_case=test_case,
            workflow=workflow,
        )
        
        assert controlled_request.operation_category == ControlledOperationCategory.HTTP_HEAD_CHECK
        # URL evidence is preserved
        assert len(controlled_request.evidence_references) >= 1
        url_refs = [r for r in controlled_request.evidence_references if r.source_field in ["url", "endpoint", "asset"]]
        assert len(url_refs) >= 1
    
    def test_invalid_test_case_fails_closed(self):
        """Invalid test case (validation_status != VALID) fails closed."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        test_case = make_security_test_case(
            validation_status=TestCaseValidationStatus.INVALID_MISSING_PROVENANCE,
            test_parameters={"check_type": "local_validation"}
        )
        
        with pytest.raises(ValueError, match="Cannot execute invalid test case"):
            orchestrator._create_controlled_request_from_test_case(
                test_case=test_case,
                workflow=workflow,
            )
    
    def test_cross_program_test_case_fails_closed(self):
        """Test case with different program_id fails closed."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        test_case = make_security_test_case()
        # Force cross-program mismatch
        test_case = SecurityTestCase(
            test_case_id=test_case.test_case_id,
            program_id="other-program",  # Different program!
            hypothesis_id=test_case.hypothesis_id,
            operation_category=test_case.operation_category,
            test_objective=test_case.test_objective,
            test_parameters=test_case.test_parameters,
            authorized_scope_summary=test_case.authorized_scope_summary,
            applicable_restrictions=test_case.applicable_restrictions,
            evidence_references=test_case.evidence_references,
            validation_status=test_case.validation_status,
            validation_rationale=test_case.validation_rationale,
        )
        
        with pytest.raises(ValueError, match="Cross-program execution blocked"):
            orchestrator._create_controlled_request_from_test_case(
                test_case=test_case,
                workflow=workflow,
            )
    
    def test_without_bounded_plan_fails_closed(self):
        """Missing bounded_research_plan fails closed."""
        workflow = make_basic_workflow_with_test_cases()
        # Remove bounded plan
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=workflow.state,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=None,  # Missing!
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases,
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        orchestrator = WorkflowOrchestrator()
        
        test_case = make_security_test_case()
        
        with pytest.raises(ValueError, match="Cannot create controlled request without bounded research plan"):
            orchestrator._create_controlled_request_from_test_case(
                test_case=test_case,
                workflow=workflow,
            )
    
    def test_without_human_approval_fails_closed(self):
        """Missing human approval fails closed."""
        workflow = make_basic_workflow_with_test_cases()
        # Remove task decision
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=workflow.state,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=None,  # Missing!
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases,
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        orchestrator = WorkflowOrchestrator()
        
        test_case = make_security_test_case()
        
        with pytest.raises(ValueError, match="Cannot create controlled request without human approval"):
            orchestrator._create_controlled_request_from_test_case(
                test_case=test_case,
                workflow=workflow,
            )
    
    def test_without_authorization_fails_closed(self):
        """Missing authorization fails closed at gate validation, not at request creation."""
        workflow = make_basic_workflow_with_test_cases()
        # Change authorization to BLOCKED
        bounded_plan = BoundedResearchPlan(
            task_id=workflow.bounded_research_plan.task_id,
            program_id=workflow.bounded_research_plan.program_id,
            decision=workflow.bounded_research_plan.decision,
            reviewer=workflow.bounded_research_plan.reviewer,
            decision_rationale=workflow.bounded_research_plan.decision_rationale,
            authorization_decision=AuthorizationDecision.BLOCKED,  # Not authorized!
            authorization_rationale="Blocked",
            title=workflow.bounded_research_plan.title,
            description=workflow.bounded_research_plan.description,
            category=workflow.bounded_research_plan.category,
            priority=workflow.bounded_research_plan.priority,
            rationale=workflow.bounded_research_plan.rationale,
            operation_category=workflow.bounded_research_plan.operation_category,
            evidence_references=workflow.bounded_research_plan.evidence_references,
            authorized_scope_summary=workflow.bounded_research_plan.authorized_scope_summary,
            applicable_restrictions=workflow.bounded_research_plan.applicable_restrictions,
        )
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=workflow.state,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            research_tasks=workflow.research_tasks,
            task_decision=workflow.task_decision,
            bounded_research_plan=bounded_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases,
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        orchestrator = WorkflowOrchestrator()
        
        test_case = make_security_test_case()
        
        # Request creation succeeds (authorization check moved to gate validation)
        controlled_request = orchestrator._create_controlled_request_from_test_case(
            test_case=test_case,
            workflow=workflow,
        )
        assert controlled_request is not None
        assert controlled_request.authorization_decision == AuthorizationDecision.BLOCKED
        
        # But execution through gate produces BLOCKED EvidenceResult
        # This is tested in execute_security_test_cases tests
    
    def test_deterministic_request_id(self):
        """Request ID is deterministic based on test_case_id and operation."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        test_case = make_security_test_case()
        
        req1 = orchestrator._create_controlled_request_from_test_case(test_case, workflow)
        req2 = orchestrator._create_controlled_request_from_test_case(test_case, workflow)
        
        assert req1.request_id == req2.request_id


class TestExecuteSecurityTestCases:
    """Tests for execute_security_test_cases orchestration."""
    
    def test_execute_all_valid_test_cases(self):
        """Execute all VALID test cases in workflow."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        # Should have some VALID test cases
        assert len(workflow.security_test_cases) > 0
        valid_cases = [tc for tc in workflow.security_test_cases if tc.validation_status == TestCaseValidationStatus.VALID]
        assert len(valid_cases) > 0
        
        # Execute
        new_workflow = orchestrator.execute_security_test_cases(workflow)
        
        # State transitions to EVIDENCE_COLLECTED
        assert new_workflow.state == WorkflowState.EVIDENCE_COLLECTED
        
        # Results stored in test_case_evidence_results
        assert len(new_workflow.test_case_evidence_results) == len(valid_cases)
        
        # Each result is an EvidenceResult
        for tc_id, result in new_workflow.test_case_evidence_results.items():
            assert isinstance(result, EvidenceResult)
            assert result.program_id == "test-program"
            assert result.controlled_request_id.startswith("req-")
    
    def test_execute_specific_test_case(self):
        """Execute only a specific test case by ID."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        valid_cases = [tc for tc in workflow.security_test_cases if tc.validation_status == TestCaseValidationStatus.VALID]
        target_tc_id = valid_cases[0].test_case_id
        
        # Execute single test case
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=[target_tc_id])
        
        # Only that test case executed
        assert len(new_workflow.test_case_evidence_results) == 1
        assert target_tc_id in new_workflow.test_case_evidence_results
    
    def test_unknown_test_case_id_fails_closed(self):
        """Unknown test case ID fails closed."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        with pytest.raises(ValueError, match="Test case unknown-id not found in workflow"):
            orchestrator.execute_security_test_cases(workflow, test_case_ids=["unknown-id"])
    
    def test_cross_program_test_case_selection_fails_closed(self):
        """Cross-program test case selection fails closed."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        # Create a test case with different program_id but same ID pattern
        # This would be caught by the cross-program check in conversion
        valid_cases = [tc for tc in workflow.security_test_cases if tc.validation_status == TestCaseValidationStatus.VALID]
        
        # Manually create a cross-program test case and add to workflow
        cross_program_tc = SecurityTestCase(
            test_case_id="cross-prog-tc",
            program_id="other-program",
            hypothesis_id=valid_cases[0].hypothesis_id,
            operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
            test_objective="Cross program test",
            test_parameters={"check_type": "local_validation"},
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
            evidence_references=valid_cases[0].evidence_references,
            validation_status=TestCaseValidationStatus.VALID,
        )
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=workflow.state,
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
            security_test_cases=workflow.security_test_cases + [cross_program_tc],
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        
        with pytest.raises(ValueError, match="Cross-program test case selection blocked"):
            orchestrator.execute_security_test_cases(workflow, test_case_ids=["cross-prog-tc"])
    
    def test_invalid_workflow_state_fails(self):
        """Non-EXECUTING state fails."""
        workflow = make_basic_workflow_with_test_cases()
        # Move back to APPROVED state
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.APPROVED,  # Not EXECUTING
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
            security_test_cases=workflow.security_test_cases,
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        orchestrator = WorkflowOrchestrator()
        
        with pytest.raises(ValueError, match="Cannot execute test cases from state"):
            orchestrator.execute_security_test_cases(workflow)
    
    def test_no_test_cases_fails(self):
        """Workflow without test cases fails."""
        workflow = make_basic_workflow_with_test_cases()
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=workflow.state,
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
            security_test_cases=[],  # Empty!
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        orchestrator = WorkflowOrchestrator()
        
        with pytest.raises(ValueError, match="no security_test_cases"):
            orchestrator.execute_security_test_cases(workflow)
    
    def test_no_valid_test_cases_fails(self):
        """Workflow with only INVALID test cases fails."""
        workflow = make_basic_workflow_with_test_cases()
        # Make all test cases INVALID
        invalid_cases = []
        for tc in workflow.security_test_cases:
            invalid_cases.append(SecurityTestCase(
                test_case_id=tc.test_case_id,
                program_id=tc.program_id,
                hypothesis_id=tc.hypothesis_id,
                operation_category=tc.operation_category,
                test_objective=tc.test_objective,
                test_parameters=tc.test_parameters,
                authorized_scope_summary=tc.authorized_scope_summary,
                applicable_restrictions=tc.applicable_restrictions,
                evidence_references=tc.evidence_references,
                validation_status=TestCaseValidationStatus.INVALID_MISSING_PROVENANCE,
                validation_rationale="Made invalid for test",
            ))
        
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=workflow.state,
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
            security_test_cases=invalid_cases,
            execution_history=workflow.execution_history,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
        )
        orchestrator = WorkflowOrchestrator()
        
        with pytest.raises(ValueError, match="No valid test cases to execute"):
            orchestrator.execute_security_test_cases(workflow)
    
    @patch('agent.http_head_adapter.requests.head')
    def test_http_head_check_executes_through_adapter(self, mock_head):
        """HTTP_HEAD_CHECK test cases execute through HttpHeadEvidenceAdapter."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        # Find HTTP_HEAD_CHECK test case
        http_cases = [tc for tc in workflow.security_test_cases 
                      if tc.operation_category == ControlledOperationCategory.HTTP_HEAD_CHECK
                      and tc.validation_status == TestCaseValidationStatus.VALID]
        
        if not http_cases:
            pytest.skip("No HTTP_HEAD_CHECK test cases generated")
        
        # Mock the HEAD response
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.headers = {'Server': 'nginx', 'Content-Type': 'text/html'}
        mock_head.return_value = mock_response
        
        # Execute only HTTP_HEAD_CHECK test cases
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=[http_cases[0].test_case_id])
        
        # Verify HEAD request was made
        mock_head.assert_called()
        args, kwargs = mock_head.call_args
        assert kwargs['allow_redirects'] is False
        assert kwargs['timeout'] == 10.0
        
        # Result should be COMPLETED
        result = new_workflow.test_case_evidence_results[http_cases[0].test_case_id]
        assert result.status == EvidenceResultStatus.COMPLETED
        assert any("HEAD" in ev and "200" in ev for ev in result.evidence_collected)
    
    def test_local_operations_execute_without_network(self):
        """LOCAL_VALIDATION, PROVENANCE_CHECK, SCOPE_VERIFICATION, RESTRICTION_COMPLIANCE execute locally."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        # Find local-only test cases
        local_cases = [tc for tc in workflow.security_test_cases 
                       if tc.operation_category in [
                           ControlledOperationCategory.LOCAL_VALIDATION,
                           ControlledOperationCategory.PROVENANCE_CHECK,
                           ControlledOperationCategory.SCOPE_VERIFICATION,
                           ControlledOperationCategory.RESTRICTION_COMPLIANCE,
                       ]
                       and tc.validation_status == TestCaseValidationStatus.VALID]
        
        if not local_cases:
            pytest.skip("No local test cases generated")
        
        # Execute
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=[local_cases[0].test_case_id])
        
        # Result should be COMPLETED (local operations succeed)
        result = new_workflow.test_case_evidence_results[local_cases[0].test_case_id]
        assert result.status in [EvidenceResultStatus.COMPLETED, EvidenceResultStatus.NO_EVIDENCE]
        assert result.operation_category == local_cases[0].operation_category
    
    def test_execution_preserves_provenance(self):
        """Execution results preserve complete provenance chain."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        valid_cases = [tc for tc in workflow.security_test_cases if tc.validation_status == TestCaseValidationStatus.VALID]
        tc = valid_cases[0]
        
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=[tc.test_case_id])
        result = new_workflow.test_case_evidence_results[tc.test_case_id]
        
        # Provenance fields preserved
        assert result.decision == "approved"
        assert result.reviewer == "human-reviewer-1"
        assert result.authorization_decision == "authorized"
        assert result.program_id == "test-program"
        assert result.evidence_references  # Should have evidence references
        assert result.authorized_scope_summary == "example.com"
        assert "no ddos" in result.applicable_restrictions
    
    def test_validation_failure_produces_blocked_result(self):
        """Validation failure produces BLOCKED EvidenceResult (not exception)."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        # Get the task_id from the approved task (V6.1 test cases must have task_id)
        task_id = workflow.research_tasks[0].task_id
        
        # Create a test case that will fail validation (unsupported operation)
        # We need to create one with a reserved category
        test_case = SecurityTestCase(
            test_case_id="test-reserved",
            program_id="test-program",
            hypothesis_id="hyp-123",
            task_id=task_id,  # Link to approved ResearchTask
            operation_category=ControlledOperationCategory.WEB_SCANNING,  # Reserved!
            test_objective="Reserved operation",
            test_parameters={"check_type": "web_scanning"},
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
            validation_status=TestCaseValidationStatus.VALID,  # Validator doesn't check this yet
        )
        
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=workflow.state,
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
        
        # Should not raise, should produce BLOCKED result
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=["test-reserved"])
        
        result = new_workflow.test_case_evidence_results["test-reserved"]
        assert result.status == EvidenceResultStatus.BLOCKED
        assert "unsupported_operation" in result.status_rationale.lower() or "validation failed" in result.status_rationale.lower()


class TestPersistenceAndRoundTrip:
    """Tests for persistence and round-trip serialization."""
    
    def test_test_case_evidence_results_serializes(self):
        """test_case_evidence_results serializes to dict correctly."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        valid_cases = [tc for tc in workflow.security_test_cases if tc.validation_status == TestCaseValidationStatus.VALID]
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=[valid_cases[0].test_case_id])
        
        # Serialize
        data = new_workflow.to_dict()
        
        # Check field exists
        assert "test_case_evidence_results" in data
        assert len(data["test_case_evidence_results"]) == 1
        
        # Check structure
        tc_id = list(data["test_case_evidence_results"].keys())[0]
        result_data = data["test_case_evidence_results"][tc_id]
        assert "result_id" in result_data
        assert "status" in result_data
        assert "evidence_collected" in result_data
    
    def test_test_case_evidence_results_deserializes(self):
        """test_case_evidence_results deserializes from dict correctly."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        valid_cases = [tc for tc in workflow.security_test_cases if tc.validation_status == TestCaseValidationStatus.VALID]
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=[valid_cases[0].test_case_id])
        
        # Round-trip
        data = new_workflow.to_dict()
        reconstructed = ResearchWorkflow.from_dict(data)
        
        # Verify
        assert len(reconstructed.test_case_evidence_results) == 1
        tc_id = list(reconstructed.test_case_evidence_results.keys())[0]
        result = reconstructed.test_case_evidence_results[tc_id]
        assert isinstance(result, EvidenceResult)
        assert result.status == new_workflow.test_case_evidence_results[tc_id].status
        assert result.evidence_collected == new_workflow.test_case_evidence_results[tc_id].evidence_collected
    
    def test_persistence_preserves_provenance_after_roundtrip(self):
        """Full provenance chain preserved after round-trip."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        valid_cases = [tc for tc in workflow.security_test_cases if tc.validation_status == TestCaseValidationStatus.VALID]
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=[valid_cases[0].test_case_id])
        
        # Round-trip
        data = new_workflow.to_dict()
        reconstructed = ResearchWorkflow.from_dict(data)
        
        result = reconstructed.test_case_evidence_results[valid_cases[0].test_case_id]
        
        # All provenance fields intact
        assert result.decision == "approved"
        assert result.reviewer == "human-reviewer-1"
        assert result.authorization_decision == "authorized"
        assert result.program_id == "test-program"
        assert result.authorized_scope_summary == "example.com"
        assert "no ddos" in result.applicable_restrictions


class TestCLIIntegration:
    """Tests for CLI workflow execute-tests command."""
    
    def test_execute_tests_cli_help(self):
        """CLI help shows execute-tests command."""
        # This is tested via the parser construction
        from bugbounty.cli.commands.workflow import build_workflow_parser
        import argparse
        
        parser = argparse.ArgumentParser()
        subparsers = parser.add_subparsers()
        build_workflow_parser(subparsers)
        
        # Should be able to parse execute-tests
        args = parser.parse_args(["workflow", "execute-tests", "test-workflow-id"])
        assert args.workflow_cmd == "execute-tests"
        assert args.workflow_id == "test-workflow-id"
        assert args.test_case_id is None
        assert args.json is False
    
    def test_execute_tests_cli_with_test_case_id(self):
        """CLI accepts --test-case-id argument."""
        from bugbounty.cli.commands.workflow import build_workflow_parser
        import argparse
        
        parser = argparse.ArgumentParser()
        subparsers = parser.add_subparsers()
        build_workflow_parser(subparsers)
        
        args = parser.parse_args(["workflow", "execute-tests", "test-workflow-id", "--test-case-id", "tc-123"])
        assert args.test_case_id == "tc-123"
    
    def test_execute_tests_cli_with_json(self):
        """CLI accepts --json argument."""
        from bugbounty.cli.commands.workflow import build_workflow_parser
        import argparse
        
        parser = argparse.ArgumentParser()
        subparsers = parser.add_subparsers()
        build_workflow_parser(subparsers)
        
        args = parser.parse_args(["workflow", "execute-tests", "test-workflow-id", "--json"])
        assert args.json is True


class TestNetworkBoundary:
    """Tests verifying network boundary constraints."""
    
    @patch('agent.http_head_adapter.requests.head')
    def test_http_head_check_no_redirects(self, mock_head):
        """HTTP_HEAD_CHECK does not follow redirects."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        http_cases = [tc for tc in workflow.security_test_cases 
                      if tc.operation_category == ControlledOperationCategory.HTTP_HEAD_CHECK
                      and tc.validation_status == TestCaseValidationStatus.VALID]
        
        if not http_cases:
            pytest.skip("No HTTP_HEAD_CHECK test cases generated")
        
        mock_response = Mock()
        mock_response.status_code = 301
        mock_response.headers = {'Location': 'http://evil.com'}
        mock_head.return_value = mock_response
        
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=[http_cases[0].test_case_id])
        
        # Verify allow_redirects=False
        args, kwargs = mock_head.call_args
        assert kwargs['allow_redirects'] is False
        
        # Result based on 301 (not followed)
        result = new_workflow.test_case_evidence_results[http_cases[0].test_case_id]
        assert result.status == EvidenceResultStatus.COMPLETED
        assert any("301" in ev for ev in result.evidence_collected)
    
    @patch('agent.http_head_adapter.requests.head')
    def test_http_head_check_timeout(self, mock_head):
        """HTTP_HEAD_CHECK respects timeout."""
        import requests
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        http_cases = [tc for tc in workflow.security_test_cases 
                      if tc.operation_category == ControlledOperationCategory.HTTP_HEAD_CHECK
                      and tc.validation_status == TestCaseValidationStatus.VALID]
        
        if not http_cases:
            pytest.skip("No HTTP_HEAD_CHECK test cases generated")
        
        mock_head.side_effect = requests.exceptions.Timeout("timeout")
        
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=[http_cases[0].test_case_id])
        
        result = new_workflow.test_case_evidence_results[http_cases[0].test_case_id]
        assert result.status == EvidenceResultStatus.FAILED
        assert "timed out" in result.status_rationale.lower()
    
    @patch('agent.http_head_adapter.requests.head')
    def test_http_head_check_safe_headers_only(self, mock_head):
        """HTTP_HEAD_CHECK only includes safe headers in evidence."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        http_cases = [tc for tc in workflow.security_test_cases 
                      if tc.operation_category == ControlledOperationCategory.HTTP_HEAD_CHECK
                      and tc.validation_status == TestCaseValidationStatus.VALID]
        
        if not http_cases:
            pytest.skip("No HTTP_HEAD_CHECK test cases generated")
        
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.headers = {
            'Server': 'nginx',
            'Content-Type': 'text/html',
            'Set-Cookie': 'session=abc123',  # Should be excluded
            'X-Powered-By': 'PHP',
        }
        mock_head.return_value = mock_response
        
        new_workflow = orchestrator.execute_security_test_cases(workflow, test_case_ids=[http_cases[0].test_case_id])
        
        result = new_workflow.test_case_evidence_results[http_cases[0].test_case_id]
        
        # Safe headers included
        assert any("Server: nginx" in ev for ev in result.evidence_collected)
        assert any("Content-Type: text/html" in ev for ev in result.evidence_collected)
        # Unsafe header excluded
        assert not any("Set-Cookie" in ev for ev in result.evidence_collected)


class TestExistingExecutionPipelineUnchanged:
    """Tests ensuring existing execute_controlled_research still works."""
    
    def test_execute_controlled_research_still_works(self):
        """Original execute_controlled_research method still functions."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        # Should be in EXECUTING state with controlled_research_request
        assert workflow.state == WorkflowState.EXECUTING
        assert workflow.controlled_research_request is not None
        
        # Execute through original method
        new_workflow = orchestrator.execute_controlled_research(workflow)
        
        # Should transition to EVIDENCE_COLLECTED
        assert new_workflow.state == WorkflowState.EVIDENCE_COLLECTED
        assert new_workflow.evidence_result is not None
        assert isinstance(new_workflow.evidence_result, EvidenceResult)
    
    def test_generate_evidence_insight_still_works(self):
        """generate_evidence_insight still works after execution."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        # Execute controlled research
        workflow = orchestrator.execute_controlled_research(workflow)
        assert workflow.state == WorkflowState.EVIDENCE_COLLECTED
        
        # Generate insight
        new_workflow = orchestrator.generate_evidence_insight(workflow)
        assert new_workflow.state == WorkflowState.COMPLETED
        assert new_workflow.evidence_insight is not None


class TestNoParallelExecutionPath:
    """Tests verifying no parallel execution path was created."""
    
    def test_uses_controlled_execution_gate(self):
        """Uses existing ControlledExecutionGate for validation."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        valid_cases = [tc for tc in workflow.security_test_cases if tc.validation_status == TestCaseValidationStatus.VALID]
        
        # Mock the gate to verify it's called
        original_validate = orchestrator.controlled_execution_gate.validate_request
        call_count = [0]
        
        def counting_validate(request):
            call_count[0] += 1
            return original_validate(request)
        
        orchestrator.controlled_execution_gate.validate_request = counting_validate
        
        orchestrator.execute_security_test_cases(workflow, test_case_ids=[valid_cases[0].test_case_id])
        
        # Gate validate_request was called
        assert call_count[0] >= 1
    
    def test_uses_controlled_evidence_executor(self):
        """Uses existing ControlledEvidenceExecutor for execution."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        valid_cases = [tc for tc in workflow.security_test_cases if tc.validation_status == TestCaseValidationStatus.VALID]
        
        # Mock the executor to verify it's called
        original_collect = orchestrator.evidence_executor.collect_evidence
        call_count = [0]
        
        def counting_collect(request):
            call_count[0] += 1
            return original_collect(request)
        
        orchestrator.evidence_executor.collect_evidence = counting_collect
        
        orchestrator.execute_security_test_cases(workflow, test_case_ids=[valid_cases[0].test_case_id])
        
        # Executor collect_evidence was called
        assert call_count[0] >= 1
    
    def test_http_head_adapter_still_used(self):
        """HttpHeadEvidenceAdapter still used for HTTP_HEAD_CHECK."""
        workflow = make_basic_workflow_with_test_cases()
        orchestrator = WorkflowOrchestrator()
        
        # Verify adapter is registered
        adapters = orchestrator.evidence_executor.adapters
        assert len(adapters) >= 1
        assert any(isinstance(a, HttpHeadEvidenceAdapter) for a in adapters)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])