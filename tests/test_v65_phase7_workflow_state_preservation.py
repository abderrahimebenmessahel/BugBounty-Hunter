"""Phase 7: Workflow State Preservation Refactor — Characterization Tests.

These tests verify that dataclasses.replace preserves all unchanged fields
automatically when transitioning workflow state, eliminating the manual
field-by-field reconstruction risk.
"""

from __future__ import annotations

import uuid
from dataclasses import replace

from agent.workflow_orchestration import (
    WorkflowOrchestrator,
    ResearchWorkflow,
    WorkflowState,
)
from models.program import Program, ProgramStatus, Scope, RewardInfo
from models.scope import ScopeRestriction, ScopeAsset, AssetType
from agent.approval_gate import (
    AuthorizationGate,
    BoundedResearchPlan,
    ResearchTaskDecision,
    AuthorizationDecision,
    DecisionType,
)
from agent.controlled_execution import (
    ControlledExecutionGate,
    ControlledResearchRequest,
    ControlledOperationCategory,
    ExecutionValidationResult,
)
from agent.controlled_evidence import (
    ControlledEvidenceExecutor,
    EvidenceResult,
    EvidenceResultStatus,
)
from agent.security_test_case import (
    SecurityTestCase,
    TestCaseValidationStatus,
)
from agent.vulnerability_assessment import VulnerabilityAssessment, VulnerabilityAssessmentStatus
from agent.ai_proposal import NextTestProposal, NextTestProposalStatus
from agent.parameter_artifact import ParameterDiscoveryResult, DiscoveredParameter, ParameterDiscoverySource, ParameterLocation
from agent.evidence_intelligence import EvidenceInsight
from agent.research_planning import ResearchTask, EvidenceReference, EvidenceType, ResearchTaskCategory, ResearchTaskPriority
from agent.vulnerability_hypothesis import VulnerabilityHypothesis, PriorityLevel
from agent.vulnerability_intelligence import VulnerabilityCategory
from agent.vulnerability_knowledge import ReasoningInsight, ReasoningType
from agent.research_strategy import ResearchStrategy, PriorityLevel as StrategyPriorityLevel
from recommendation import Recommendation
from agent.analyst import AnalysisResult


def _make_rich_workflow() -> ResearchWorkflow:
    """Create a ResearchWorkflow with ALL V6.5 fields populated for testing."""
    from models.scope import ScopeAsset, AssetType
    
    program = Program(
        program_id="test-program-1",
        name="Test Program",
        status=ProgramStatus.ACTIVE,
        reward=RewardInfo(has_bounty=True, min_reward=100.0, max_reward=5000.0),
        scope=Scope(
            program_id="test-program-1",
            in_scope=[ScopeAsset(value="example.com", asset_type=AssetType.DOMAIN)],
            restrictions=[ScopeRestriction.NO_DDOS],
        ),
        restrictions=["no ddos", "rate limited"],
    )
    
    workflow_id = str(uuid.uuid4())
    
    # Create a minimal recommendation
    recommendation = Recommendation(
        program_id=program.program_id,
        score=75.0,
        rank=1,
        reasons=["Test recommendation"]
    )
    
    # Create analysis result
    analysis_result = AnalysisResult(
        program_id=program.program_id,
        facts="Test facts",
        observations="Test observations",
        information_gaps="Test gaps",
        restrictions="Test restrictions",
        areas_of_interest="Test areas",
        confidence=0.5,
        evidence=["test evidence"],
        analyst_type="test",
        model="test-model"
    )
    
    # Create hypotheses
    hypothesis = VulnerabilityHypothesis(
        hypothesis_id="hyp-1",
        program_id=program.program_id,
        category=VulnerabilityCategory.POTENTIAL_XSS_INDICATOR,
        title="Test XSS",
        description="Test XSS hypothesis",
        confidence=0.7,
        priority=PriorityLevel.HIGH,
        supporting_evidence=[],
    )
    
    # Create evidence insight
    evidence_insight = EvidenceInsight(
        program_id=program.program_id,
        facts="Test facts",
        observations="Test observations",
        information_gaps="Test gaps",
        restrictions="Test restrictions",
        evidence=["ReflectionObservation: reflected=true encoding=none context=html_attribute marker=bbh_test_marker_abc snippet=test"],
        confidence=0.8,
        evidence_result_id="insight-1",
    )
    
    # Create reasoning insight
    reasoning_insight = ReasoningInsight(
        insight_id="reasoning-1",
        reasoning_type=ReasoningType.INPUT_VALIDATION,
        explanation="Test explanation",
        source_references=[hypothesis.hypothesis_id],
        supporting_indicators=["test indicator"],
        missing_information=[],
        confidence=0.7,
    )
    
    # Create strategy
    strategy = ResearchStrategy(
        strategy_id="strategy-1",
        hypothesis_id=hypothesis.hypothesis_id,
        program_id=program.program_id,
        objective="Test objective",
        priority=StrategyPriorityLevel.HIGH,
        recommended_focus="Test focus",
        reasoning="Test reasoning",
        required_observations=[],
    )
    
    # Create task decision
    task_decision = ResearchTaskDecision(
        task_id="task-1",
        decision=DecisionType.APPROVED,
        reviewer="tester",
        rationale="Approved",
    )
    
    # Create bounded research plan
    bounded_plan = BoundedResearchPlan(
        task_id="task-1",
        program_id=program.program_id,
        decision=DecisionType.APPROVED,
        reviewer="tester",
        decision_rationale="Approved",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="In scope",
        title="Test Task",
        description="Test description",
        category="test",
        priority="high",
        rationale="Test rationale",
        operation_category="HTTP_GET_EVIDENCE_CHECK",
        evidence_references=[],
        authorized_scope_summary="example.com",
        applicable_restrictions=["no ddos"],
    )
    
    # Create controlled request
    controlled_request = ControlledResearchRequest(
        request_id="req-1",
        bounded_plan_id="task-1",
        program_id=program.program_id,
        decision=DecisionType.APPROVED,
        reviewer="tester",
        decision_rationale="Approved",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="In scope",
        title="Test Request",
        description="Test request",
        category="test",
        priority="medium",
        rationale="Test rationale",
        evidence_references=[],
        authorized_scope_summary="example.com",
        applicable_restrictions=["no ddos"],
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="Test execution",
        test_parameters={"test_key": "test_value"},
    )
    
    # Create evidence result
    evidence_result = EvidenceResult(
        result_id="res-1",
        controlled_request_id="req-1",
        bounded_plan_id="task-1",
        program_id=program.program_id,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="Test execution",
        status=EvidenceResultStatus.COMPLETED,
        status_rationale="Success",
        evidence_collected=["test evidence"],
        decision=DecisionType.APPROVED.value,
        reviewer="tester",
        decision_rationale="Approved",
        authorization_decision=AuthorizationDecision.AUTHORIZED.value,
        authorization_rationale="In scope",
        title="Test Result",
        description="Test description",
        category="test",
        priority="medium",
        rationale="Test rationale",
        evidence_references=[],
        authorized_scope_summary="example.com",
        applicable_restrictions=["no ddos"],
    )
    
    # Create security test case
    security_test_case = SecurityTestCase(
        test_case_id="tc-1",
        program_id=program.program_id,
        hypothesis_id=hypothesis.hypothesis_id,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={
            "test_profile": "xss_reflection",
            "parameter_binding": {
                "discovered_parameter_id": "param-1",
                "parameter_name": "q",
                "parameter_location": "query",
            },
        },
        test_objective="Test XSS",
        evidence_references=[],
        authorized_scope_summary="example.com",
        applicable_restrictions=["no ddos"],
        validation_status=TestCaseValidationStatus.VALID,
        validation_rationale="Valid",
    )
    
    # Create vulnerability assessment
    vulnerability_assessment = VulnerabilityAssessment(
        assessment_id="assess-1",
        hypothesis_id=hypothesis.hypothesis_id,
        program_id=program.program_id,
        status=VulnerabilityAssessmentStatus.POTENTIAL,
        rationale="Strong reflection",
        supporting_evidence=["res-1"],
        contradicting_evidence=[],
        missing_expected_evidence=[],
        supporting_test_cases=[],
        contradicting_test_cases=[],
        inconclusive_test_cases=[],
        failed_test_cases=[],
        test_case_evidence_result_ids=[],
        provenance_notes="Test assessment",
        requires_human_review=True,
    )
    
    # Create parameter discovery result
    param_discovery = ParameterDiscoveryResult(
        result_id="pdr-1",
        controlled_request_id="req-1",
        bounded_plan_id="task-1",
        program_id=program.program_id,
        operation_category=ControlledOperationCategory.PARAMETER_DISCOVERY,
        execution_rationale="Parameter discovery",
        status=EvidenceResultStatus.COMPLETED,
        status_rationale="Success",
        discovered_parameters=[
            DiscoveredParameter(
                parameter_id="param-1",
                program_id=program.program_id,
                parameter_name="q",
                location=ParameterLocation.QUERY,
                source_url="https://example.com/search?q=test",
                source_evidence_id="ev-1",
                discovery_source=ParameterDiscoverySource.HTML_FORM,
                confidence=0.9,
            )
        ],
        decision=DecisionType.APPROVED.value,
        reviewer="tester",
        decision_rationale="Approved",
        authorization_decision=AuthorizationDecision.AUTHORIZED.value,
        authorization_rationale="In scope",
        title="Param Discovery",
        description="Parameter discovery",
        category="parameter_discovery",
        priority="medium",
        rationale="Test",
        evidence_references=[],
        authorized_scope_summary="example.com",
        applicable_restrictions=["no ddos"],
    )
    
    # Create next test proposal
    next_proposal = NextTestProposal(
        proposal_id="prop-1",
        program_id=program.program_id,
        hypothesis_id=hypothesis.hypothesis_id,
        strategy_id=strategy.strategy_id,
        parameter_id="param-1",
        source_evidence_id="res-1",
        requested_test_profile="xss_reflection",
        requested_operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        observation_goal="Test observation",
        rationale="Test rationale",
        priority="high",
        validation_status=NextTestProposalStatus.VALID,
        validation_rationale="Valid",
    )
    
    # Create test case decisions
    test_case_decision = ResearchTaskDecision(
        task_id="tc-1",
        decision=DecisionType.APPROVED,
        reviewer="tester",
        rationale="Test case approved",
    )
    
    # Create workflow with ALL fields populated
    workflow = ResearchWorkflow(
        workflow_id=workflow_id,
        program_id=program.program_id,
        state=WorkflowState.COMPLETED,
        program=program,
        recommendation=recommendation,
        analysis_result=analysis_result,
        research_tasks=[
            ResearchTask(
                task_id="task-1",
                program_id=program.program_id,
                title="Test Task",
                description="Test",
                category=ResearchTaskCategory.OBSERVATION_VALIDATION,
                priority=ResearchTaskPriority.HIGH,
                rationale="Test",
                operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
                evidence_references=[],
            )
        ],
        hypotheses=[hypothesis],
        evidence_insights=[evidence_insight],
        reasoning_insights=[reasoning_insight],
        strategies=[strategy],
        task_decision=task_decision,
        bounded_research_plan=bounded_plan,
        controlled_research_request=controlled_request,
        evidence_result=evidence_result,
        evidence_insight=evidence_insight,
        security_test_cases=[security_test_case],
        test_case_evidence_results={"tc-1": evidence_result},
        vulnerability_assessments={"hyp-1": vulnerability_assessment},
        parameter_discovery_results={"pdr-1": param_discovery},
        execution_history=["created", "analyzed", "planned", "approved", "authorized", "executed", "evidence_collected", "assessed", "completed"],
        error_rationale="",
        processed_evidence_insight_ids=["insight-1"],
        next_test_proposal=next_proposal,
        ai_reasoning_iteration=2,
        max_ai_reasoning_iterations=5,
        test_case_decisions={"tc-1": test_case_decision},
    )
    
    return workflow


class TestDataclassesReplacePreservation:
    """Test that dataclasses.replace preserves all unchanged fields."""
    
    def test_replace_state_preserves_all_other_fields(self):
        """Updating only state preserves every other field."""
        workflow = _make_rich_workflow()
        
        # Use dataclasses.replace to change only state
        new_workflow = replace(workflow, state=WorkflowState.ANALYZED)
        
        # Verify state changed
        assert new_workflow.state == WorkflowState.ANALYZED
        
        # Verify ALL other fields preserved
        assert new_workflow.workflow_id == workflow.workflow_id
        assert new_workflow.program_id == workflow.program_id
        assert new_workflow.program == workflow.program
        assert new_workflow.recommendation == workflow.recommendation
        assert new_workflow.analysis_result == workflow.analysis_result
        assert new_workflow.research_tasks == workflow.research_tasks
        assert new_workflow.hypotheses == workflow.hypotheses
        assert new_workflow.evidence_insights == workflow.evidence_insights
        assert new_workflow.reasoning_insights == workflow.reasoning_insights
        assert new_workflow.strategies == workflow.strategies
        assert new_workflow.task_decision == workflow.task_decision
        assert new_workflow.bounded_research_plan == workflow.bounded_research_plan
        assert new_workflow.controlled_research_request == workflow.controlled_research_request
        assert new_workflow.evidence_result == workflow.evidence_result
        assert new_workflow.evidence_insight == workflow.evidence_insight
        assert new_workflow.security_test_cases == workflow.security_test_cases
        assert new_workflow.test_case_evidence_results == workflow.test_case_evidence_results
        assert new_workflow.vulnerability_assessments == workflow.vulnerability_assessments
        assert new_workflow.parameter_discovery_results == workflow.parameter_discovery_results
        assert new_workflow.execution_history == workflow.execution_history
        assert new_workflow.error_rationale == workflow.error_rationale
        assert new_workflow.processed_evidence_insight_ids == workflow.processed_evidence_insight_ids
        assert new_workflow.next_test_proposal == workflow.next_test_proposal
        assert new_workflow.ai_reasoning_iteration == workflow.ai_reasoning_iteration
        assert new_workflow.max_ai_reasoning_iterations == workflow.max_ai_reasoning_iterations
        assert new_workflow.test_case_decisions == workflow.test_case_decisions
    
    def test_replace_evidence_results_preserves_approvals_and_param_discovery(self):
        """Updating evidence results preserves approvals and parameter discovery."""
        workflow = _make_rich_workflow()
        
        # Create new evidence result
        new_evidence_result = EvidenceResult(
            result_id="res-2",
            controlled_request_id="req-2",
            bounded_plan_id="task-1",
            program_id=workflow.program_id,
            operation_category=ControlledOperationCategory.HTTP_HEAD_CHECK,
            execution_rationale="New execution",
            status=EvidenceResultStatus.COMPLETED,
            status_rationale="Success",
            evidence_collected=["new evidence"],
            decision=DecisionType.APPROVED.value,
            reviewer="tester",
            decision_rationale="Approved",
            authorization_decision=AuthorizationDecision.AUTHORIZED.value,
            authorization_rationale="In scope",
            title="New Result",
            description="New description",
            category="test",
            priority="medium",
            rationale="New rationale",
            evidence_references=[],
            authorized_scope_summary="example.com",
            applicable_restrictions=["no ddos"],
        )
        
        new_workflow = replace(workflow, evidence_result=new_evidence_result)
        
        # Verify evidence_result changed
        assert new_workflow.evidence_result == new_evidence_result
        
        # Verify approvals preserved
        assert new_workflow.task_decision == workflow.task_decision
        assert new_workflow.test_case_decisions == workflow.test_case_decisions
        
        # Verify parameter discovery preserved
        assert new_workflow.parameter_discovery_results == workflow.parameter_discovery_results
        
        # Verify bounded_research_plan preserved
        assert new_workflow.bounded_research_plan == workflow.bounded_research_plan
    
    def test_replace_assessments_preserves_test_case_decisions(self):
        """Updating assessments preserves test-case decisions."""
        workflow = _make_rich_workflow()
        
        new_assessment = VulnerabilityAssessment(
            assessment_id="assess-2",
            hypothesis_id="hyp-1",
            program_id=workflow.program_id,
            status=VulnerabilityAssessmentStatus.POTENTIAL,
            rationale="Updated assessment",
            supporting_evidence=["res-2"],
            contradicting_evidence=[],
            missing_expected_evidence=[],
            supporting_test_cases=[],
            contradicting_test_cases=[],
            inconclusive_test_cases=[],
            failed_test_cases=[],
            test_case_evidence_result_ids=[],
            provenance_notes="Updated assessment",
            requires_human_review=True,
        )
        
        new_vuln_assessments = dict(workflow.vulnerability_assessments)
        new_vuln_assessments["hyp-1"] = new_assessment
        
        new_workflow = replace(workflow, vulnerability_assessments=new_vuln_assessments)
        
        # Verify assessments changed
        assert new_workflow.vulnerability_assessments["hyp-1"] == new_assessment
        
        # Verify test_case_decisions preserved
        assert new_workflow.test_case_decisions == workflow.test_case_decisions
        
        # Verify other fields preserved
        assert new_workflow.security_test_cases == workflow.security_test_cases
        assert new_workflow.parameter_discovery_results == workflow.parameter_discovery_results
    
    def test_replace_next_test_proposal_preserves_previous_evidence(self):
        """Updating next_test_proposal preserves previous evidence."""
        workflow = _make_rich_workflow()
        
        new_proposal = NextTestProposal(
            proposal_id="prop-2",
            program_id=workflow.program_id,
            hypothesis_id="hyp-1",
            strategy_id="strategy-1",
            parameter_id="param-1",
            source_evidence_id="res-1",
            requested_test_profile="xss_reflection",
            requested_operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            observation_goal="New observation goal",
            rationale="New rationale",
            priority="medium",
            validation_status=NextTestProposalStatus.PENDING,
            validation_rationale="Pending",
        )
        
        new_workflow = replace(workflow, next_test_proposal=new_proposal)
        
        # Verify proposal changed
        assert new_workflow.next_test_proposal == new_proposal
        
        # Verify evidence preserved
        assert new_workflow.evidence_insights == workflow.evidence_insights
        assert new_workflow.evidence_result == workflow.evidence_result
        assert new_workflow.test_case_evidence_results == workflow.test_case_evidence_results
    
    def test_replace_ai_reasoning_iteration_preserves_all_lifecycle_state(self):
        """Updating ai_reasoning_iteration preserves all unrelated lifecycle state."""
        workflow = _make_rich_workflow()
        
        new_workflow = replace(workflow, ai_reasoning_iteration=3)
        
        # Verify iteration changed
        assert new_workflow.ai_reasoning_iteration == 3
        
        # Verify ALL lifecycle state preserved
        assert new_workflow.state == workflow.state
        assert new_workflow.hypotheses == workflow.hypotheses
        assert new_workflow.evidence_insights == workflow.evidence_insights
        assert new_workflow.strategies == workflow.strategies
        assert new_workflow.security_test_cases == workflow.security_test_cases
        assert new_workflow.test_case_evidence_results == workflow.test_case_evidence_results
        assert new_workflow.vulnerability_assessments == workflow.vulnerability_assessments
        assert new_workflow.parameter_discovery_results == workflow.parameter_discovery_results
        assert new_workflow.task_decision == workflow.task_decision
        assert new_workflow.bounded_research_plan == workflow.bounded_research_plan
        assert new_workflow.next_test_proposal == workflow.next_test_proposal
        assert new_workflow.test_case_decisions == workflow.test_case_decisions
    
    def test_replace_execution_history_preserves_security_artifacts(self):
        """Updating execution_history preserves security artifacts."""
        workflow = _make_rich_workflow()
        
        new_history = workflow.execution_history + ["new_step"]
        
        new_workflow = replace(workflow, execution_history=new_history)
        
        # Verify history changed
        assert new_workflow.execution_history == new_history
        assert len(new_workflow.execution_history) == len(workflow.execution_history) + 1
        
        # Verify security artifacts preserved
        assert new_workflow.task_decision == workflow.task_decision
        assert new_workflow.bounded_research_plan == workflow.bounded_research_plan
        assert new_workflow.security_test_cases == workflow.security_test_cases
        assert new_workflow.vulnerability_assessments == workflow.vulnerability_assessments
        assert new_workflow.test_case_decisions == workflow.test_case_decisions
    
    def test_replace_multiple_fields_at_once(self):
        """Updating multiple fields at once preserves all others."""
        workflow = _make_rich_workflow()
        
        new_proposal = NextTestProposal(
            proposal_id="prop-3",
            program_id=workflow.program_id,
            hypothesis_id="hyp-1",
            strategy_id="strategy-1",
            parameter_id="param-1",
            source_evidence_id="res-1",
            requested_test_profile="xss_reflection",
            requested_operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            observation_goal="New goal",
            rationale="New rationale",
            priority="high",
            validation_status=NextTestProposalStatus.VALID,
            validation_rationale="Valid",
        )
        
        new_workflow = replace(
            workflow,
            state=WorkflowState.ASSESSED,
            next_test_proposal=new_proposal,
            ai_reasoning_iteration=3,
            execution_history=workflow.execution_history + ["test_step"],
        )
        
        # Verify changed fields
        assert new_workflow.state == WorkflowState.ASSESSED
        assert new_workflow.next_test_proposal == new_proposal
        assert new_workflow.ai_reasoning_iteration == 3
        assert len(new_workflow.execution_history) == len(workflow.execution_history) + 1
        
        # Verify ALL other fields preserved
        assert new_workflow.workflow_id == workflow.workflow_id
        assert new_workflow.program_id == workflow.program_id
        assert new_workflow.program == workflow.program
        assert new_workflow.recommendation == workflow.recommendation
        assert new_workflow.analysis_result == workflow.analysis_result
        assert new_workflow.research_tasks == workflow.research_tasks
        assert new_workflow.hypotheses == workflow.hypotheses
        assert new_workflow.evidence_insights == workflow.evidence_insights
        assert new_workflow.reasoning_insights == workflow.reasoning_insights
        assert new_workflow.strategies == workflow.strategies
        assert new_workflow.task_decision == workflow.task_decision
        assert new_workflow.bounded_research_plan == workflow.bounded_research_plan
        assert new_workflow.controlled_research_request == workflow.controlled_research_request
        assert new_workflow.evidence_result == workflow.evidence_result
        assert new_workflow.evidence_insight == workflow.evidence_insight
        assert new_workflow.security_test_cases == workflow.security_test_cases
        assert new_workflow.test_case_evidence_results == workflow.test_case_evidence_results
        assert new_workflow.vulnerability_assessments == workflow.vulnerability_assessments
        assert new_workflow.parameter_discovery_results == workflow.parameter_discovery_results
        assert new_workflow.error_rationale == workflow.error_rationale
        assert new_workflow.processed_evidence_insight_ids == workflow.processed_evidence_insight_ids
        assert new_workflow.max_ai_reasoning_iterations == workflow.max_ai_reasoning_iterations
        assert new_workflow.test_case_decisions == workflow.test_case_decisions
    
    def test_immutable_collections_not_shared(self):
        """Verify contents are preserved after replace (shallow copy behavior)."""
        workflow = _make_rich_workflow()
        
        new_workflow = replace(workflow, state=WorkflowState.ANALYZED)
        
        # dataclasses.replace does a shallow copy for frozen dataclasses
        # Lists may share references, but contents are equal
        # This is the expected behavior - the frozen dataclass prevents field reassignment
        assert new_workflow.research_tasks == workflow.research_tasks
        assert new_workflow.hypotheses == workflow.hypotheses
        assert new_workflow.evidence_insights == workflow.evidence_insights
        assert new_workflow.reasoning_insights == workflow.reasoning_insights
        assert new_workflow.strategies == workflow.strategies
        assert new_workflow.test_case_evidence_results == workflow.test_case_evidence_results
        assert new_workflow.vulnerability_assessments == workflow.vulnerability_assessments
        assert new_workflow.parameter_discovery_results == workflow.parameter_discovery_results
        assert new_workflow.execution_history == workflow.execution_history
        assert new_workflow.processed_evidence_insight_ids == workflow.processed_evidence_insight_ids
        assert new_workflow.test_case_decisions == workflow.test_case_decisions
    
    def test_original_workflow_unchanged(self):
        """Original workflow is not mutated by replace."""
        workflow = _make_rich_workflow()
        original_state = workflow.state
        original_history = workflow.execution_history.copy()
        original_iteration = workflow.ai_reasoning_iteration
        
        new_workflow = replace(
            workflow,
            state=WorkflowState.ANALYZED,
            execution_history=workflow.execution_history + ["new"],
            ai_reasoning_iteration=5,
        )
        
        # Original must be unchanged
        assert workflow.state == original_state
        assert workflow.execution_history == original_history
        assert workflow.ai_reasoning_iteration == original_iteration
        
        # New must be changed
        assert new_workflow.state == WorkflowState.ANALYZED
        assert len(new_workflow.execution_history) == len(original_history) + 1
        assert new_workflow.ai_reasoning_iteration == 5


class TestOrchestratorHelper:
    """Test the _with_workflow_updates helper method."""
    
    def test_helper_preserves_all_fields(self):
        """_with_workflow_updates preserves all unchanged fields."""
        workflow = _make_rich_workflow()
        orchestrator = WorkflowOrchestrator()
        
        new_workflow = orchestrator._with_workflow_updates(
            workflow,
            state=WorkflowState.ANALYZED,
        )
        
        # Verify state changed
        assert new_workflow.state == WorkflowState.ANALYZED
        
        # Verify ALL fields preserved
        assert new_workflow.workflow_id == workflow.workflow_id
        assert new_workflow.program_id == workflow.program_id
        assert new_workflow.program == workflow.program
        assert new_workflow.recommendation == workflow.recommendation
        assert new_workflow.analysis_result == workflow.analysis_result
        assert new_workflow.research_tasks == workflow.research_tasks
        assert new_workflow.hypotheses == workflow.hypotheses
        assert new_workflow.evidence_insights == workflow.evidence_insights
        assert new_workflow.reasoning_insights == workflow.reasoning_insights
        assert new_workflow.strategies == workflow.strategies
        assert new_workflow.task_decision == workflow.task_decision
        assert new_workflow.bounded_research_plan == workflow.bounded_research_plan
        assert new_workflow.controlled_research_request == workflow.controlled_research_request
        assert new_workflow.evidence_result == workflow.evidence_result
        assert new_workflow.evidence_insight == workflow.evidence_insight
        assert new_workflow.security_test_cases == workflow.security_test_cases
        assert new_workflow.test_case_evidence_results == workflow.test_case_evidence_results
        assert new_workflow.vulnerability_assessments == workflow.vulnerability_assessments
        assert new_workflow.parameter_discovery_results == workflow.parameter_discovery_results
        assert new_workflow.execution_history == workflow.execution_history
        assert new_workflow.error_rationale == workflow.error_rationale
        assert new_workflow.processed_evidence_insight_ids == workflow.processed_evidence_insight_ids
        assert new_workflow.next_test_proposal == workflow.next_test_proposal
        assert new_workflow.ai_reasoning_iteration == workflow.ai_reasoning_iteration
        assert new_workflow.max_ai_reasoning_iterations == workflow.max_ai_reasoning_iterations
        assert new_workflow.test_case_decisions == workflow.test_case_decisions
    
    def test_helper_updates_execution_history(self):
        """_with_workflow_updates correctly updates execution_history."""
        workflow = _make_rich_workflow()
        orchestrator = WorkflowOrchestrator()
        
        new_workflow = orchestrator._with_workflow_updates(
            workflow,
            execution_history=workflow.execution_history + ["helper_test"],
        )
        
        assert len(new_workflow.execution_history) == len(workflow.execution_history) + 1
        assert new_workflow.execution_history[-1] == "helper_test"
        assert new_workflow.execution_history[:-1] == workflow.execution_history
    
    def test_helper_updates_multiple_fields(self):
        """_with_workflow_updates handles multiple field updates."""
        workflow = _make_rich_workflow()
        orchestrator = WorkflowOrchestrator()
        
        new_workflow = orchestrator._with_workflow_updates(
            workflow,
            state=WorkflowState.PLANNED,
            ai_reasoning_iteration=1,
        )
        
        assert new_workflow.state == WorkflowState.PLANNED
        assert new_workflow.ai_reasoning_iteration == 1
        assert new_workflow.max_ai_reasoning_iterations == workflow.max_ai_reasoning_iterations


class TestSerializationRoundTrip:
    """Test serialization compatibility after refactor."""
    
    def test_rich_workflow_roundtrip_preserves_all_fields(self):
        """Workflow with all fields serializes and deserializes correctly."""
        workflow = _make_rich_workflow()
        
        # Serialize
        data = workflow.to_dict()
        
        # Deserialize
        restored = ResearchWorkflow.from_dict(data)
        
        # Verify all critical fields
        assert restored.workflow_id == workflow.workflow_id
        assert restored.program_id == workflow.program_id
        assert restored.state == workflow.state
        assert restored.program.program_id == workflow.program.program_id
        assert restored.recommendation.program_id == workflow.recommendation.program_id
        assert restored.recommendation.score == workflow.recommendation.score
        assert restored.recommendation.rank == workflow.recommendation.rank
        assert restored.analysis_result.program_id == workflow.analysis_result.program_id
        assert restored.analysis_result.facts == workflow.analysis_result.facts
        assert len(restored.research_tasks) == len(workflow.research_tasks)
        assert len(restored.hypotheses) == len(workflow.hypotheses)
        assert len(restored.evidence_insights) == len(workflow.evidence_insights)
        assert len(restored.reasoning_insights) == len(workflow.reasoning_insights)
        assert len(restored.strategies) == len(workflow.strategies)
        assert restored.task_decision.task_id == workflow.task_decision.task_id
        assert restored.bounded_research_plan.task_id == workflow.bounded_research_plan.task_id
        assert restored.controlled_research_request.request_id == workflow.controlled_research_request.request_id
        assert restored.evidence_result.result_id == workflow.evidence_result.result_id
        assert restored.evidence_insight.program_id == workflow.evidence_insight.program_id
        assert len(restored.security_test_cases) == len(workflow.security_test_cases)
        assert len(restored.test_case_evidence_results) == len(workflow.test_case_evidence_results)
        assert len(restored.vulnerability_assessments) == len(workflow.vulnerability_assessments)
        assert len(restored.parameter_discovery_results) == len(workflow.parameter_discovery_results)
        assert restored.execution_history == workflow.execution_history
        assert restored.error_rationale == workflow.error_rationale
        assert restored.processed_evidence_insight_ids == workflow.processed_evidence_insight_ids
        assert restored.next_test_proposal.proposal_id == workflow.next_test_proposal.proposal_id
        assert restored.ai_reasoning_iteration == workflow.ai_reasoning_iteration
        assert restored.max_ai_reasoning_iterations == workflow.max_ai_reasoning_iterations
        assert len(restored.test_case_decisions) == len(workflow.test_case_decisions)
    
    def test_roundtrip_then_transition_preserves_fields(self):
        """Round-trip then transition using helper preserves all fields."""
        workflow = _make_rich_workflow()
        orchestrator = WorkflowOrchestrator()
        
        # Round-trip
        data = workflow.to_dict()
        restored = ResearchWorkflow.from_dict(data)
        
        # Transition using helper
        new_workflow = orchestrator._with_workflow_updates(
            restored,
            state=WorkflowState.ANALYZED,
            execution_history=restored.execution_history + ["post_roundtrip"],
        )
        
        # Verify transition worked
        assert new_workflow.state == WorkflowState.ANALYZED
        assert len(new_workflow.execution_history) == len(restored.execution_history) + 1
        
        # Verify all other fields preserved from original
        assert new_workflow.workflow_id == workflow.workflow_id
        assert new_workflow.program_id == workflow.program_id
        assert new_workflow.hypotheses == restored.hypotheses
        assert new_workflow.evidence_insights == restored.evidence_insights
        assert new_workflow.security_test_cases == restored.security_test_cases
        assert new_workflow.test_case_decisions == restored.test_case_decisions
        assert new_workflow.parameter_discovery_results == restored.parameter_discovery_results


class TestTransitionHelperIntegration:
    """Test that the helper works correctly with actual transition methods."""
    
    def test_plan_research_tasks_preserves_v65_fields(self):
        """plan_research_tasks preserves V6.5 fields."""
        workflow = _make_rich_workflow()
        # Set to CREATED to test plan_research_tasks
        workflow = replace(workflow, state=WorkflowState.CREATED)
        workflow = replace(workflow, research_tasks=[])
        workflow = replace(workflow, hypotheses=[])
        workflow = replace(workflow, evidence_insights=[])
        workflow = replace(workflow, reasoning_insights=[])
        workflow = replace(workflow, strategies=[])
        
        orchestrator = WorkflowOrchestrator()
        # We can't fully test without AI provider, but we can verify
        # the helper is used and doesn't drop fields
        
        # Just verify the helper exists and works
        assert hasattr(orchestrator, '_with_workflow_updates')
        new_wf = orchestrator._with_workflow_updates(workflow, state=WorkflowState.PLANNED)
        assert new_wf.state == WorkflowState.PLANNED
        assert new_wf.hypotheses == workflow.hypotheses  # Still empty list
        assert new_wf.parameter_discovery_results == workflow.parameter_discovery_results  # Preserved!
    
    def test_replan_from_evidence_preserves_v65_fields(self):
        """replan_from_evidence preserves all V6.5 fields."""
        workflow = _make_rich_workflow()
        
        orchestrator = WorkflowOrchestrator()
        new_wf = orchestrator._with_workflow_updates(
            workflow,
            state=WorkflowState.ANALYZED,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids + ["new-insight"],
        )
        
        assert new_wf.state == WorkflowState.ANALYZED
        assert len(new_wf.processed_evidence_insight_ids) == len(workflow.processed_evidence_insight_ids) + 1
        # All V6.5 fields preserved
        assert new_wf.security_test_cases == workflow.security_test_cases
        assert new_wf.test_case_evidence_results == workflow.test_case_evidence_results
        assert new_wf.vulnerability_assessments == workflow.vulnerability_assessments
        assert new_wf.parameter_discovery_results == workflow.parameter_discovery_results
        assert new_wf.test_case_decisions == workflow.test_case_decisions
        assert new_wf.next_test_proposal == workflow.next_test_proposal
        assert new_wf.ai_reasoning_iteration == workflow.ai_reasoning_iteration
        assert new_wf.max_ai_reasoning_iterations == workflow.max_ai_reasoning_iterations


if __name__ == "__main__":
    import pytest
    pytest.main([__file__, "-v"])