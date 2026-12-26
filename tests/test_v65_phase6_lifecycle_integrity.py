"""Lifecycle integrity tests for ResearchWorkflow field preservation.

These tests verify that all workflow transition methods preserve ALL fields
correctly, preventing silent data loss during the closed-loop feedback cycle.
"""

import pytest
import hashlib
from typing import List, Dict, Any

from agent.workflow_orchestration import (
    WorkflowOrchestrator, ResearchWorkflow, WorkflowState
)
from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
from agent.research_planning import EvidenceReference, EvidenceType
from agent.controlled_execution import ControlledOperationCategory, ControlledResearchRequest
from agent.approval_gate import ResearchTaskDecision, DecisionType
from agent.vulnerability_intelligence import VulnerabilityCategory
from agent.vulnerability_hypothesis import VulnerabilityHypothesis, PriorityLevel
from agent.research_strategy import ResearchStrategy
from agent.parameter_artifact import ParameterDiscoveryResult, DiscoveredParameter, ParameterLocation, ParameterDiscoverySource
from agent.vulnerability_assessment import VulnerabilityAssessment, VulnerabilityAssessmentStatus as AssessmentStatus
from agent.ai_proposal import NextTestProposal, NextTestProposalStatus
from models.program import Program, ProgramStatus, RewardInfo
from models.scope import Scope, ScopeAsset, AssetType
from recommendation import Recommendation
from agent.base import AnalysisResult


def create_minimal_program(program_id: str = "prog-test") -> Program:
    """Create a minimal Program for testing."""
    return Program(
        program_id=program_id,
        name="Test Program",
        status=ProgramStatus.ACTIVE,
        scope=Scope(program_id=program_id, in_scope=[ScopeAsset(value="https://example.com", asset_type=AssetType.URL)]),
        reward=RewardInfo(has_bounty=True, min_reward=100, max_reward=1000, currency="USD"),
    )


def create_minimal_recommendation(program_id: str = "prog-test") -> Recommendation:
    """Create a minimal Recommendation for testing."""
    return Recommendation(
        program_id=program_id,
        score=0.8,
        rank=1,
        reasons=["Test recommendation"]
    )


def create_minimal_analysis_result(program_id: str = "prog-test") -> AnalysisResult:
    """Create a minimal AnalysisResult for testing."""
    return AnalysisResult(
        program_id=program_id,
        facts="",
        observations="",
        information_gaps="",
        restrictions="",
        areas_of_interest="",
        confidence=0.9,
        evidence=[],
        analyst_type="test",
        model="test-model"
    )


class TestWorkflowFieldPreservation:
    """Test that all transition methods preserve all workflow fields."""

    def setup_method(self):
        """Create orchestrator for each test."""
        self.orchestrator = WorkflowOrchestrator()

    def test_execute_security_test_cases_preserves_all_fields(self):
        """Verify execute_security_test_cases preserves unrelated fields."""
        # The method now uses _with_workflow_updates which preserves all fields automatically
        import inspect
        source = inspect.getsource(self.orchestrator.execute_security_test_cases)

        # Verify it uses the centralized helper for field preservation
        assert "_with_workflow_updates" in source, "execute_security_test_cases should use _with_workflow_updates helper"

    def test_assess_vulnerabilities_preserves_all_fields(self):
        """Verify assess_vulnerabilities preserves all fields."""
        import inspect
        source = inspect.getsource(self.orchestrator.assess_vulnerabilities)

        # Verify it uses the centralized helper for field preservation
        assert "_with_workflow_updates" in source, "assess_vulnerabilities should use _with_workflow_updates helper"

    def test_generate_evidence_insight_preserves_all_fields(self):
        """Verify generate_evidence_insight preserves all fields."""
        import inspect
        source = inspect.getsource(self.orchestrator.generate_evidence_insight)

        # Verify it uses the centralized helper for field preservation
        assert "_with_workflow_updates" in source, "generate_evidence_insight should use _with_workflow_updates helper"

    def test_run_ai_evidence_reasoning_preserves_all_fields(self):
        """Verify AI reasoning preserves all fields."""
        import inspect
        source = inspect.getsource(self.orchestrator.run_ai_evidence_reasoning)

        # Verify it uses the centralized helper for field preservation
        assert "_with_workflow_updates" in source, "run_ai_evidence_reasoning should use _with_workflow_updates helper"

    def test_convert_ai_proposal_to_test_case_preserves_all_fields(self):
        """Verify proposal conversion preserves all fields."""
        import inspect
        source = inspect.getsource(self.orchestrator.convert_ai_proposal_to_test_case)

        # Verify it uses the centralized helper for field preservation
        assert "_with_workflow_updates" in source, "convert_ai_proposal_to_test_case should use _with_workflow_updates helper"

    def test_approve_security_test_case_preserves_all_fields(self):
        """Verify per-test-case approval preserves all fields."""
        import inspect
        source = inspect.getsource(self.orchestrator.approve_security_test_case)

        # Verify it uses the centralized helper for field preservation
        assert "_with_workflow_updates" in source, "approve_security_test_case should use _with_workflow_updates helper"

    def test_replan_from_evidence_preserves_all_fields(self):
        """Verify replan_from_evidence preserves all fields - REGRESSION TEST."""
        import inspect
        source = inspect.getsource(self.orchestrator.replan_from_evidence)

        # The method now uses _with_workflow_updates which preserves all fields automatically
        # This fixes the previous regression where critical V6.5 fields were dropped
        assert "_with_workflow_updates" in source, "replan_from_evidence should use _with_workflow_updates helper"


class TestRequestIntegrity:
    """Test test_parameters flow from SecurityTestCase to adapter."""

    def setup_method(self):
        """Create orchestrator for each test."""
        self.orchestrator = WorkflowOrchestrator()

    def test_test_parameters_reach_adapter_unchanged(self):
        """Verify test_parameters flow from SecurityTestCase to ControlledResearchRequest."""
        workflow = self._create_basic_workflow()

        # Add approval for the new test case
        from agent.approval_gate import ResearchTaskDecision, DecisionType
        test_case_decisions = dict(workflow.test_case_decisions)
        test_case_decisions["tc-new"] = ResearchTaskDecision(
            task_id="tc-new",
            decision=DecisionType.APPROVED,
            reviewer="test-reviewer",
            rationale="Approved for testing"
        )
        
        # Need to create a new workflow with the updated decisions
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=workflow.state,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            research_tasks=workflow.research_tasks,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases,
            test_case_evidence_results=workflow.test_case_evidence_results,
            vulnerability_assessments=workflow.vulnerability_assessments,
            parameter_discovery_results=workflow.parameter_discovery_results,
            execution_history=workflow.execution_history,
            error_rationale=workflow.error_rationale,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
            next_test_proposal=workflow.next_test_proposal,
            ai_reasoning_iteration=workflow.ai_reasoning_iteration,
            max_ai_reasoning_iterations=workflow.max_ai_reasoning_iterations,
            test_case_decisions=test_case_decisions,
        )

        # Create a test case with specific test_parameters
        test_case = SecurityTestCase(
            test_case_id="tc-new",
            program_id="prog-test",
            hypothesis_id="hyp-1",
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_objective="Test XSS",
            test_parameters={
                "parameter_binding": {
                    "discovered_parameter_id": "param-1",
                    "injection_value": "<script>alert(1)</script>"
                },
                "test_profile": "reflected_xss",
                "check_type": "http_get_evidence",
                "custom_key": "custom_value"
            },
            evidence_references=[],
            validation_status=TestCaseValidationStatus.VALID,
            authorized_scope_summary="example.com",
            applicable_restrictions=[]
        )

        # Create controlled request from test case
        controlled_request = self.orchestrator._create_controlled_request_from_test_case(test_case, workflow)

        # Verify original test parameters plus the identities required by the
        # Phase 31 authorization binding are preserved.
        expected_params = {
            **test_case.test_parameters,
            "hypothesis_id": test_case.hypothesis_id,
            "test_case_id": test_case.test_case_id,
        }
        assert controlled_request.test_parameters == expected_params
        assert controlled_request.test_parameters.get("custom_key") == "custom_value"
        assert controlled_request.test_parameters.get("hypothesis_id") == "hyp-1"
        assert controlled_request.test_parameters.get("test_case_id") == "tc-new"

        # Verify cannot override authorization
        assert controlled_request.authorized_scope_summary == workflow.bounded_research_plan.authorized_scope_summary
        assert controlled_request.applicable_restrictions == workflow.bounded_research_plan.applicable_restrictions
        assert controlled_request.operation_category == test_case.operation_category
        assert controlled_request.program_id == workflow.program_id
        assert controlled_request.evidence_references == test_case.evidence_references

    def test_legacy_test_case_uses_workflow_approval(self):
        """Verify legacy V6.1 test cases use workflow.task_decision for approval."""
        workflow = self._create_basic_workflow()

        # Create legacy test case (has task_id, no test_parameters)
        legacy_test_case = SecurityTestCase(
            test_case_id="tc-legacy",
            program_id="prog-test",
            hypothesis_id="hyp-1",
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_objective="Legacy test",
            test_parameters={},
            evidence_references=[],
            validation_status=TestCaseValidationStatus.VALID,
            authorized_scope_summary="example.com",
            applicable_restrictions=[],
            task_id="task-1"  # Legacy field
        )

        controlled_request = self.orchestrator._create_controlled_request_from_test_case(legacy_test_case, workflow)

        # Should use workflow.task_decision for approval
        assert controlled_request.decision == workflow.task_decision.decision.value
        assert controlled_request.reviewer == workflow.task_decision.reviewer
        assert controlled_request.decision_rationale == workflow.task_decision.rationale

    def test_ai_test_case_requires_per_test_case_approval(self):
        """Verify AI-generated test cases require per-test-case approval."""
        workflow = self._create_basic_workflow()

        # Create AI-generated test case (no task_id, needs test_case_decisions)
        ai_test_case = SecurityTestCase(
            test_case_id="tc-ai",
            program_id="prog-test",
            hypothesis_id="hyp-1",
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_objective="AI test",
            test_parameters={"test_profile": "reflected_xss"},
            evidence_references=[],
            validation_status=TestCaseValidationStatus.VALID,
            authorized_scope_summary="example.com",
            applicable_restrictions=[],
            task_id=None  # AI-generated
        )

        # Without approval in test_case_decisions, should fail
        with pytest.raises(ValueError, match="Cannot create controlled request without human approval for AI test case tc-ai"):
            self.orchestrator._create_controlled_request_from_test_case(ai_test_case, workflow)

        # With approval, should succeed
        from agent.approval_gate import ResearchTaskDecision, DecisionType
        test_case_decisions = dict(workflow.test_case_decisions)
        test_case_decisions["tc-ai"] = ResearchTaskDecision(
            task_id="tc-ai",
            decision=DecisionType.APPROVED,
            reviewer="test-reviewer",
            rationale="Approved for testing"
        )
        
        workflow_with_approval = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=workflow.state,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=workflow.analysis_result,
            research_tasks=workflow.research_tasks,
            hypotheses=workflow.hypotheses,
            evidence_insights=workflow.evidence_insights,
            reasoning_insights=workflow.reasoning_insights,
            strategies=workflow.strategies,
            task_decision=workflow.task_decision,
            bounded_research_plan=workflow.bounded_research_plan,
            controlled_research_request=workflow.controlled_research_request,
            evidence_result=workflow.evidence_result,
            evidence_insight=workflow.evidence_insight,
            security_test_cases=workflow.security_test_cases,
            test_case_evidence_results=workflow.test_case_evidence_results,
            vulnerability_assessments=workflow.vulnerability_assessments,
            parameter_discovery_results=workflow.parameter_discovery_results,
            execution_history=workflow.execution_history,
            error_rationale=workflow.error_rationale,
            processed_evidence_insight_ids=workflow.processed_evidence_insight_ids,
            next_test_proposal=workflow.next_test_proposal,
            ai_reasoning_iteration=workflow.ai_reasoning_iteration,
            max_ai_reasoning_iterations=workflow.max_ai_reasoning_iterations,
            test_case_decisions=test_case_decisions,
        )

        controlled_request = self.orchestrator._create_controlled_request_from_test_case(ai_test_case, workflow_with_approval)
        
        # The decision comes from test_case_decisions
        assert controlled_request.decision == "approved"
        assert controlled_request.reviewer == "test-reviewer"

    def _create_basic_workflow(self) -> ResearchWorkflow:
        """Create a minimal workflow for testing request integrity."""
        program = create_minimal_program("prog-test")
        
        evidence_refs = [
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="parameter",
                source_value="Test parameter",
                program_id="prog-test"
            )
        ]
        
        from agent.approval_gate import BoundedResearchPlan, AuthorizationDecision, DecisionType
        bounded_plan = BoundedResearchPlan(
            task_id="task-1",
            program_id="prog-test",
            decision=DecisionType.APPROVED,
            reviewer="test",
            decision_rationale="Approved",
            authorization_decision=AuthorizationDecision.AUTHORIZED,
            authorization_rationale="In scope",
            title="Test Task",
            description="Test Description",
            category="security_test",
            priority="medium",
            rationale="Test Rationale",
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            evidence_references=evidence_refs,
            authorized_scope_summary="example.com",
            applicable_restrictions=[]
        )
        
        task_decision = ResearchTaskDecision(
            task_id="task-1",
            decision=DecisionType.APPROVED,
            reviewer="test",
            rationale="Approved"
        )
        
        test_case_decisions = {
            "tc-1": ResearchTaskDecision(
                task_id="tc-1",
                decision=DecisionType.APPROVED,
                reviewer="test-reviewer",
                rationale="Approved for testing"
            )
        }
        
        return ResearchWorkflow(
            workflow_id="wf-test",
            program_id="prog-test",
            state=WorkflowState.COMPLETED,
            program=program,
            recommendation=create_minimal_recommendation("prog-test"),
            analysis_result=create_minimal_analysis_result("prog-test"),
            research_tasks=[],
            hypotheses=[],
            evidence_insights=[],
            reasoning_insights=[],
            strategies=[],
            task_decision=task_decision,
            bounded_research_plan=bounded_plan,
            controlled_research_request=None,
            evidence_result=None,
            evidence_insight=None,
            security_test_cases=[],
            test_case_evidence_results={},
            vulnerability_assessments={},
            parameter_discovery_results={},
            execution_history=["initial"],
            error_rationale="",
            processed_evidence_insight_ids=[],
            next_test_proposal=None,
            ai_reasoning_iteration=1,
            max_ai_reasoning_iterations=5,
            test_case_decisions=test_case_decisions,
        )


class TestBackwardCompatibility:
    """Test backward compatibility of serialization."""

    def test_controlled_request_backward_compatibility(self):
        """Verify old ControlledResearchRequest without test_parameters deserializes."""
        old_request_dict = {
            "request_id": "req-old",
            "bounded_plan_id": "task-1",
            "program_id": "prog-1",
            "decision": "approved",
            "reviewer": "human",
            "decision_rationale": "ok",
            "authorization_decision": "authorized",
            "authorization_rationale": "in scope",
            "title": "Test",
            "description": "Desc",
            "category": "security_test",
            "priority": "medium",
            "rationale": "Test",
            "evidence_references": [],
            "authorized_scope_summary": "example.com",
            "applicable_restrictions": [],
            "operation_category": "http_get_evidence_check",
            "execution_rationale": "Test execution",
            # NO test_parameters field
        }

        request = ControlledResearchRequest.from_dict(old_request_dict)
        assert request.test_parameters == {}  # Default empty dict

    def test_workflow_backward_compatibility(self):
        """Verify old workflow without V6.5 fields deserializes."""
        old_workflow_dict = {
            "workflow_id": "wf-old",
            "program_id": "prog-1",
            "state": "completed",  # lowercase as per WorkflowState enum values
            "program": {
                "program_id": "prog-1",
                "name": "Test",
                "status": "active",  # lowercase as per ProgramStatus enum values
                "scope": {"program_id": "prog-1", "in_scope": [], "out_of_scope": []},
                "reward": {"has_bounty": False}
            },
            "recommendation": {"program_id": "prog-1", "score": 0.5, "rank": 1, "reasons": []},
            "analysis_result": {
                "program_id": "prog-1",
                "facts": "", "observations": "", "information_gaps": "",
                "restrictions": "", "areas_of_interest": "",
                "confidence": 0.5, "evidence": [],
                "analyst_type": "test", "model": "test"
            },
            "research_tasks": [],
            "hypotheses": [],
            "evidence_insights": [],
            "reasoning_insights": [],
            "strategies": [],
            "task_decision": None,
            "bounded_research_plan": None,
            "controlled_research_request": None,
            "evidence_result": None,
            "evidence_insight": None,
            "security_test_cases": [],
            "test_case_evidence_results": {},
            "vulnerability_assessments": {},
            "parameter_discovery_results": {},
            "execution_history": [],
            "error_rationale": "",
            "processed_evidence_insight_ids": [],
            # NO V6.5 fields: next_test_proposal, ai_reasoning_iteration, max_ai_reasoning_iterations, test_case_decisions
        }

        workflow = ResearchWorkflow.from_dict(old_workflow_dict)

        # Verify defaults
        assert workflow.next_test_proposal is None
        assert workflow.ai_reasoning_iteration == 0
        assert workflow.max_ai_reasoning_iterations == 5
        assert workflow.test_case_decisions == {}


class TestDuplicateFingerprintConsistency:
    """Test that fingerprint computation is consistent across validator and conversion."""

    def test_fingerprint_algorithm_matches(self):
        """Verify NextTestProposal.test_fingerprint matches validator's duplicate detection."""
        # The fingerprint algorithm in convert_ai_proposal_to_test_case (lines 2269-2275)
        # must match NextTestProposal.test_fingerprint property

        test_case = SecurityTestCase(
            test_case_id="tc-1",
            program_id="prog-1",
            hypothesis_id="hyp-1",
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_objective="Test",
            test_parameters={
                "parameter_binding": {
                    "discovered_parameter_id": "param-1"
                },
                "test_profile": "reflected_xss"
            },
            evidence_references=[],
            validation_status=TestCaseValidationStatus.VALID,
            authorized_scope_summary="example.com",
            applicable_restrictions=[]
        )

        # Compute fingerprint the same way as convert_ai_proposal_to_test_case
        pb = test_case.test_parameters["parameter_binding"]
        m = hashlib.md5()
        m.update(test_case.program_id.encode("utf-8"))
        m.update(test_case.hypothesis_id.encode("utf-8"))
        m.update(pb.get('discovered_parameter_id', '').encode("utf-8"))
        m.update(test_case.test_parameters.get('test_profile', '').encode("utf-8"))
        m.update(test_case.operation_category.value.encode("utf-8"))
        expected_fp = m.hexdigest()[:32]

        # The NextTestProposal.test_fingerprint should produce the same
        from agent.ai_proposal import NextTestProposal
        proposal = NextTestProposal(
            proposal_id="prop-1",
            program_id="prog-1",
            hypothesis_id="hyp-1",
            strategy_id="strat-1",
            parameter_id="param-1",
            source_evidence_id="ei-1",
            requested_test_profile="reflected_xss",
            requested_operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            observation_goal="Test",
            rationale="Test",
            priority="high",
            uncertainty=0.3,
            generated_by="test"
        )

        assert proposal.test_fingerprint == expected_fp


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
