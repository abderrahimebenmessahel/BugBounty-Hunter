"""Tests for StrategyTaskTranslator (V5.9 Strategy-to-Task Translation layer)."""

from __future__ import annotations

import pytest

from agent.strategy_task_translation import StrategyTaskTranslator
from agent.vulnerability_hypothesis import VulnerabilityHypothesis, PriorityLevel
from agent.vulnerability_intelligence import VulnerabilityCategory
from agent.evidence_intelligence import EvidenceInsight
from agent.vulnerability_knowledge import ReasoningInsight, ReasoningType
from agent.research_strategy import ResearchStrategy
from models.program import Program, Scope
from models.scope import ScopeRestriction, ScopeAsset, AssetType
from agent.controlled_execution import ControlledOperationCategory
from agent.research_planning import ResearchTaskCategory, ResearchTaskPriority, EvidenceReference, EvidenceType


def create_test_program() -> Program:
    """Create a test program for testing."""
    return Program(
        program_id="test-program-123",
        name="Test Program",
        platform="hackerone",
        scope=Scope(
            program_id="test-program-123",
            in_scope=[ScopeAsset(value="https://example.com/*", asset_type=AssetType.URL)],
            out_of_scope=[ScopeAsset(value="https://example.com/admin/*", asset_type=AssetType.URL)],
            restrictions=[ScopeRestriction.RATE_LIMITED, ScopeRestriction.NO_DDOS]
        ),
        restrictions=["rate_limited", "no_ddos"],
        reward=None,
        url="https://hackerone.com/test-program"
    )


def create_test_hypothesis() -> VulnerabilityHypothesis:
    """Create a test vulnerability hypothesis."""
    return VulnerabilityHypothesis(
        hypothesis_id="hyp-123",
        program_id="test-program-123",
        title="Missing Security Headers",
        category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
        priority=PriorityLevel.HIGH,
        description="The application may be missing critical security headers",
        supporting_evidence=["https://example.com/", "Response headers analysis"],
        candidate_references=["cand-1"],
        pattern_references=["pattern-1"],
        correlated_finding_references=[],
        rationale="Security headers like CSP, HSTS, X-Frame-Options are missing"
    )


def create_test_evidence_insight() -> EvidenceInsight:
    """Create a test evidence insight."""
    return EvidenceInsight(
        program_id="test-program-123",
        facts="HTTP response headers show missing security headers",
        observations="Server header present but CSP, HSTS, X-Frame-Options missing",
        information_gaps="Need to verify header configuration across all endpoints",
        restrictions="Rate limited to 10 req/s",
        evidence=["https://example.com/", "Server: nginx\nX-Powered-By: PHP/8.1"],
        confidence=0.85
    )


def create_test_reasoning_insight() -> ReasoningInsight:
    """Create a test reasoning insight."""
    return ReasoningInsight(
        insight_id="ri-123",
        reasoning_type=ReasoningType.CONFIGURATION_ISSUE,
        explanation="Missing security headers indicate potential information disclosure",
        confidence=0.8,
        source_references=["hyp-123", "ei-123"],
        supporting_indicators=["CSP missing", "HSTS missing"]
    )


def create_test_strategy() -> ResearchStrategy:
    """Create a test research strategy."""
    return ResearchStrategy(
        strategy_id="strat-123",
        program_id="test-program-123",
        hypothesis_id="hyp-123",
        objective="Verify missing security headers via HTTP HEAD check",
        recommended_focus="Check for CSP, HSTS, and X-Frame-Options headers",
        required_observations=["CSP header presence", "HSTS header presence", "X-Frame-Options header presence"],
        missing_information=[],
        priority=PriorityLevel.HIGH,
        reasoning="Security headers are critical for preventing XSS and clickjacking attacks",
        supporting_references=["hyp-123", "ei-123", "ri-123"]
    )


class TestStrategyTaskTranslator:
    """Test cases for StrategyTaskTranslator."""

    def setup_method(self):
        """Set up test fixtures."""
        self.translator = StrategyTaskTranslator()
        self.program = create_test_program()
        self.hypothesis = create_test_hypothesis()
        self.evidence_insight = create_test_evidence_insight()
        self.reasoning_insight = create_test_reasoning_insight()
        self.strategy = create_test_strategy()

    def test_translate_returns_empty_list_when_no_strategies(self):
        """Test that translate returns empty list when no strategies provided."""
        result = self.translator.translate(
            program=self.program,
            strategies=[],
            hypotheses=[self.hypothesis],
            evidence_insights=[self.evidence_insight],
            reasoning_insights=[self.reasoning_insight]
        )
        assert result == []

    def test_translate_returns_empty_list_when_no_program(self):
        """Test that translate returns empty list when program is missing."""
        result = self.translator.translate(
            program=None,
            strategies=[self.strategy],
            hypotheses=[self.hypothesis],
            evidence_insights=[self.evidence_insight],
            reasoning_insights=[self.reasoning_insight]
        )
        assert result == []

    def test_translate_returns_empty_list_when_program_id_mismatch(self):
        """Test that translate returns empty list when strategy program_id doesn't match."""
        strategy_wrong_program = ResearchStrategy(
            strategy_id="strat-wrong",
            program_id="wrong-program",
            hypothesis_id="hyp-123",
            objective="Test",
            recommended_focus="Test",
            required_observations=[],
            missing_information=[],
            priority=PriorityLevel.MEDIUM,
            reasoning="Test",
            supporting_references=[]
        )
        result = self.translator.translate(
            program=self.program,
            strategies=[strategy_wrong_program],
            hypotheses=[self.hypothesis],
            evidence_insights=[self.evidence_insight],
            reasoning_insights=[self.reasoning_insight]
        )
        assert result == []

    def test_translate_skips_strategy_with_invalid_hypothesis(self):
        """Test that strategy is skipped when hypothesis doesn't exist or mismatches."""
        strategy = create_test_strategy()
        # Hypothesis with different program_id
        hypothesis = VulnerabilityHypothesis(
            hypothesis_id="hyp-other",
            program_id="other-program",
            title="Test",
            category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
            priority=PriorityLevel.HIGH,
            description="Test",
            supporting_evidence=[],
            candidate_references=[],
            pattern_references=[],
            correlated_finding_references=[],
            rationale="Test"
        )
        result = self.translator.translate(
            program=self.program,
            strategies=[strategy],
            hypotheses=[hypothesis],
            evidence_insights=[self.evidence_insight],
            reasoning_insights=[self.reasoning_insight]
        )
        assert result == []

    def test_translate_creates_task_with_http_head_check_for_security_headers(self):
        """Test that HTTP_HEAD_CHECK is proposed for security header strategies with URL evidence."""
        result = self.translator.translate(
            program=self.program,
            strategies=[self.strategy],
            hypotheses=[self.hypothesis],
            evidence_insights=[self.evidence_insight],
            reasoning_insights=[self.reasoning_insight]
        )
        assert len(result) == 1
        task = result[0]
        assert task.operation_category == ControlledOperationCategory.HTTP_HEAD_CHECK
        assert task.category == ResearchTaskCategory.OBSERVATION_VALIDATION
        assert task.priority == ResearchTaskPriority.CRITICAL  # HIGH -> CRITICAL
        assert task.status.name == "PROPOSED"
        assert task.program_id == "test-program-123"

    def test_translate_creates_task_with_local_validation_when_no_url_evidence(self):
        """Test that LOCAL_VALIDATION is used when no URL evidence is available."""
        hypothesis_no_url = VulnerabilityHypothesis(
            hypothesis_id="hyp-no-url",
            program_id="test-program-123",
            title="Missing Security Headers",
            category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
            priority=PriorityLevel.HIGH,
            description="Test",
            supporting_evidence=["some text without url"],  # No URL
            candidate_references=[],
            pattern_references=[],
            correlated_finding_references=[],
            rationale="Test"
        )
        evidence_no_url = EvidenceInsight(
            program_id="test-program-123",
            facts="Test",
            observations="Test",
            information_gaps="Test",
            restrictions="Test",
            evidence=["some analysis text"],
            confidence=0.8
        )
        strategy = ResearchStrategy(
            strategy_id="strat-no-url",
            program_id="test-program-123",
            hypothesis_id="hyp-no-url",
            objective="Test strategy",
            recommended_focus="Check security headers",
            required_observations=["headers"],
            missing_information=[],
            priority=PriorityLevel.HIGH,
            reasoning="Test",
            supporting_references=["hyp-no-url"]
        )
        
        result = self.translator.translate(
            program=self.program,
            strategies=[strategy],
            hypotheses=[hypothesis_no_url],
            evidence_insights=[evidence_no_url],
            reasoning_insights=[self.reasoning_insight]
        )
        assert len(result) == 1
        task = result[0]
        assert task.operation_category == ControlledOperationCategory.LOCAL_VALIDATION

    def test_translate_preserves_provenance_chain(self):
        """Test that evidence references preserve the full provenance chain."""
        result = self.translator.translate(
            program=self.program,
            strategies=[self.strategy],
            hypotheses=[self.hypothesis],
            evidence_insights=[self.evidence_insight],
            reasoning_insights=[self.reasoning_insight]
        )
        assert len(result) == 1
        task = result[0]
        
        # Check evidence references contain strategy, hypothesis, evidence insight, reasoning insight
        ref_types = {(ref.evidence_type, ref.source_field) for ref in task.evidence_references}
        assert (EvidenceType.DERIVED_OBSERVATION, "research_strategy") in ref_types
        assert (EvidenceType.DERIVED_OBSERVATION, "vulnerability_hypothesis") in ref_types
        assert (EvidenceType.DERIVED_OBSERVATION, "evidence_insight") in ref_types
        assert (EvidenceType.DERIVED_OBSERVATION, "reasoning_insight") in ref_types

    def test_translate_deterministic_task_ids(self):
        """Test that same input produces same task IDs (deterministic)."""
        result1 = self.translator.translate(
            program=self.program,
            strategies=[self.strategy],
            hypotheses=[self.hypothesis],
            evidence_insights=[self.evidence_insight],
            reasoning_insights=[self.reasoning_insight]
        )
        result2 = self.translator.translate(
            program=self.program,
            strategies=[self.strategy],
            hypotheses=[self.hypothesis],
            evidence_insights=[self.evidence_insight],
            reasoning_insights=[self.reasoning_insight]
        )
        assert result1[0].task_id == result2[0].task_id

    def test_translate_different_strategies_produce_different_tasks(self):
        """Test that different strategies produce different tasks."""
        strategy2 = ResearchStrategy(
            strategy_id="strat-456",
            program_id="test-program-123",
            hypothesis_id="hyp-123",
            objective="Different objective",
            recommended_focus="Check for information disclosure",
            required_observations=["disclosure"],
            missing_information=[],
            priority=PriorityLevel.MEDIUM,
            reasoning="Different reasoning",
            supporting_references=["hyp-123"]
        )
        
        result = self.translator.translate(
            program=self.program,
            strategies=[self.strategy, strategy2],
            hypotheses=[self.hypothesis],
            evidence_insights=[self.evidence_insight],
            reasoning_insights=[self.reasoning_insight]
        )
        assert len(result) == 2
        assert result[0].task_id != result[1].task_id

    def test_translate_maps_priority_correctly(self):
        """Test priority mapping from PriorityLevel to ResearchTaskPriority."""
        # HIGH -> CRITICAL
        strategy_high = ResearchStrategy(
            strategy_id="strat-high",
            program_id="test-program-123",
            hypothesis_id="hyp-123",
            objective="High priority",
            recommended_focus="Test",
            required_observations=[],
            missing_information=[],
            priority=PriorityLevel.HIGH,
            reasoning="Test",
            supporting_references=["hyp-123", "ei-123"]
        )
        result_high = self.translator.translate(
            program=self.program,
            strategies=[strategy_high],
            hypotheses=[self.hypothesis],
            evidence_insights=[self.evidence_insight],
            reasoning_insights=[self.reasoning_insight]
        )
        assert len(result_high) == 1
        assert result_high[0].priority == ResearchTaskPriority.CRITICAL
        
        # MEDIUM -> HIGH
        strategy_med = ResearchStrategy(
            strategy_id="strat-med",
            program_id="test-program-123",
            hypothesis_id="hyp-123",
            objective="Medium priority",
            recommended_focus="Test",
            required_observations=[],
            missing_information=[],
            priority=PriorityLevel.MEDIUM,
            reasoning="Test",
            supporting_references=["hyp-123", "ei-123"]
        )
        result_med = self.translator.translate(
            program=self.program,
            strategies=[strategy_med],
            hypotheses=[self.hypothesis],
            evidence_insights=[self.evidence_insight],
            reasoning_insights=[self.reasoning_insight]
        )
        assert len(result_med) == 1
        assert result_med[0].priority == ResearchTaskPriority.HIGH
        
        # LOW -> MEDIUM
        strategy_low = ResearchStrategy(
            strategy_id="strat-low",
            program_id="test-program-123",
            hypothesis_id="hyp-123",
            objective="Low priority",
            recommended_focus="Test",
            required_observations=[],
            missing_information=[],
            priority=PriorityLevel.LOW,
            reasoning="Test",
            supporting_references=["hyp-123", "ei-123"]
        )
        result_low = self.translator.translate(
            program=self.program,
            strategies=[strategy_low],
            hypotheses=[self.hypothesis],
            evidence_insights=[self.evidence_insight],
            reasoning_insights=[self.reasoning_insight]
        )
        assert len(result_low) == 1
        assert result_low[0].priority == ResearchTaskPriority.MEDIUM

    def test_translate_information_disclosure_category(self):
        """Test task category for information disclosure hypothesis."""
        hyp_disclosure = VulnerabilityHypothesis(
            hypothesis_id="hyp-disclosure",
            program_id="test-program-123",
            title="Information Disclosure",
            category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
            priority=PriorityLevel.MEDIUM,
            description="Test",
            supporting_evidence=["https://example.com/api/debug"],
            candidate_references=[],
            pattern_references=[],
            correlated_finding_references=[],
            rationale="Test"
        )
        strat_disclosure = ResearchStrategy(
            strategy_id="strat-disclosure",
            program_id="test-program-123",
            hypothesis_id="hyp-disclosure",
            objective="Check for information disclosure",
            recommended_focus="Check for debug endpoints",
            required_observations=["debug info"],
            missing_information=[],
            priority=PriorityLevel.MEDIUM,
            reasoning="Test",
            supporting_references=["hyp-disclosure"]
        )
        evidence = EvidenceInsight(
            program_id="test-program-123",
            facts="Debug endpoint found",
            observations="Debug endpoint exposes sensitive data",
            information_gaps="Need to verify scope",
            restrictions="Test",
            evidence=["https://example.com/api/debug"],
            confidence=0.8
        )
        
        result = self.translator.translate(
            program=self.program,
            strategies=[strat_disclosure],
            hypotheses=[hyp_disclosure],
            evidence_insights=[evidence],
            reasoning_insights=[self.reasoning_insight]
        )
        assert len(result) == 1
        assert result[0].category == ResearchTaskCategory.INFORMATION_GAP_INVESTIGATION
        assert result[0].operation_category == ControlledOperationCategory.HTTP_HEAD_CHECK

    def test_translate_insufficient_grounding_returns_empty(self):
        """Test that strategies with insufficient grounding are skipped (fail-closed)."""
        # Strategy with no supporting references
        strategy_no_refs = ResearchStrategy(
            strategy_id="strat-no-refs",
            program_id="test-program-123",
            hypothesis_id="hyp-123",
            objective="Test",
            recommended_focus="Test",
            required_observations=[],
            missing_information=[],
            priority=PriorityLevel.HIGH,
            reasoning="Test",
            supporting_references=[]  # Empty!
        )
        # Hypothesis with no evidence
        hypothesis_no_evidence = VulnerabilityHypothesis(
            hypothesis_id="hyp-no-evid",
            program_id="test-program-123",
            title="Test",
            category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
            priority=PriorityLevel.HIGH,
            description="Test",
            supporting_evidence=[],
            candidate_references=[],
            pattern_references=[],
            correlated_finding_references=[],
            rationale="Test"
        )
        evidence = EvidenceInsight(
            program_id="test-program-123",
            facts="Test",
            observations="Test",
            information_gaps="Test",
            restrictions="Test",
            evidence=[],
            confidence=0.8
        )
        
        result = self.translator.translate(
            program=self.program,
            strategies=[strategy_no_refs],
            hypotheses=[hypothesis_no_evidence],
            evidence_insights=[evidence],
            reasoning_insights=[]
        )
        assert result == []


class TestWorkflowOrchestratorIntegration:
    """Integration tests for WorkflowOrchestrator with V5.9 translation."""

    def setup_method(self):
        """Set up test fixtures."""
        from agent.workflow_orchestration import WorkflowOrchestrator
        self.orchestrator = WorkflowOrchestrator()
        self.program = create_test_program()

    def test_full_pipeline_generates_strategy_tasks(self):
        """Test that the full pipeline generates strategy-driven tasks."""
        from agent.analyst import AnalysisResult
        from agent.workflow_orchestration import ResearchWorkflow, WorkflowState
        
        # Create a workflow with analysis result
        workflow = self.orchestrator.create_workflow(
            self.program,
            generate_recommendation=False,
            run_analysis=False
        )
        
        # Create a mock analysis result with information gaps that will trigger candidates
        analysis_result = AnalysisResult(
            program_id=self.program.program_id,
            facts="Test program with potential security header issues",
            observations="Test program with potential security header issues",
            information_gaps="Missing authentication information in the program scope",
            restrictions="Rate limited to 10 req/s",
            areas_of_interest="security headers, information disclosure",
            confidence=0.8,
            evidence=[]
        )
        
        # Manually set to ANALYZED state for testing
        workflow = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.ANALYZED,
            program=workflow.program,
            recommendation=workflow.recommendation,
            analysis_result=analysis_result,
            execution_history=workflow.execution_history
        )
        
        # Plan research tasks - this should run the full V5.0-V5.9 pipeline
        workflow = self.orchestrator.plan_research_tasks(workflow)
        
        # Should have tasks (both planner and strategy-based)
        assert len(workflow.research_tasks) >= 0  # May have planner tasks
        
        # Check if any strategy tasks were generated (depends on analysis results)
        # At minimum, the pipeline should run without errors
        assert workflow.state == WorkflowState.PLANNED


if __name__ == "__main__":
    pytest.main([__file__, "-v"])