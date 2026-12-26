"""Tests for the Researcher Brief layer (V4.4)."""

from __future__ import annotations

import pytest
from unittest.mock import Mock

from agent.researcher_brief import ResearcherBrief, ResearcherBriefGenerator
from agent.workflow_orchestration import ResearchWorkflow, WorkflowState
from agent.approval_gate import DecisionType, ResearchTaskDecision
from agent.research_planning import ResearchTask, ResearchTaskCategory, ResearchTaskPriority, ResearchTaskStatus
from agent.controlled_execution import BoundedResearchPlan, ControlledResearchRequest
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.evidence_intelligence import EvidenceInsight
from models.program import Program, ProgramStatus, RewardInfo
from models.scope import Scope, ScopeAsset, AssetType, ScopeRestriction
from recommendation import Recommendation
from agent.analyst import AnalysisResult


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


def make_research_task(
        program_id: str = "test-program",
        task_id: str = "task-123",
        title: str = "Test Task",
        description: str = "Test Description",
        category: str = "web_scope_review",
        priority: str = "medium",
        rationale: str = "Test rationale"
    ) -> ResearchTask:
        """Create a basic research task for testing."""
        return ResearchTask(
            task_id=task_id,
            program_id=program_id,
            title=title,
            description=description,
            category=ResearchTaskCategory[category.upper()],
            priority=ResearchTaskPriority[priority.upper()],
            status=ResearchTaskStatus.PROPOSED,  # Use PROPOSED instead of PLANNED
            rationale=rationale,
            evidence_references=[]
        )


class TestResearcherBrief:
    """Test the ResearcherBrief model."""
    
    def test_researcher_brief_creation(self):
        """Test that ResearcherBrief can be created with all fields."""
        brief = ResearcherBrief(
            program_id="test-program",
            program_name="Test Program",
            recommendation_summary="Score: 75/100, Rank: 1. Reasons: Good opportunity score, Defined scope and bounty",
            analysis_summary="Confidence: 0.80. Observations: Single domain and API endpoint suggest a focused target...",
            information_gaps="Missing detailed asset descriptions and authentication details",
            workflow_state=WorkflowState.ANALYZED,
            pending_human_decisions=["task-123", "task-456"],
            approved_tasks=["task-789"],
            evidence_summary="Status: completed. Collected 2 evidence items.",
            restrictions=["no ddos", "rate limited", "Confidential testing - NDA required"],
            provenance_references=["source_fact:scope.in_scope=example.com"]
        )
        
        assert brief.program_id == "test-program"
        assert brief.program_name == "Test Program"
        assert brief.recommendation_summary is not None
        assert brief.analysis_summary is not None
        assert brief.information_gaps == "Missing detailed asset descriptions and authentication details"
        assert brief.workflow_state == WorkflowState.ANALYZED
        assert brief.pending_human_decisions == ["task-123", "task-456"]
        assert brief.approved_tasks == ["task-789"]
        assert brief.evidence_summary is not None
        assert brief.restrictions == ["no ddos", "rate limited", "Confidential testing - NDA required"]
        assert brief.provenance_references == ["source_fact:scope.in_scope=example.com"]
    
    def test_researcher_brief_immutable(self):
        """Test that ResearcherBrief is immutable."""
        brief = ResearcherBrief(
            program_id="test-program",
            program_name="Test Program"
        )
        
        # Should not be able to modify fields
        with pytest.raises(Exception):  # dataclass frozen raises FrozenInstanceError
            brief.program_id = "modified"


class TestResearcherBriefGenerator:
    """Test the ResearcherBriefGenerator."""
    
    def test_generate_from_workflow_created(self):
        """Test generating brief from CREATED workflow."""
        program = make_basic_program()
        workflow = ResearchWorkflow(
            workflow_id="test-workflow",
            program_id=program.program_id,
            state=WorkflowState.CREATED,
            program=program
        )
        
        brief = ResearcherBriefGenerator.generate_from_workflow(workflow)
        
        assert brief.program_id == program.program_id
        assert brief.program_name == program.name
        assert brief.recommendation_summary is None
        assert brief.analysis_summary is None
        assert brief.information_gaps is None
        assert brief.workflow_state == WorkflowState.CREATED
        assert brief.pending_human_decisions == []
        assert brief.approved_tasks == []
        assert brief.evidence_summary is None
        assert brief.restrictions == ["no_ddos", "rate_limited", "Confidential testing - NDA required"]
        assert brief.provenance_references == []
    
    def test_generate_from_workflow_with_recommendation_and_analysis(self):
        """Test generating brief with recommendation and analysis."""
        program = make_basic_program()
        recommendation = make_recommendation(program.program_id, 85.0)
        analysis = make_analysis_result(program.program_id)
        
        workflow = ResearchWorkflow(
            workflow_id="test-workflow",
            program_id=program.program_id,
            state=WorkflowState.ANALYZED,
            program=program,
            recommendation=recommendation,
            analysis_result=analysis
        )
        
        brief = ResearcherBriefGenerator.generate_from_workflow(workflow)
        
        assert brief.program_id == program.program_id
        assert brief.program_name == program.name
        assert brief.recommendation_summary is not None
        assert "Score: 85.0/100" in brief.recommendation_summary
        assert brief.analysis_summary is not None
        assert "Confidence: 0.80" in brief.analysis_summary
        assert brief.information_gaps == analysis.information_gaps
        assert brief.workflow_state == WorkflowState.ANALYZED
    
    def test_generate_from_workflow_awaiting_approval(self):
        """Test generating brief from AWAITING_APPROVAL workflow."""
        program = make_basic_program()
        task1 = make_research_task(program.program_id, "task-1", "Task 1")
        task2 = make_research_task(program.program_id, "task-2", "Task 2")
        
        workflow = ResearchWorkflow(
            workflow_id="test-workflow",
            program_id=program.program_id,
            state=WorkflowState.AWAITING_APPROVAL,
            program=program,
            research_tasks=[task1, task2]
        )
        
        brief = ResearcherBriefGenerator.generate_from_workflow(workflow)
        
        assert brief.workflow_state == WorkflowState.AWAITING_APPROVAL
        # All tasks should be pending approval
        assert set(brief.pending_human_decisions) == {"task-1", "task-2"}
        assert brief.approved_tasks == []
    
    def test_generate_from_workflow_approved(self):
        """Test generating brief from APPROVED workflow."""
        program = make_basic_program()
        task = make_research_task(program.program_id, "task-123", "Approved Task")
        
        task_decision = ResearchTaskDecision(
            task_id="task-123",
            decision=DecisionType.APPROVED,
            reviewer="human-reviewer",
            rationale="Looks good"
        )
        
        workflow = ResearchWorkflow(
            workflow_id="test-workflow",
            program_id=program.program_id,
            state=WorkflowState.APPROVED,
            program=program,
            research_tasks=[task],
            task_decision=task_decision
        )
        
        brief = ResearcherBriefGenerator.generate_from_workflow(workflow)
        
        assert brief.workflow_state == WorkflowState.APPROVED
        assert brief.approved_tasks == ["task-123"]
        assert brief.pending_human_decisions == []  # No pending since we made a decision
    
    def test_generate_from_workflow_rejected(self):
        """Test generating brief from BLOCKED workflow (rejected task)."""
        program = make_basic_program()
        task = make_research_task(program.program_id, "task-123", "Rejected Task")
        
        task_decision = ResearchTaskDecision(
            task_id="task-123",
            decision=DecisionType.REJECTED,
            reviewer="human-reviewer",
            rationale="Not appropriate"
        )
        
        workflow = ResearchWorkflow(
            workflow_id="test-workflow",
            program_id=program.program_id,
            state=WorkflowState.BLOCKED,  # Rejected leads to blocked
            program=program,
            research_tasks=[task],
            task_decision=task_decision
        )
        
        brief = ResearcherBriefGenerator.generate_from_workflow(workflow)
        
        assert brief.workflow_state == WorkflowState.BLOCKED
        assert brief.approved_tasks == []  # Rejected task not approved
        assert brief.pending_human_decisions == []  # No pending since we made a decision
    
    def test_generate_from_workflow_with_evidence(self):
        """Test generating brief with evidence result."""
        program = make_basic_program()
        task = make_research_task(program.program_id, "task-123", "Evidence Task")
        
        evidence_result = EvidenceResult(
            result_id="res-123",
            controlled_request_id="req-123",
            bounded_plan_id="task-123",
            program_id=program.program_id,
            operation_category="local_validation",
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
        
        workflow = ResearchWorkflow(
            workflow_id="test-workflow",
            program_id=program.program_id,
            state=WorkflowState.EVIDENCE_COLLECTED,
            program=program,
            research_tasks=[task],
            evidence_result=evidence_result
        )
        
        brief = ResearcherBriefGenerator.generate_from_workflow(workflow)
        
        assert brief.workflow_state == WorkflowState.EVIDENCE_COLLECTED
        assert brief.evidence_summary is not None
        assert "Status: completed" in brief.evidence_summary
        assert "Collected 2 evidence items" in brief.evidence_summary
    
    def test_generate_from_workflow_with_insight(self):
        """Test generating brief with evidence insight."""
        program = make_basic_program()
        task = make_research_task(program.program_id, "task-123", "Insight Task")
        
        evidence_result = EvidenceResult(
            result_id="res-123",
            controlled_request_id="req-123",
            bounded_plan_id="task-123",
            program_id=program.program_id,
            operation_category="local_validation",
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
        
        evidence_insight = EvidenceInsight(
            program_id=program.program_id,
            facts="HEAD http://example.com -> 200",
            observations="Test observation",
            information_gaps="Test information gap",
            restrictions="Test restriction",
            evidence=["HEAD http://example.com -> 200"],
            confidence=0.95
        )
        
        workflow = ResearchWorkflow(
            workflow_id="test-workflow",
            program_id=program.program_id,
            state=WorkflowState.COMPLETED,
            program=program,
            research_tasks=[task],
            evidence_result=evidence_result,
            evidence_insight=evidence_insight
        )
        
        brief = ResearcherBriefGenerator.generate_from_workflow(workflow)
        
        assert brief.workflow_state == WorkflowState.COMPLETED
        assert brief.evidence_summary is not None
        assert "Status: completed" in brief.evidence_summary
        assert "Collected 1 evidence items" in brief.evidence_summary
        assert "Insight confidence: 0.95" in brief.evidence_summary
    
    def test_generate_from_workflow_provenance_preservation(self):
        """Test that provenance references are preserved correctly."""
        program = make_basic_program()
        # Create evidence reference
        from agent.research_planning import EvidenceReference, EvidenceType
        ev_ref = EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT,
            source_field="scope.in_scope",
            source_value="example.com",
            program_id=program.program_id
        )
        # Create task with evidence reference
        task = make_research_task(program.program_id, "task-123", "Provenance Task")
        # Since evidence_references is frozen, we need to create a new task with it set
        # But make_research_task doesn't accept evidence_references parameter, so we'll
        # create the task directly
        task = ResearchTask(
            task_id="task-123",
            program_id=program.program_id,
            title="Provenance Task",
            description="Test Description",
            category=ResearchTaskCategory.WEB_SCOPE_REVIEW,
            priority=ResearchTaskPriority.MEDIUM,
            status=ResearchTaskStatus.PROPOSED,
            rationale="Test rationale",
            evidence_references=[ev_ref]
        )
        
        workflow = ResearchWorkflow(
            workflow_id="test-workflow",
            program_id=program.program_id,
            state=WorkflowState.PLANNED,
            program=program,
            research_tasks=[task]
        )
        
        brief = ResearcherBriefGenerator.generate_from_workflow(workflow)
        
        assert "source_fact:scope.in_scope=example.com" in brief.provenance_references
    
    def test_generate_from_workflow_restrictions_preservation(self):
        """Test that restrictions are preserved correctly."""
        program = make_basic_program()
        workflow = ResearchWorkflow(
            workflow_id="test-workflow",
            program_id=program.program_id,
            state=WorkflowState.CREATED,
            program=program
        )
        
        brief = ResearcherBriefGenerator.generate_from_workflow(workflow)
        
        # Should include program scope restrictions and program level restrictions
        assert "no_ddos" in brief.restrictions
        assert "rate_limited" in brief.restrictions
        assert "Confidential testing - NDA required" in brief.restrictions
    
    def test_deterministic_output(self):
        """Test that same inputs produce same output."""
        program = make_basic_program("deterministic-test")
        recommendation = make_recommendation(program.program_id, 80.0)
        analysis = make_analysis_result(program.program_id)
        
        workflow1 = ResearchWorkflow(
            workflow_id="workflow-1",
            program_id=program.program_id,
            state=WorkflowState.ANALYZED,
            program=program,
            recommendation=recommendation,
            analysis_result=analysis
        )
        
        workflow2 = ResearchWorkflow(
            workflow_id="workflow-2",  # Different ID
            program_id=program.program_id,
            state=WorkflowState.ANALYZED,
            program=program,
            recommendation=recommendation,
            analysis_result=analysis
        )
        
        brief1 = ResearcherBriefGenerator.generate_from_workflow(workflow1)
        brief2 = ResearcherBriefGenerator.generate_from_workflow(workflow2)
        
        # Should be identical except for workflow_id which is not in brief
        assert brief1.program_id == brief2.program_id
        assert brief1.program_name == brief2.program_name
        assert brief1.recommendation_summary == brief2.recommendation_summary
        assert brief1.analysis_summary == brief2.analysis_summary
        assert brief1.information_gaps == brief2.information_gaps
        assert brief1.workflow_state == brief2.workflow_state
        assert brief1.pending_human_decisions == brief2.pending_human_decisions
        assert brief1.approved_tasks == brief2.approved_tasks
        assert brief1.evidence_summary == brief2.evidence_summary
        assert brief1.restrictions == brief2.restrictions
        assert brief1.provenance_references == brief2.provenance_references
    
    def test_no_invention_of_information(self):
        """Test that the brief doesn't invent assets, endpoints, or technologies."""
        # Create program with minimal scope to detect invention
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
        
        workflow = ResearchWorkflow(
            workflow_id="test-workflow",
            program_id=program.program_id,
            state=WorkflowState.PLANNED,
            program=program,
            research_tasks=[]  # No tasks
        )
        
        brief = ResearcherBriefGenerator.generate_from_workflow(workflow)
        
        # Check that no forbidden terms appear in the brief
        forbidden_terms = [
            "example.com", "api", "web", "database", "server", 
            "localhost", "127.0.0.1", "0.0.0.0", "admin", "login",
            "google", "microsoft", "amazon"  # Common invented terms
        ]
        
        # Convert brief to string for checking
        brief_str = str(brief)
        for term in forbidden_terms:
            assert term not in brief_str, f"Forbidden term '{term}' found in brief: {brief_str}"
    
    def test_no_mutation_of_source_objects(self):
        """Test that generating brief doesn't mutate source objects."""
        program = make_basic_program()
        recommendation = make_recommendation(program.program_id)
        analysis = make_analysis_result(program.program_id)
        
        # Store original values
        original_program_name = program.name
        original_program_status = program.status
        original_scope_in_scope_len = len(program.scope.in_scope) if program.scope else 0
        original_program_restrictions_len = len(program.restrictions)
        original_recommendation_score = recommendation.score if recommendation else 0
        original_analysis_confidence = analysis.confidence if analysis else 0.0
        
        workflow = ResearchWorkflow(
            workflow_id="test-workflow",
            program_id=program.program_id,
            state=WorkflowState.ANALYZED,
            program=program,
            recommendation=recommendation,
            analysis_result=analysis
        )
        
        # Generate brief
        brief = ResearcherBriefGenerator.generate_from_workflow(workflow)
        
        # Verify source objects unchanged
        assert program.name == original_program_name
        assert program.status == original_program_status
        assert len(program.scope.in_scope) if program.scope else 0 == original_scope_in_scope_len
        assert len(program.restrictions) == original_program_restrictions_len
        assert recommendation.score == original_recommendation_score
        assert analysis.confidence == original_analysis_confidence


if __name__ == "__main__":
    pytest.main([__file__, "-v"])