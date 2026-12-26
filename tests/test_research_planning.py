"""Tests for the research planning and evidence/provenance layer."""

import pytest
from unittest.mock import Mock

from agent.research_planning import (
    ResearchPlanner,
    ResearchTask,
    EvidenceReference,
    ResearchTaskCategory,
    ResearchTaskPriority,
    ResearchTaskStatus,
    EvidenceType
)
from agent.analyst import AnalysisResult
from models.program import Program, ProgramStatus, RewardInfo
from models.scope import Scope, ScopeAsset, AssetType, ScopeRestriction
from recommendation import Recommendation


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


class TestResearchPlanning:
    """Tests for the research planning layer."""
    
    def test_research_task_creation(self):
        """Test creating a basic research task."""
        task = ResearchTask(
            program_id="test-123",
            title="Test Task",
            description="A test research task",
            category=ResearchTaskCategory.WEB_SCOPE_REVIEW,
            priority=ResearchTaskPriority.HIGH
        )
        
        assert task.program_id == "test-123"
        assert task.title == "Test Task"
        assert task.description == "A test research task"
        assert task.category == ResearchTaskCategory.WEB_SCOPE_REVIEW
        assert task.priority == ResearchTaskPriority.HIGH
        assert task.status == ResearchTaskStatus.PROPOSED  # Default status
        assert len(task.evidence_references) == 0
        
    def test_research_task_status_enforcement(self):
        """Test that research tasks always start in PROPOSED state."""
        task = ResearchTask(
            program_id="test-123",
            title="Test Task",
            description="A test research task",
            status=ResearchTaskStatus.COMPLETED  # Try to set to completed
        )
        
        # Should be forced back to PROPOSED
        assert task.status == ResearchTaskStatus.PROPOSED
        
    def test_evidence_reference_creation(self):
        """Test creating evidence references."""
        ref = EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT,
            source_field="facts",
            source_value="Test facts",
            program_id="test-123",
            analyst_type="test-analyst"
        )
        
        assert ref.evidence_type == EvidenceType.SOURCE_FACT
        assert ref.source_field == "facts"
        assert ref.source_value == "Test facts"
        assert ref.program_id == "test-123"
        assert ref.analyst_type == "test-analyst"
        
    def test_research_planner_initialization(self):
        """Test that the research planner can be instantiated."""
        planner = ResearchPlanner()
        assert planner is not None
        
    def test_plan_research_tasks_empty_program(self):
        """Test planning research tasks for a minimal program."""
        program = Program(
            program_id="empty-test",
            name="",  # Empty name to trigger missing info task
            status=ProgramStatus.UNKNOWN,
            reward=RewardInfo()  # No bounty
        )
        
        planner = ResearchPlanner()
        tasks = planner.plan_research_tasks(program)
        
        # Should have at least one task for missing program name
        assert len(tasks) >= 1
        
        # Find the missing program name task
        name_tasks = [t for t in tasks if "Basic Program Information" in t.title]
        assert len(name_tasks) == 1
        
        task = name_tasks[0]
        assert task.program_id == "empty-test"
        assert task.category == ResearchTaskCategory.MISSING_PROGRAM_INFORMATION
        assert task.priority == ResearchTaskPriority.HIGH
        assert task.status == ResearchTaskStatus.PROPOSED
        assert len(task.evidence_references) == 1
        assert task.evidence_references[0].evidence_type == EvidenceType.INFORMATION_GAP
        
    def test_plan_research_tasks_basic_program(self):
        """Test planning research tasks for a basic program."""
        program = make_basic_program()
        planner = ResearchPlanner()
        tasks = planner.plan_research_tasks(program)
        
        # Should have multiple tasks
        assert len(tasks) >= 5  # Web, API, restrictions, out-of-scope, testing limits at minimum
        
        # Check for web scope task
        web_tasks = [t for t in tasks if t.category == ResearchTaskCategory.WEB_SCOPE_REVIEW]
        assert len(web_tasks) == 1
        web_task = web_tasks[0]
        assert web_task.program_id == "test-program"
        assert "Review Declared Web Scope" in web_task.title
        assert web_task.priority == ResearchTaskPriority.HIGH
        assert len(web_task.evidence_references) == 1
        
        # Check for API scope task
        api_tasks = [t for t in tasks if t.category == ResearchTaskCategory.API_SCOPE_REVIEW]
        assert len(api_tasks) == 1
        api_task = api_tasks[0]
        assert api_task.program_id == "test-program"
        assert "Review Declared API Scope" in api_task.title
        assert api_task.priority == ResearchTaskPriority.HIGH
        
        # Check for scope restrictions task
        restriction_tasks = [t for t in tasks if t.category == ResearchTaskCategory.SCOPE_RESTRICTIONS_REVIEW]
        assert len(restriction_tasks) >= 2  # Scope restrictions + out-of-scope + testing limitations
        
        # Check that all tasks are in PROPOSED state
        for task in tasks:
            assert task.status == ResearchTaskStatus.PROPOSED
            
    def test_plan_research_tasks_with_analysis(self):
        """Test planning research tasks when analysis result is provided."""
        program = make_basic_program()
        analysis_result = make_analysis_result()
        planner = ResearchPlanner()
        tasks = planner.plan_research_tasks(program, analysis_result=analysis_result)
        
        # Should have tasks from both program scope and analysis
        assert len(tasks) >= 6  # Basic scope tasks + analysis tasks
        
        # Check for information gap investigation task
        info_gap_tasks = [t for t in tasks if t.category == ResearchTaskCategory.INFORMATION_GAP_INVESTIGATION]
        assert len(info_gap_tasks) == 1
        info_gap_task = info_gap_tasks[0]
        assert info_gap_task.program_id == "test-program"
        assert "Investigate Information Gaps" in info_gap_task.title
        assert info_gap_task.priority == ResearchTaskPriority.MEDIUM
        assert len(info_gap_task.evidence_references) == 1
        assert info_gap_task.evidence_references[0].evidence_type == EvidenceType.INFORMATION_GAP
        assert info_gap_task.evidence_references[0].analyst_type == "scope-analyst"
        
        # Check for observation validation task
        obs_tasks = [t for t in tasks if t.category == ResearchTaskCategory.OBSERVATION_VALIDATION]
        assert len(obs_tasks) >= 2  # Observations and areas of interest
        
    def test_plan_research_tasks_with_recommendation(self):
        """Test planning research tasks when recommendation is provided."""
        program = make_basic_program()
        recommendation = make_recommendation(score=85.0)  # High score
        planner = ResearchPlanner()
        tasks = planner.plan_research_tasks(program, recommendation=recommendation)
        
        # Should have a high opportunity task due to high score
        high_opp_tasks = [t for t in tasks if "High Opportunity" in t.title]
        assert len(high_opp_tasks) == 1
        high_opp_task = high_opp_tasks[0]
        assert high_opp_task.program_id == "test-program"
        assert high_opp_task.priority == ResearchTaskPriority.LOW
        assert len(high_opp_task.evidence_references) == 1
        assert high_opp_task.evidence_references[0].evidence_type == EvidenceType.DERIVED_OBSERVATION
        assert high_opp_task.evidence_references[0].source_field == "recommendation.score"
        
    def test_plan_research_tasks_all_inputs(self):
        """Test planning research tasks with all inputs provided."""
        program = make_basic_program()
        recommendation = make_recommendation()
        analysis_result = make_analysis_result()
        planner = ResearchPlanner()
        tasks = planner.plan_research_tasks(
            program, 
            recommendation=recommendation, 
            analysis_result=analysis_result
        )
        
        # Should have tasks from all sources
        assert len(tasks) >= 8  # Scope tasks + analysis tasks + recommendation tasks
        
        # Verify we have tasks from each category we expect
        categories_found = {task.category for task in tasks}
        expected_categories = {
            ResearchTaskCategory.WEB_SCOPE_REVIEW,
            ResearchTaskCategory.API_SCOPE_REVIEW,
            ResearchTaskCategory.SCOPE_RESTRICTIONS_REVIEW,
            ResearchTaskCategory.INFORMATION_GAP_INVESTIGATION,
            ResearchTaskCategory.OBSERVATION_VALIDATION
        }
        assert expected_categories.issubset(categories_found)
        
        # All tasks should be proposed (requiring human review)
        for task in tasks:
            assert task.status == ResearchTaskStatus.PROPOSED
            
    def test_deterministic_ordering(self):
        """Test that the planner produces deterministic ordering."""
        program = make_basic_program()
        analysis_result = make_analysis_result()
        planner = ResearchPlanner()
        
        # Run planning twice
        tasks1 = planner.plan_research_tasks(program, analysis_result=analysis_result)
        tasks2 = planner.plan_research_tasks(program, analysis_result=analysis_result)
        
        # Should produce identical task counts
        assert len(tasks1) == len(tasks2)
        
        # Compare task contents (excluding task_id which is meant to be unique)
        for t1, t2 in zip(tasks1, tasks2):
            # Create copies without task_id for comparison
            t1_dict = {k: v for k, v in t1.to_dict().items() if k != 'task_id'}
            t2_dict = {k: v for k, v in t2.to_dict().items() if k != 'task_id'}
            assert t1_dict == t2_dict
            
    def test_no_invented_assets_or_technologies(self):
        """Test that the planner never invents assets, endpoints, or technologies."""
        # Create a program with very minimal scope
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
        
        planner = ResearchPlanner()
        tasks = planner.plan_research_tasks(program)
        
        # Check that no task mentions specific assets, endpoints, or technologies
        # that weren't in the original program
        forbidden_terms = [
            "example.com", "api", "web", "database", "server", 
            "localhost", "127.0.0.1", "0.0.0.0", "admin", "login"
        ]
        
        for task in tasks:
            task_text = (task.title + " " + task.description + " " + task.rationale).lower()
            for term in forbidden_terms:
                assert term not in task_text, f"Forbidden term '{term}' found in task: {task.title}"
                
    def test_no_mutation_of_source_objects(self):
        """Test that the planner does not mutate source objects."""
        program = make_basic_program()
        analysis_result = make_analysis_result()
        recommendation = make_recommendation()
        
        # Store original values
        original_program_name = program.name
        original_program_status = program.status
        original_scope_in_scope_len = len(program.scope.in_scope) if program.scope else 0
        original_analysis_facts = analysis_result.facts
        original_recommendation_score = recommendation.score
        
        planner = ResearchPlanner()
        tasks = planner.plan_research_tasks(
            program, 
            recommendation=recommendation, 
            analysis_result=analysis_result
        )
        
        # Verify objects are unchanged
        assert program.name == original_program_name
        assert program.status == original_program_status
        assert len(program.scope.in_scope) if program.scope else 0 == original_scope_in_scope_len
        assert analysis_result.facts == original_analysis_facts
        assert recommendation.score == original_recommendation_score
        
        # Should have generated tasks despite not mutating inputs
        assert len(tasks) > 0
        
    def test_human_review_boundary(self):
        """Test that all research tasks require human review."""
        program = make_basic_program()
        planner = ResearchPlanner()
        tasks = planner.plan_research_tasks(program)
        
        # All tasks should start in PROPOSED state
        for task in tasks:
            assert task.status == ResearchTaskStatus.PROPOSED
            
        # Even if we try to create a task with a different status, it should be forced to PROPOSED
        task = ResearchTask(
            program_id="test",
            title="Test",
            description="Test",
            status=ResearchTaskStatus.COMPLETED  # This should be overridden
        )
        assert task.status == ResearchTaskStatus.PROPOSED
        
    def test_empty_scope_handling(self):
        """Test handling of completely empty scope."""
        program = Program(
            program_id="empty-scope-test",
            name="Empty Scope Program",
            status=ProgramStatus.ACTIVE,
            reward=RewardInfo(has_bounty=True),
            scope=Scope(
                program_id="empty-scope-test",
                in_scope=[],
                out_of_scope=[],
                restrictions=[],
                testing_limitations=[]
            )
        )
        
        planner = ResearchPlanner()
        tasks = planner.plan_research_tasks(program)
        
        # Should have a critical task about defining scope
        scope_tasks = [t for t in tasks if "Define Scope Assets" in t.title]
        assert len(scope_tasks) == 1
        scope_task = scope_tasks[0]
        assert scope_task.priority == ResearchTaskPriority.CRITICAL
        assert scope_task.category == ResearchTaskCategory.MISSING_PROGRAM_INFORMATION
        
    def test_provenance_tracking(self):
        """Test that evidence/provenance is correctly tracked."""
        program = make_basic_program()
        analysis_result = make_analysis_result()
        planner = ResearchPlanner()
        tasks = planner.plan_research_tasks(program, analysis_result=analysis_result)
        
        # Find an analysis-based task
        analysis_tasks = [t for t in tasks if t.evidence_references and 
                         any(ref.analyst_type == "scope-analyst" for ref in t.evidence_references)]
        assert len(analysis_tasks) > 0
        
        task = analysis_tasks[0]
        assert len(task.evidence_references) > 0
        
        # Check that evidence references contain correct provenance info
        for ref in task.evidence_references:
            assert ref.program_id == "test-program"
            assert ref.evidence_type in [EvidenceType.INFORMATION_GAP, EvidenceType.DERIVED_OBSERVATION]
            assert ref.source_field in ["information_gaps", "observations", "areas_of_interest"]
            assert ref.analyst_type == "scope-analyst"