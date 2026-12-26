"""V5.12 Tests: Minimal Persistent Workflow Layer.

Tests for ResearchWorkflow serialization/deserialization round-trip,
WorkflowRepository CRUD, and WorkflowOrchestrator persistence integration.

Security guarantees tested (fail-closed at every step):
- Malformed persistence data fails closed
- No automatic approval/authorization/execution on load
- Complete provenance preserved across persist/load
- Cross-workflow isolation enforced
- Workflow state transitions still validated after reload
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import List, Dict, Any
from unittest.mock import Mock

import pytest

from agent.workflow_orchestration import (
    WorkflowState,
    ResearchWorkflow,
    WorkflowOrchestrator,
)
from agent.research_planning import (
    ResearchPlanner,
    ResearchTask,
    ResearchTaskCategory,
    ResearchTaskPriority,
    ResearchTaskStatus,
    EvidenceReference,
    EvidenceType,
)
from agent.analyst import AnalysisResult
from agent.approval_gate import (
    AuthorizationGate,
    BoundedResearchPlan,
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
from agent.vulnerability_hypothesis import VulnerabilityHypothesis, PriorityLevel, VulnerabilityCategory
from agent.vulnerability_knowledge import ReasoningInsight, ReasoningType
from agent.research_strategy import ResearchStrategy, ResearchStrategyIntelligence
from models.program import Program, ProgramStatus, RewardInfo
from models.scope import Scope, ScopeAsset, AssetType, ScopeRestriction
from recommendation import ProgramRecommender, Recommendation
from state.workflow_repository import (
    WorkflowRepository,
    DuplicateWorkflowError,
    WorkflowNotFoundError,
)
from state.program_repository import ProgramRepository
from ingestion.transport import PROVENANCE_TOKEN_FACTORY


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


def make_evidence_insight(program_id: str = "test-program") -> EvidenceInsight:
    """Create a basic evidence insight for testing."""
    return EvidenceInsight(
        program_id=program_id,
        facts="Test facts",
        observations="Test observations",
        information_gaps="Test gaps",
        restrictions="Test restrictions",
        evidence=["evidence1", "evidence2"],
        confidence=0.9
    )


def make_vulnerability_hypothesis(program_id: str = "test-program") -> VulnerabilityHypothesis:
    """Create a basic vulnerability hypothesis for testing."""
    return VulnerabilityHypothesis(
        hypothesis_id="hyp-test-123",
        program_id=program_id,
        category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
        title="Test Hypothesis",
        description="Test hypothesis description",
        supporting_evidence=["evidence1", "evidence2"],
        rationale="Test rationale",
        confidence=0.8,
        priority=PriorityLevel.MEDIUM,
        requires_verification=True,
        provenance_notes="Test provenance"
    )


def make_reasoning_insight(program_id: str = "test-program") -> ReasoningInsight:
    """Create a basic reasoning insight for testing."""
    return ReasoningInsight(
        insight_id="ri-test-123",
        reasoning_type=ReasoningType.INFORMATION_DISCLOSURE,
        explanation="Test reasoning explanation",
        source_references=["source1", "source2"],
        supporting_indicators=["indicator1", "indicator2"],
        missing_information=["missing1", "missing2"],
        confidence=0.85,
        requires_verification=True,
        provenance_notes="Test provenance"
    )


def make_research_strategy(program_id: str = "test-program") -> ResearchStrategy:
    """Create a basic research strategy for testing."""
    return ResearchStrategy(
        strategy_id="strat-test-123",
        hypothesis_id="hyp-test-123",
        program_id=program_id,
        objective="Test objective",
        priority=PriorityLevel.HIGH,
        recommended_focus="Test focus",
        reasoning="Test reasoning",
        required_observations=["obs1", "obs2"],
        missing_information=["missing1"],
        supporting_references=["ref1", "ref2"],
        provenance_notes="Test provenance",
        requires_human_execution=True
    )


def make_research_task(program_id: str = "test-program") -> ResearchTask:
    """Create a basic research task for testing."""
    return ResearchTask(
        task_id="task-test-123",
        program_id=program_id,
        title="Test Task",
        description="Test task description",
        category=ResearchTaskCategory.OBSERVATION_VALIDATION,
        priority=ResearchTaskPriority.HIGH,
        rationale="Test rationale",
        prerequisites=["prereq1"],
        restrictions=["restriction1"],
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="test_field",
                source_value="test_value",
                program_id=program_id
            )
        ],
        operation_category="local_validation"
    )


def make_task_decision() -> ResearchTaskDecision:
    """Create a basic task decision for testing."""
    return ResearchTaskDecision(
        task_id="task-test-123",
        decision=DecisionType.APPROVED,
        reviewer="test-reviewer",
        rationale="Test approval rationale"
    )


def make_bounded_research_plan(program_id: str = "test-program") -> BoundedResearchPlan:
    """Create a basic bounded research plan for testing."""
    return BoundedResearchPlan(
        task_id="task-test-123",
        program_id=program_id,
        decision=DecisionType.APPROVED,
        reviewer="test-reviewer",
        decision_rationale="Test decision rationale",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="Test auth rationale",
        title="Test Plan",
        description="Test plan description",
        category="observation_validation",
        priority="high",
        rationale="Test rationale",
        operation_category="local_validation",
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="test_field",
                source_value="test_value",
                program_id=program_id
            )
        ],
        authorized_scope_summary="example.com",
        applicable_restrictions=["no_ddos", "rate_limited"]
    )


def make_controlled_research_request(program_id: str = "test-program") -> ControlledResearchRequest:
    """Create a basic controlled research request for testing."""
    return ControlledResearchRequest(
        request_id="req-test-123",
        bounded_plan_id="task-test-123",
        program_id=program_id,
        decision=DecisionType.APPROVED,
        reviewer="test-reviewer",
        decision_rationale="Test decision rationale",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="Test auth rationale",
        title="Test Request",
        description="Test request description",
        category="observation_validation",
        priority="high",
        rationale="Test rationale",
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="test_field",
                source_value="test_value",
                program_id=program_id
            )
        ],
        authorized_scope_summary="example.com",
        applicable_restrictions=["no_ddos", "rate_limited"],
        operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
        execution_rationale="Test execution rationale"
    )


def make_evidence_result(program_id: str = "test-program") -> EvidenceResult:
    """Create a basic evidence result for testing."""
    return EvidenceResult(
        result_id="res-test-123",
        controlled_request_id="req-test-123",
        bounded_plan_id="task-test-123",
        program_id=program_id,
        operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
        execution_rationale="Test execution rationale",
        status=EvidenceResultStatus.COMPLETED,
        status_rationale="Test status rationale",
        evidence_collected=["evidence1", "evidence2"],
        decision="approved",
        reviewer="test-reviewer",
        decision_rationale="Test decision rationale",
        authorization_decision="authorized",
        authorization_rationale="Test auth rationale",
        title="Test Title",
        description="Test description",
        category="observation_validation",
        priority="high",
        rationale="Test rationale",
        evidence_references=[{"evidence_type": "source_fact", "source_field": "test", "source_value": "val", "program_id": program_id}],
        authorized_scope_summary="example.com",
        applicable_restrictions=["no_ddos"]
    )


class TestResearchWorkflowSerialization:
    """Test ResearchWorkflow to_dict/from_dict round-trip serialization."""

    def test_minimal_workflow_round_trip(self):
        """Test round-trip with minimal workflow (CREATED state only)."""
        program = make_basic_program("prog-1")
        workflow = ResearchWorkflow(
            workflow_id="wf-minimal-123",
            program_id="prog-1",
            state=WorkflowState.CREATED,
            program=program,
        )
        
        # Serialize
        data = workflow.to_dict()
        
        # Deserialize
        restored = ResearchWorkflow.from_dict(data)
        
        # Verify core fields
        assert restored.workflow_id == workflow.workflow_id
        assert restored.program_id == workflow.program_id
        assert restored.state == workflow.state
        assert restored.program is not None
        assert restored.program.program_id == program.program_id
        assert restored.recommendation is None
        assert restored.analysis_result is None
        assert restored.research_tasks == []
        assert restored.execution_history == []
        assert restored.error_rationale == ""
        assert restored.processed_evidence_insight_ids == []

    def test_full_workflow_round_trip(self):
        """Test round-trip with fully populated workflow."""
        program = make_basic_program("prog-full")
        recommendation = make_recommendation("prog-full", 85.0)
        analysis = make_analysis_result("prog-full")
        tasks = [make_research_task("prog-full")]
        hypotheses = [make_vulnerability_hypothesis("prog-full")]
        evidence_insights = [make_evidence_insight("prog-full")]
        reasoning_insights = [make_reasoning_insight("prog-full")]
        strategies = [make_research_strategy("prog-full")]
        task_decision = make_task_decision()
        bounded_plan = make_bounded_research_plan("prog-full")
        controlled_request = make_controlled_research_request("prog-full")
        evidence_result = make_evidence_result("prog-full")
        evidence_insight = make_evidence_insight("prog-full")
        
        workflow = ResearchWorkflow(
            workflow_id="wf-full-123",
            program_id="prog-full",
            state=WorkflowState.COMPLETED,
            program=program,
            recommendation=recommendation,
            analysis_result=analysis,
            research_tasks=tasks,
            hypotheses=hypotheses,
            evidence_insights=evidence_insights,
            reasoning_insights=reasoning_insights,
            strategies=strategies,
            task_decision=task_decision,
            bounded_research_plan=bounded_plan,
            controlled_research_request=controlled_request,
            evidence_result=evidence_result,
            evidence_insight=evidence_insight,
            execution_history=["created", "planned", "approved", "authorized", "executed", "insight_generated"],
            error_rationale="",
            processed_evidence_insight_ids=["insight-1", "insight-2"]
        )
        
        # Serialize
        data = workflow.to_dict()
        
        # Deserialize
        restored = ResearchWorkflow.from_dict(data)
        
        # Verify all fields preserved
        assert restored.workflow_id == "wf-full-123"
        assert restored.program_id == "prog-full"
        assert restored.state == WorkflowState.COMPLETED
        
        # Program
        assert restored.program is not None
        assert restored.program.program_id == "prog-full"
        assert restored.program.name == "Test Program"
        
        # Recommendation
        assert restored.recommendation is not None
        assert restored.recommendation.program_id == "prog-full"
        assert restored.recommendation.score == 85.0
        assert restored.recommendation.rank == 1
        assert restored.recommendation.reasons == ["Good opportunity score", "Defined scope and bounty"]
        
        # Analysis result
        assert restored.analysis_result is not None
        assert restored.analysis_result.program_id == "prog-full"
        assert restored.analysis_result.confidence == 0.8
        
        # Research tasks
        assert len(restored.research_tasks) == 1
        assert restored.research_tasks[0].task_id == "task-test-123"
        assert restored.research_tasks[0].category == ResearchTaskCategory.OBSERVATION_VALIDATION
        
        # Intelligence artifacts
        assert len(restored.hypotheses) == 1
        assert restored.hypotheses[0].hypothesis_id == "hyp-test-123"
        assert restored.hypotheses[0].category.value == "information_disclosure"
        
        assert len(restored.evidence_insights) == 1
        assert restored.evidence_insights[0].program_id == "prog-full"
        assert restored.evidence_insights[0].confidence == 0.9
        
        assert len(restored.reasoning_insights) == 1
        assert restored.reasoning_insights[0].insight_id == "ri-test-123"
        assert restored.reasoning_insights[0].reasoning_type == ReasoningType.INFORMATION_DISCLOSURE
        
        assert len(restored.strategies) == 1
        assert restored.strategies[0].strategy_id == "strat-test-123"
        assert restored.strategies[0].priority == PriorityLevel.HIGH
        
        # Approval/authorization
        assert restored.task_decision is not None
        assert restored.task_decision.task_id == "task-test-123"
        assert restored.task_decision.decision == DecisionType.APPROVED
        
        assert restored.bounded_research_plan is not None
        assert restored.bounded_research_plan.task_id == "task-test-123"
        assert restored.bounded_research_plan.authorization_decision == AuthorizationDecision.AUTHORIZED
        
        # Execution
        assert restored.controlled_research_request is not None
        assert restored.controlled_research_request.request_id == "req-test-123"
        assert restored.controlled_research_request.operation_category == ControlledOperationCategory.LOCAL_VALIDATION
        
        assert restored.evidence_result is not None
        assert restored.evidence_result.result_id == "res-test-123"
        assert restored.evidence_result.status == EvidenceResultStatus.COMPLETED
        
        assert restored.evidence_insight is not None
        assert restored.evidence_insight.program_id == "prog-full"
        
        # Lists
        assert restored.execution_history == ["created", "planned", "approved", "authorized", "executed", "insight_generated"]
        assert restored.processed_evidence_insight_ids == ["insight-1", "insight-2"]

    def test_json_round_trip(self):
        """Test JSON serialization round-trip."""
        program = make_basic_program("prog-json")
        workflow = ResearchWorkflow(
            workflow_id="wf-json-123",
            program_id="prog-json",
            state=WorkflowState.PLANNED,
            program=program,
            research_tasks=[make_research_task("prog-json")],
            execution_history=["created", "planned"],
        )
        
        # Serialize to JSON
        json_str = workflow.to_json()
        
        # Deserialize from JSON
        restored = ResearchWorkflow.from_json(json_str)
        
        assert restored.workflow_id == "wf-json-123"
        assert restored.state == WorkflowState.PLANNED
        assert len(restored.research_tasks) == 1
        assert restored.execution_history == ["created", "planned"]

    def test_program_id_validation(self):
        """Test that program_id mismatch is detected."""
        program = make_basic_program("prog-a")
        workflow = ResearchWorkflow(
            workflow_id="wf-prog-mismatch",
            program_id="prog-b",  # Different from program.program_id
            state=WorkflowState.CREATED,
            program=program,
        )
        
        data = workflow.to_dict()
        
        # Should fail on deserialization due to program_id mismatch
        with pytest.raises(ValueError, match="program_id mismatch"):
            ResearchWorkflow.from_dict(data)

    def test_missing_required_fields_fail_closed(self):
        """Test that missing required fields fail closed."""
        # Missing workflow_id
        with pytest.raises(ValueError, match="workflow_id"):
            ResearchWorkflow.from_dict({"program_id": "prog-1", "state": "created"})
        
        # Missing program_id
        with pytest.raises(ValueError, match="program_id"):
            ResearchWorkflow.from_dict({"workflow_id": "wf-1", "state": "created"})
        
        # Missing state
        with pytest.raises(ValueError, match="state"):
            ResearchWorkflow.from_dict({"workflow_id": "wf-1", "program_id": "prog-1"})
        
        # Invalid state
        with pytest.raises(ValueError, match="Invalid workflow state"):
            ResearchWorkflow.from_dict({"workflow_id": "wf-1", "program_id": "prog-1", "state": "invalid_state"})

    def test_invalid_nested_objects_fail_closed(self):
        """Test that invalid nested objects fail closed."""
        base_data = {
            "workflow_id": "wf-test",
            "program_id": "prog-1",
            "state": "created",
        }
        
        # Invalid program
        base_data["program"] = {"program_id": "prog-1"}  # Missing required fields
        with pytest.raises(ValueError, match="Failed to reconstruct program"):
            ResearchWorkflow.from_dict(base_data)
        
        # Invalid recommendation
        base_data["program"] = None
        base_data["recommendation"] = {"program_id": "prog-1"}  # Missing required fields
        with pytest.raises(ValueError, match="Failed to reconstruct recommendation"):
            ResearchWorkflow.from_dict(base_data)
        
        # Invalid analysis_result
        base_data["recommendation"] = None
        base_data["analysis_result"] = {"program_id": "prog-1"}  # Missing required fields
        with pytest.raises(ValueError, match="Failed to reconstruct analysis_result"):
            ResearchWorkflow.from_dict(base_data)

    def test_empty_lists_default_to_empty(self):
        """Test that missing optional lists default to empty."""
        data = {
            "workflow_id": "wf-test",
            "program_id": "prog-1",
            "state": "created",
            # No optional lists provided
        }
        restored = ResearchWorkflow.from_dict(data)
        
        assert restored.research_tasks == []
        assert restored.hypotheses == []
        assert restored.evidence_insights == []
        assert restored.reasoning_insights == []
        assert restored.strategies == []
        assert restored.execution_history == []
        assert restored.processed_evidence_insight_ids == []


class TestWorkflowRepository:
    """Test WorkflowRepository CRUD operations."""

    def setup_method(self):
        """Create a temporary directory for each test."""
        self.temp_dir = tempfile.mkdtemp()
        self.repo = WorkflowRepository(self.temp_dir)

    def teardown_method(self):
        """Clean up temporary directory."""
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def create_test_workflow(self, workflow_id: str = "wf-test", program_id: str = "prog-1") -> ResearchWorkflow:
        """Create a test workflow with minimal data."""
        program = make_basic_program(program_id)
        return ResearchWorkflow(
            workflow_id=workflow_id,
            program_id=program_id,
            state=WorkflowState.CREATED,
            program=program,
            execution_history=["created"],
        )

    def test_create_and_get(self):
        """Test creating and retrieving a workflow."""
        workflow = self.create_test_workflow("wf-1", "prog-1")
        
        # Create
        created = self.repo.create(workflow)
        assert created.workflow_id == "wf-1"
        
        # Get
        retrieved = self.repo.get("wf-1")
        assert retrieved is not None
        assert retrieved.workflow_id == "wf-1"
        assert retrieved.program_id == "prog-1"
        assert retrieved.state == WorkflowState.CREATED

    def test_duplicate_create_fails(self):
        """Test that creating duplicate workflow_id fails."""
        workflow = self.create_test_workflow("wf-dup", "prog-1")
        self.repo.create(workflow)
        
        # Second create should fail
        with pytest.raises(DuplicateWorkflowError, match="already exists"):
            self.repo.create(workflow)

    def test_get_nonexistent_returns_none(self):
        """Test that getting non-existent workflow returns None."""
        result = self.repo.get("nonexistent")
        assert result is None

    def test_update(self):
        """Test updating an existing workflow."""
        workflow = self.create_test_workflow("wf-update", "prog-1")
        self.repo.create(workflow)
        
        # Modify workflow (create new instance with updated state)
        updated_workflow = ResearchWorkflow(
            workflow_id="wf-update",
            program_id="prog-1",
            state=WorkflowState.PLANNED,
            program=workflow.program,
            execution_history=["created", "planned"],
        )
        
        # Update
        updated = self.repo.update(updated_workflow)
        assert updated.state == WorkflowState.PLANNED
        assert updated.execution_history == ["created", "planned"]
        
        # Verify persisted
        retrieved = self.repo.get("wf-update")
        assert retrieved.state == WorkflowState.PLANNED

    def test_update_nonexistent_fails(self):
        """Test that updating non-existent workflow fails."""
        workflow = self.create_test_workflow("wf-nonexistent", "prog-1")
        
        with pytest.raises(WorkflowNotFoundError, match="not found"):
            self.repo.update(workflow)

    def test_list(self):
        """Test listing all workflows."""
        # Empty list initially
        assert self.repo.list() == []
        
        # Add workflows
        self.repo.create(self.create_test_workflow("wf-a", "prog-1"))
        self.repo.create(self.create_test_workflow("wf-b", "prog-2"))
        self.repo.create(self.create_test_workflow("wf-c", "prog-1"))
        
        workflows = self.repo.list()
        assert len(workflows) == 3
        
        # Should be sorted by workflow_id
        ids = [w.workflow_id for w in workflows]
        assert ids == ["wf-a", "wf-b", "wf-c"]

    def test_find(self):
        """Test finding workflows by predicate."""
        self.repo.create(self.create_test_workflow("wf-1", "prog-1"))
        self.repo.create(self.create_test_workflow("wf-2", "prog-2"))
        self.repo.create(self.create_test_workflow("wf-3", "prog-1"))
        
        # Find by program_id
        prog1_workflows = self.repo.find(lambda w: w.program_id == "prog-1")
        assert len(prog1_workflows) == 2
        assert all(w.program_id == "prog-1" for w in prog1_workflows)
        
        # Find by state
        created_workflows = self.repo.find(lambda w: w.state == WorkflowState.CREATED)
        assert len(created_workflows) == 3

    def test_cross_workflow_isolation(self):
        """Test that workflows from different programs are isolated."""
        self.repo.create(self.create_test_workflow("wf-1", "prog-a"))
        self.repo.create(self.create_test_workflow("wf-2", "prog-b"))
        
        # Each workflow should only be retrievable by its own ID
        wf1 = self.repo.get("wf-1")
        wf2 = self.repo.get("wf-2")
        
        assert wf1.program_id == "prog-a"
        assert wf2.program_id == "prog-b"
        
        # They should not interfere with each other
        assert self.repo.get("wf-1").program_id != self.repo.get("wf-2").program_id


class TestWorkflowOrchestratorPersistence:
    """Test WorkflowOrchestrator persistence integration."""

    def test_persist_load_list_in_memory(self):
        """Test in-memory persist/load/list operations."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program("prog-1")
        
        # Create workflow
        workflow = orchestrator.create_workflow(program)
        
        # List should include it
        workflows = orchestrator.list_workflows()
        assert len(workflows) == 1
        assert workflows[0].workflow_id == workflow.workflow_id
        
        # Load by ID
        loaded = orchestrator.load_workflow(workflow.workflow_id)
        assert loaded is not None
        assert loaded.workflow_id == workflow.workflow_id
        
        # Persist (update tracking)
        workflow2 = ResearchWorkflow(
            workflow_id=workflow.workflow_id,
            program_id=workflow.program_id,
            state=WorkflowState.PLANNED,
            program=workflow.program,
            execution_history=["created", "planned"],
        )
        orchestrator.persist_workflow(workflow2)
        
        # Load should return updated version
        loaded2 = orchestrator.load_workflow(workflow.workflow_id)
        assert loaded2.state == WorkflowState.PLANNED
        assert loaded2.execution_history == ["created", "planned"]

    def test_load_workflow_from_dict(self):
        """Test loading workflow from dict into orchestrator."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program("prog-dict")
        
        # Create and serialize
        workflow = orchestrator.create_workflow(program)
        data = workflow.to_dict()
        
        # Create new orchestrator and load from dict
        new_orchestrator = WorkflowOrchestrator()
        loaded = new_orchestrator.load_workflow_from_dict(data)
        
        assert loaded.workflow_id == workflow.workflow_id
        assert loaded.program_id == workflow.program_id
        assert loaded.state == workflow.state
        assert loaded.program is not None
        assert loaded.program.program_id == "prog-dict"

    def test_load_workflow_from_json(self):
        """Test loading workflow from JSON into orchestrator."""
        orchestrator = WorkflowOrchestrator()
        program = make_basic_program("prog-json")
        workflow = orchestrator.create_workflow(program)
        
        json_str = workflow.to_json()
        
        # Load into new orchestrator
        new_orchestrator = WorkflowOrchestrator()
        loaded = new_orchestrator.load_workflow_from_json(json_str)
        
        assert loaded.workflow_id == workflow.workflow_id
        assert loaded.program_id == "prog-json"
        assert loaded.state == WorkflowState.CREATED

    def test_loaded_workflow_continues_through_legitimate_transitions(self):
        """Test that loaded workflow can continue through legitimate transitions."""
        # Create workflow and advance to AWAITING_APPROVAL
        orchestrator1 = WorkflowOrchestrator()
        program = make_basic_program("prog-resume")
        workflow = orchestrator1.create_workflow(program)
        workflow = orchestrator1.plan_research_tasks(workflow)
        workflow = orchestrator1.await_human_approval(workflow)
        
        assert workflow.state == WorkflowState.AWAITING_APPROVAL
        assert len(workflow.research_tasks) > 0
        
        # Serialize
        data = workflow.to_dict()
        
        # Load into new orchestrator
        orchestrator2 = WorkflowOrchestrator()
        loaded = orchestrator2.load_workflow_from_dict(data)
        
        assert loaded.state == WorkflowState.AWAITING_APPROVAL
        assert len(loaded.research_tasks) > 0
        
        # Continue through legitimate transition: human approval
        task_id = loaded.research_tasks[0].task_id
        approved = orchestrator2.record_human_decision(
            loaded,
            task_id=task_id,
            decision=DecisionType.APPROVED,
            reviewer="test-reviewer",
            rationale="Approved for testing"
        )
        
        assert approved.state == WorkflowState.APPROVED
        
        # Continue: authorization
        authorized = orchestrator2.authorize_task(approved)
        assert authorized.state in [WorkflowState.EXECUTING, WorkflowState.BLOCKED]

    def test_no_auto_approval_after_reload(self):
        """Test that loading a workflow does not auto-approve it."""
        orchestrator1 = WorkflowOrchestrator()
        program = make_basic_program("prog-no-auto")
        workflow = orchestrator1.create_workflow(
            program,
            provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-v512")
        )
        workflow = orchestrator1.plan_research_tasks(workflow)
        workflow = orchestrator1.await_human_approval(workflow)
        
        data = workflow.to_dict()
        
        orchestrator2 = WorkflowOrchestrator()
        loaded = orchestrator2.load_workflow_from_dict(data)
        
        # State should still be AWAITING_APPROVAL
        assert loaded.state == WorkflowState.AWAITING_APPROVAL
        
        # No task_decision should exist
        assert loaded.task_decision is None

    def test_no_auto_authorization_after_reload(self):
        """Test that loading a workflow does not auto-authorize it."""
        orchestrator1 = WorkflowOrchestrator()
        program = make_basic_program("prog-no-auto-auth")
        workflow = orchestrator1.create_workflow(
            program,
            provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-v512")
        )
        workflow = orchestrator1.plan_research_tasks(workflow)
        workflow = orchestrator1.await_human_approval(workflow)
        workflow = orchestrator1.record_human_decision(
            workflow,
            task_id=workflow.research_tasks[0].task_id,
            decision=DecisionType.APPROVED,
            reviewer="reviewer",
            rationale="Approved"
        )
        
        assert workflow.state == WorkflowState.APPROVED
        assert workflow.task_decision is not None
        assert workflow.bounded_research_plan is None  # Not authorized yet
        
        data = workflow.to_dict()
        
        orchestrator2 = WorkflowOrchestrator()
        loaded = orchestrator2.load_workflow_from_dict(data)
        
        # State should still be APPROVED (not EXECUTING)
        assert loaded.state == WorkflowState.APPROVED
        assert loaded.bounded_research_plan is None
        assert loaded.controlled_research_request is None

    def test_no_auto_execution_after_reload(self):
        """Test that loading a workflow does not auto-execute it."""
        orchestrator1 = WorkflowOrchestrator()
        program = make_basic_program("prog-no-auto-exec")
        workflow = orchestrator1.create_workflow(
            program,
            provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-v512")
        )
        workflow = orchestrator1.plan_research_tasks(workflow)
        workflow = orchestrator1.await_human_approval(workflow)
        workflow = orchestrator1.record_human_decision(
            workflow,
            task_id=workflow.research_tasks[0].task_id,
            decision=DecisionType.APPROVED,
            reviewer="reviewer",
            rationale="Approved"
        )
        workflow = orchestrator1.authorize_task(workflow)
        
        # May be EXECUTING or BLOCKED depending on authorization
        assert workflow.state in [WorkflowState.EXECUTING, WorkflowState.BLOCKED]
        
        data = workflow.to_dict()
        
        orchestrator2 = WorkflowOrchestrator()
        loaded = orchestrator2.load_workflow_from_dict(data)
        
        # State should be preserved, not advanced
        assert loaded.state == workflow.state
        assert loaded.evidence_result is None  # Not executed yet
        assert loaded.evidence_insight is None


class TestPersistenceAcrossNewOrchestrator:
    """Test that workflows can be persisted and loaded by a completely new orchestrator instance."""

    def test_full_pipeline_persist_resume(self):
        """Test complete pipeline: create -> plan -> approve -> persist -> load -> authorize -> execute."""
        # Phase 1: Create workflow and advance to APPROVED
        orchestrator1 = WorkflowOrchestrator()
        program = make_basic_program("prog-full-pipe")
        
        workflow = orchestrator1.create_workflow(
            program, 
            generate_recommendation=True, 
            run_analysis=True,
            provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-v512")
        )
        workflow = orchestrator1.plan_research_tasks(workflow)
        workflow = orchestrator1.await_human_approval(workflow)
        workflow = orchestrator1.record_human_decision(
            workflow,
            task_id=workflow.research_tasks[0].task_id,
            decision=DecisionType.APPROVED,
            reviewer="human-reviewer",
            rationale="Approved for research"
        )
        
        assert workflow.state == WorkflowState.APPROVED
        assert workflow.task_decision is not None
        assert workflow.task_decision.decision == DecisionType.APPROVED
        
        # Persist to dict (simulating disk persistence)
        persisted_data = workflow.to_dict()
        
        # Phase 2: Load in completely new orchestrator and continue
        orchestrator2 = WorkflowOrchestrator()
        loaded = orchestrator2.load_workflow_from_dict(persisted_data)
        
        # Verify all state preserved
        assert loaded.workflow_id == workflow.workflow_id
        assert loaded.program_id == "prog-full-pipe"
        assert loaded.state == WorkflowState.APPROVED
        assert loaded.program is not None
        assert loaded.recommendation is not None
        assert loaded.analysis_result is not None
        assert loaded.research_tasks == workflow.research_tasks
        assert loaded.task_decision is not None
        assert loaded.task_decision.decision == DecisionType.APPROVED
        
        # Continue: authorize
        authorized = orchestrator2.authorize_task(loaded)
        assert authorized.state in [WorkflowState.EXECUTING, WorkflowState.BLOCKED]
        
        if authorized.state == WorkflowState.EXECUTING:
            # Continue: execute
            executed = orchestrator2.execute_controlled_research(authorized)
            assert executed.state == WorkflowState.EVIDENCE_COLLECTED
            assert executed.evidence_result is not None
            
            # Continue: generate insight
            completed = orchestrator2.generate_evidence_insight(executed)
            assert completed.state == WorkflowState.COMPLETED
            assert completed.evidence_insight is not None

    def test_replan_after_persist_load(self):
        """Test V5.10 replan_from_evidence works after persist/load."""
        orchestrator1 = WorkflowOrchestrator()
        program = make_basic_program("prog-replan")
        
        # Run to COMPLETED
        workflow = orchestrator1.create_workflow(
            program,
            provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-v512")
        )
        workflow = orchestrator1.plan_research_tasks(workflow)
        workflow = orchestrator1.await_human_approval(workflow)
        workflow = orchestrator1.record_human_decision(
            workflow,
            task_id=workflow.research_tasks[0].task_id,
            decision=DecisionType.APPROVED,
            reviewer="reviewer",
            rationale="Approved"
        )
        workflow = orchestrator1.authorize_task(workflow)
        if workflow.state == WorkflowState.EXECUTING:
            workflow = orchestrator1.execute_controlled_research(workflow)
            workflow = orchestrator1.generate_evidence_insight(workflow)
        
        assert workflow.state == WorkflowState.COMPLETED
        assert len(workflow.evidence_insights) > 0
        
        # Persist
        data = workflow.to_dict()
        
        # Load in new orchestrator
        orchestrator2 = WorkflowOrchestrator()
        loaded = orchestrator2.load_workflow_from_dict(data)
        
        assert loaded.state == WorkflowState.COMPLETED
        assert len(loaded.evidence_insights) > 0
        assert loaded.processed_evidence_insight_ids == []
        
        # Replan should work
        replanned = orchestrator2.replan_from_evidence(loaded)
        
        assert replanned.state == WorkflowState.ANALYZED
        assert len(replanned.processed_evidence_insight_ids) > 0


class TestMalformedDataFailClosed:
    """Test that malformed persistence data fails closed."""

    def test_malformed_json_fails(self):
        """Test that invalid JSON fails closed."""
        with pytest.raises(ValueError, match="Invalid JSON"):
            ResearchWorkflow.from_json("not valid json")

    def test_corrupted_nested_object_fails(self):
        """Test that corrupted nested object fails closed."""
        data = {
            "workflow_id": "wf-test",
            "program_id": "prog-1",
            "state": "created",
            "program": {"program_id": "prog-1"},  # Missing required fields
        }
        with pytest.raises(ValueError, match="Failed to reconstruct program"):
            ResearchWorkflow.from_dict(data)

    def test_invalid_enum_values_fail(self):
        """Test that invalid enum values fail closed."""
        data = {
            "workflow_id": "wf-test",
            "program_id": "prog-1",
            "state": "not_a_valid_state",
        }
        with pytest.raises(ValueError, match="Invalid workflow state"):
            ResearchWorkflow.from_dict(data)

    def test_wrong_type_for_field_fails(self):
        """Test that wrong type for field fails closed."""
        data = {
            "workflow_id": "wf-test",
            "program_id": 123,  # Should be string
            "state": "created",
        }
        with pytest.raises(ValueError, match="Missing or invalid program_id"):
            ResearchWorkflow.from_dict(data)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])