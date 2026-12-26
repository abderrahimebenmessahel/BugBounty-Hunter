"""Phase 11 Step 1B Tests: CLI commands for per-test-case approval/rejection.

Tests for the production `workflow approve-test-case` and `workflow reject-test-case` CLI commands.
All tests use mocked/fixture-based setup - no live network calls.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import List

import pytest

from models.program import Program, Platform, ProgramStatus, RewardInfo
from models.scope import Scope, ScopeAsset, AssetType, ScopeRestriction
from agent.workflow_orchestration import WorkflowOrchestrator, WorkflowState
from state.workflow_repository import WorkflowRepository
from agent.approval_gate import DecisionType
from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus, ControlledOperationCategory
from agent.vulnerability_intelligence import VulnerabilityCategory
from agent.vulnerability_hypothesis import VulnerabilityHypothesis
from agent.research_planning import ResearchTask, ResearchTaskCategory, ResearchTaskPriority
from ingestion.transport import PROVENANCE_TOKEN_FACTORY


# =============================================================================
# Test Fixtures and Helpers
# =============================================================================

def _make_test_case(
    test_case_id: str,
    program_id: str,
    hypothesis_id: str,
    task_id: str = None,
    validation_status: TestCaseValidationStatus = TestCaseValidationStatus.VALID,
    operation_category: ControlledOperationCategory = ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
) -> SecurityTestCase:
    """Helper to create a SecurityTestCase with correct fields."""
    return SecurityTestCase(
        test_case_id=test_case_id,
        program_id=program_id,
        hypothesis_id=hypothesis_id,
        operation_category=operation_category,
        test_objective=f"Test objective for {test_case_id}",
        test_parameters={"target_url": "https://example.com/search"},
        validation_status=validation_status,
        validation_rationale=f"Validation for {test_case_id}",
        task_id=task_id,
    )


@pytest.fixture
def temp_dirs():
    """Create temporary directories for programs and workflows."""
    with tempfile.TemporaryDirectory() as tmpdir:
        programs_dir = Path(tmpdir) / "programs"
        workflows_dir = Path(tmpdir) / "workflows"
        logs_dir = Path(tmpdir) / "logs"
        reports_dir = Path(tmpdir) / "reports"
        programs_dir.mkdir(parents=True)
        workflows_dir.mkdir(parents=True)
        logs_dir.mkdir(parents=True)
        reports_dir.mkdir(parents=True)
        yield {
            "programs_dir": programs_dir,
            "workflows_dir": workflows_dir,
            "logs_dir": logs_dir,
            "reports_dir": reports_dir,
            "tmpdir": Path(tmpdir),
        }


@pytest.fixture
def sample_program():
    """Create a sample program for testing."""
    return Program(
        program_id="test-program-123",
        name="Test Program",
        platform=Platform.BUGCROWD,
        status=ProgramStatus.ACTIVE,
        url="https://bugcrowd.com/test-program",
        scope=Scope(
            program_id="test-program-123",
            in_scope=[ScopeAsset(value="example.com", asset_type=AssetType.DOMAIN, description="Main")],
            out_of_scope=[ScopeAsset(value="blog.example.com", asset_type=AssetType.DOMAIN, description="Blog")],
            restrictions=[ScopeRestriction.NO_DDOS],
        ),
        reward=RewardInfo(min_reward=100, max_reward=5000, currency="USD", has_bounty=True),
        restrictions=["no_ddos", "rate_limited"],
    )


@pytest.fixture
def workflow_with_ai_test_cases(sample_program, temp_dirs):
    """Create and persist a workflow in EXECUTING state with AI-generated test cases."""
    from agent.workflow_orchestration import WorkflowOrchestrator
    from ingestion.transport import PROVENANCE_TOKEN_FACTORY
    orchestrator = WorkflowOrchestrator()
    
    # Create workflow and advance to EXECUTING state
    workflow = orchestrator.create_workflow(
        sample_program, 
        generate_recommendation=True, 
        run_analysis=True,
        provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-cli-approval")
    )
    workflow = orchestrator.plan_research_tasks(workflow)
    workflow = orchestrator.await_human_approval(workflow)
    
    # Approve the task to reach APPROVED state
    task_id = workflow.research_tasks[0].task_id
    workflow = orchestrator.record_human_decision(
        workflow, task_id=task_id, decision=DecisionType.APPROVED,
        reviewer="alice", rationale="In scope"
    )
    # Authorize to get bounded plan and controlled request
    workflow = orchestrator.authorize_task(workflow)
    # Execute to get evidence results and reach EVIDENCE_COLLECTED
    workflow = orchestrator.execute_controlled_research(workflow)
    
    # Now we're in EVIDENCE_COLLECTED state - generate AI test cases
    workflow = orchestrator.generate_security_test_cases(workflow)
    
    # Ensure we have at least one AI-generated test case
    ai_test_cases = [tc for tc in workflow.security_test_cases if tc.task_id is None]
    if not ai_test_cases:
        # Get a hypothesis_id from the workflow
        hypothesis_id = workflow.hypotheses[0].hypothesis_id if workflow.hypotheses else "test-hypothesis"
        # Manually add an AI-generated test case for testing
        ai_test_case = SecurityTestCase(
            test_case_id="ai-tc-001",
            program_id=sample_program.program_id,
            hypothesis_id=hypothesis_id,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_objective="Test for XSS reflection in search parameter",
            test_parameters={
                "target_url": "https://example.com/search",
                "method": "GET",
                "parameters": {"q": "<script>alert(1)</script>"},
            },
            validation_status=TestCaseValidationStatus.VALID,
            validation_rationale="Valid AI-generated test case",
            task_id=None,  # AI-generated = no parent task
        )
        workflow = orchestrator._with_workflow_updates(
            workflow,
            security_test_cases=workflow.security_test_cases + [ai_test_case],
        )
    
    # Manually advance to EXECUTING state (where test case approval is valid)
    workflow = orchestrator._with_workflow_updates(
        workflow,
        state=WorkflowState.EXECUTING,
        execution_history=workflow.execution_history + ["ai_test_cases_generated"],
    )
    
    # Persist the workflow
    repo = WorkflowRepository(temp_dirs["workflows_dir"])
    repo.create(workflow)
    
    return workflow


def run_cli(args: List[str], test_data_dir: Path, env: dict = None) -> subprocess.CompletedProcess:
    """Run the CLI with the given arguments and test data directory."""
    if env is None:
        env = os.environ.copy()

    project_root = Path(__file__).resolve().parent.parent
    settings_path = test_data_dir / "test-settings.json"

    # Write test settings with temp data dir
    test_settings = {
        "project_name": "BugBounty-Hunter",
        "version": "5.13.0",
        "data_dir": str(test_data_dir),
        "log_dir": str(test_data_dir / "logs"),
        "report_dir": str(test_data_dir / "reports"),
        "log_level": "INFO",
        "providers": [
            {
                "name": "test",
                "model": "test-model",
                "api_key_env": "TEST_KEY",
                "enabled": True,
                "priority": 0,
                "timeout_seconds": 30
            }
        ],
        "default_provider": "test",
        "bugcrowd": {
            "base_url": "https://api.bugcrowd.com/programs",
            "auth_token_env": "BUGCROWD_AUTH_TOKEN",
            "timeout": 30,
            "per_page": 100,
            "max_pages": None,
            "max_retries": 3
        },
        "extra": {}
    }
    settings_path.write_text(json.dumps(test_settings, indent=2))
    env = dict(env)
    env["BBH_CONFIG_PATH"] = str(settings_path)
    return subprocess.run(
        ["python", "-m", "bugbounty"] + args,
        cwd=project_root,
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )


# =============================================================================
# Tests: approve-test-case command
# =============================================================================

def test_cli_workflow_approve_test_case_valid(workflow_with_ai_test_cases, temp_dirs):
    """Test approve-test-case command succeeds for AI-generated test case."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    test_case_id = ai_test_case.test_case_id

    result = run_cli([
        "workflow", "approve-test-case", workflow.workflow_id, test_case_id,
        "--reviewer", "alice",
        "--rationale", "Valid AI-generated test case for XSS testing"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 0
    assert "APPROVED" in result.stdout
    assert workflow.workflow_id in result.stdout
    assert "alice" in result.stdout
    assert "Valid AI-generated" in result.stdout


def test_cli_workflow_approve_test_case_valid_json(workflow_with_ai_test_cases, temp_dirs):
    """Test approve-test-case command with --json output."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    test_case_id = ai_test_case.test_case_id

    result = run_cli([
        "workflow", "approve-test-case", workflow.workflow_id, test_case_id,
        "--reviewer", "alice",
        "--rationale", "Valid AI-generated test case",
        "--json"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert data["workflow_id"] == workflow.workflow_id
    assert data["test_case_id"] == test_case_id
    assert data["decision"] == "approved"
    assert data["reviewer"] == "alice"
    assert data["rationale"] == "Valid AI-generated test case"
    assert data["new_state"] == workflow.state.value  # State unchanged
    assert data["test_case_decision"] is not None
    assert data["test_case_decision"]["decision"] == "approved"
    assert data["test_case_decision"]["reviewer"] == "alice"
    assert data["test_case_decision"]["task_id"] == test_case_id  # task_id field holds test_case_id


def test_cli_workflow_approve_test_case_missing_workflow(temp_dirs):
    """Test approve-test-case with missing workflow ID returns error."""
    result = run_cli([
        "workflow", "approve-test-case", "nonexistent-workflow", "tc-123",
        "--reviewer", "alice",
        "--rationale", "test"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 1
    assert "Workflow not found" in result.stderr


def test_cli_workflow_approve_test_case_missing_test_case(workflow_with_ai_test_cases, temp_dirs):
    """Test approve-test-case with missing test_case_id returns error."""
    workflow = workflow_with_ai_test_cases
    result = run_cli([
        "workflow", "approve-test-case", workflow.workflow_id, "nonexistent-test-case",
        "--reviewer", "alice",
        "--rationale", "test"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 1
    assert "not found" in result.stderr


def test_cli_workflow_approve_test_case_missing_reviewer(workflow_with_ai_test_cases, temp_dirs):
    """Test approve-test-case without --reviewer fails."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    test_case_id = ai_test_case.test_case_id

    result = run_cli([
        "workflow", "approve-test-case", workflow.workflow_id, test_case_id,
        "--rationale", "test"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 2
    assert "--reviewer" in result.stderr and "required" in result.stderr


def test_cli_workflow_approve_test_case_missing_rationale(workflow_with_ai_test_cases, temp_dirs):
    """Test approve-test-case without --rationale fails."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    test_case_id = ai_test_case.test_case_id

    result = run_cli([
        "workflow", "approve-test-case", workflow.workflow_id, test_case_id,
        "--reviewer", "alice"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 2
    assert "--rationale" in result.stderr and "required" in result.stderr


def test_cli_workflow_approve_test_case_cross_program(temp_dirs):
    """Test approve-test-case validates cross-program isolation."""
    # Create two programs
    program1 = Program(
        program_id="program-1",
        name="Program 1",
        platform=Platform.BUGCROWD,
        status=ProgramStatus.ACTIVE,
        url="https://bugcrowd.com/program-1",
        scope=Scope(
            program_id="program-1",
            in_scope=[ScopeAsset(value="example1.com", asset_type=AssetType.DOMAIN, description="Main")],
        ),
        reward=RewardInfo(min_reward=100, max_reward=5000, currency="USD", has_bounty=True),
    )
    program2 = Program(
        program_id="program-2",
        name="Program 2",
        platform=Platform.BUGCROWD,
        status=ProgramStatus.ACTIVE,
        url="https://bugcrowd.com/program-2",
        scope=Scope(
            program_id="program-2",
            in_scope=[ScopeAsset(value="example2.com", asset_type=AssetType.DOMAIN, description="Main")],
        ),
        reward=RewardInfo(min_reward=100, max_reward=5000, currency="USD", has_bounty=True),
    )

    orchestrator = WorkflowOrchestrator()
    wf1 = orchestrator.create_workflow(
        program1, 
        generate_recommendation=True, 
        run_analysis=True,
        provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-cross-program-1")
    )
    wf1 = orchestrator.plan_research_tasks(wf1)
    wf1 = orchestrator.await_human_approval(wf1)
    wf1 = orchestrator.record_human_decision(
        wf1, task_id=wf1.research_tasks[0].task_id, decision=DecisionType.APPROVED,
        reviewer="alice", rationale="In scope"
    )
    wf1 = orchestrator.authorize_task(wf1)
    wf1 = orchestrator.execute_controlled_research(wf1)
    # Skip assess_vulnerabilities and generate_evidence_insight - manually add AI test cases
    hypothesis_id_1 = wf1.hypotheses[0].hypothesis_id if wf1.hypotheses else "test-hypothesis-1"
    ai_test_case_1 = _make_test_case(
        test_case_id="ai-tc-001",
        program_id=program1.program_id,
        hypothesis_id=hypothesis_id_1,
    )
    wf1 = orchestrator._with_workflow_updates(
        wf1,
        state=WorkflowState.EXECUTING,
        security_test_cases=[ai_test_case_1],
        execution_history=wf1.execution_history + ["ai_test_cases_generated"],
    )

    wf2 = orchestrator.create_workflow(
        program2, 
        generate_recommendation=True, 
        run_analysis=True,
        provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-cross-program-2")
    )
    wf2 = orchestrator.plan_research_tasks(wf2)
    wf2 = orchestrator.await_human_approval(wf2)
    wf2 = orchestrator.record_human_decision(
        wf2, task_id=wf2.research_tasks[0].task_id, decision=DecisionType.APPROVED,
        reviewer="alice", rationale="In scope"
    )
    wf2 = orchestrator.authorize_task(wf2)
    wf2 = orchestrator.execute_controlled_research(wf2)
    hypothesis_id_2 = wf2.hypotheses[0].hypothesis_id if wf2.hypotheses else "test-hypothesis-2"
    ai_test_case_2 = _make_test_case(
        test_case_id="ai-tc-002",
        program_id=program2.program_id,
        hypothesis_id=hypothesis_id_2,
    )
    wf2 = orchestrator._with_workflow_updates(
        wf2,
        state=WorkflowState.EXECUTING,
        security_test_cases=[ai_test_case_2],
        execution_history=wf2.execution_history + ["ai_test_cases_generated"],
    )

    repo = WorkflowRepository(temp_dirs["workflows_dir"])
    repo.create(wf1)
    repo.create(wf2)

    # Try to approve a test case that doesn't exist in workflow 1 (should fail - not found)
    result = run_cli([
        "workflow", "approve-test-case", wf1.workflow_id, "nonexistent-from-other-program",
        "--reviewer", "alice",
        "--rationale", "Cross-program attempt"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 1
    assert "not found" in result.stderr


def test_cli_workflow_approve_test_case_v61_test_case_blocked(workflow_with_ai_test_cases, temp_dirs):
    """Test approve-test-case rejects V6.1 test cases (task_id != None)."""
    workflow = workflow_with_ai_test_cases
    
    from agent.workflow_orchestration import WorkflowOrchestrator
    orchestrator = WorkflowOrchestrator()
    
    # Add a V6.1 test case (with task_id set)
    hypothesis_id = workflow.hypotheses[0].hypothesis_id if workflow.hypotheses else "test-hypothesis"
    v61_test_case = _make_test_case(
        test_case_id="v61-tc-001",
        program_id=workflow.program_id,
        hypothesis_id=hypothesis_id,
        task_id=workflow.research_tasks[0].task_id,  # V6.1 = has task_id
    )
    repo = WorkflowRepository(temp_dirs["workflows_dir"])
    updated_workflow = orchestrator._with_workflow_updates(
        workflow,
        security_test_cases=workflow.security_test_cases + [v61_test_case],
    )
    repo.update(updated_workflow)
    workflow = updated_workflow

    result = run_cli([
        "workflow", "approve-test-case", workflow.workflow_id, v61_test_case.test_case_id,
        "--reviewer", "alice",
        "--rationale", "Attempt to approve V6.1 test case"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 1
    assert "V6.1" in result.stderr or "ResearchTask" in result.stderr


def test_cli_workflow_approve_test_case_non_valid_blocked(workflow_with_ai_test_cases, temp_dirs):
    """Test approve-test-case rejects non-VALID test cases."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    
    # Make the test case invalid by creating a new one with invalid status
    from agent.workflow_orchestration import WorkflowOrchestrator
    orchestrator = WorkflowOrchestrator()
    
    hypothesis_id = workflow.hypotheses[0].hypothesis_id if workflow.hypotheses else "test-hypothesis"
    invalid_test_case = _make_test_case(
        test_case_id="invalid-tc-001",
        program_id=workflow.program_id,
        hypothesis_id=hypothesis_id,
        validation_status=TestCaseValidationStatus.INVALID_MISSING_PARAMETERS,
    )
    updated_workflow = orchestrator._with_workflow_updates(
        workflow,
        security_test_cases=workflow.security_test_cases + [invalid_test_case],
    )
    repo = WorkflowRepository(temp_dirs["workflows_dir"])
    repo.update(updated_workflow)

    result = run_cli([
        "workflow", "approve-test-case", workflow.workflow_id, invalid_test_case.test_case_id,
        "--reviewer", "alice",
        "--rationale", "Attempt to approve invalid test case"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 1
    assert "Cannot approve invalid test case" in result.stderr or "invalid" in result.stderr


def test_cli_workflow_approve_test_case_already_approved(workflow_with_ai_test_cases, temp_dirs):
    """Test approve-test-case fails if already approved (idempotency)."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    test_case_id = ai_test_case.test_case_id

    # First approval
    result1 = run_cli([
        "workflow", "approve-test-case", workflow.workflow_id, test_case_id,
        "--reviewer", "alice",
        "--rationale", "First approval"
    ], temp_dirs["tmpdir"])
    assert result1.returncode == 0

    # Second approval attempt
    result2 = run_cli([
        "workflow", "approve-test-case", workflow.workflow_id, test_case_id,
        "--reviewer", "bob",
        "--rationale", "Second approval"
    ], temp_dirs["tmpdir"])

    assert result2.returncode == 1
    assert "already APPROVED" in result2.stderr


# =============================================================================
# Tests: reject-test-case command
# =============================================================================

def test_cli_workflow_reject_test_case_valid(workflow_with_ai_test_cases, temp_dirs):
    """Test reject-test-case command succeeds for AI-generated test case."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    test_case_id = ai_test_case.test_case_id

    result = run_cli([
        "workflow", "reject-test-case", workflow.workflow_id, test_case_id,
        "--reviewer", "bob",
        "--rationale", "Not a priority for this engagement"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 0
    assert "REJECTED" in result.stdout
    assert workflow.workflow_id in result.stdout
    assert "bob" in result.stdout
    assert "priority" in result.stdout


def test_cli_workflow_reject_test_case_valid_json(workflow_with_ai_test_cases, temp_dirs):
    """Test reject-test-case command with --json output."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    test_case_id = ai_test_case.test_case_id

    result = run_cli([
        "workflow", "reject-test-case", workflow.workflow_id, test_case_id,
        "--reviewer", "bob",
        "--rationale", "Not a priority",
        "--json"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert data["workflow_id"] == workflow.workflow_id
    assert data["test_case_id"] == test_case_id
    assert data["decision"] == "rejected"
    assert data["reviewer"] == "bob"
    assert data["rationale"] == "Not a priority"
    assert data["new_state"] == workflow.state.value  # State unchanged
    assert data["test_case_decision"] is not None
    assert data["test_case_decision"]["decision"] == "rejected"
    assert data["test_case_decision"]["reviewer"] == "bob"
    assert data["test_case_decision"]["task_id"] == test_case_id


def test_cli_workflow_reject_test_case_missing_workflow(temp_dirs):
    """Test reject-test-case with missing workflow ID returns error."""
    result = run_cli([
        "workflow", "reject-test-case", "nonexistent-workflow", "tc-123",
        "--reviewer", "bob",
        "--rationale", "test"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 1
    assert "Workflow not found" in result.stderr


def test_cli_workflow_reject_test_case_missing_test_case(workflow_with_ai_test_cases, temp_dirs):
    """Test reject-test-case with missing test_case_id returns error."""
    workflow = workflow_with_ai_test_cases
    result = run_cli([
        "workflow", "reject-test-case", workflow.workflow_id, "nonexistent-test-case",
        "--reviewer", "bob",
        "--rationale", "test"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 1
    assert "not found" in result.stderr


def test_cli_workflow_reject_test_case_missing_reviewer(workflow_with_ai_test_cases, temp_dirs):
    """Test reject-test-case without --reviewer fails."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    test_case_id = ai_test_case.test_case_id

    result = run_cli([
        "workflow", "reject-test-case", workflow.workflow_id, test_case_id,
        "--rationale", "test"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 2
    assert "--reviewer" in result.stderr and "required" in result.stderr


def test_cli_workflow_reject_test_case_missing_rationale(workflow_with_ai_test_cases, temp_dirs):
    """Test reject-test-case without --rationale fails."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    test_case_id = ai_test_case.test_case_id

    result = run_cli([
        "workflow", "reject-test-case", workflow.workflow_id, test_case_id,
        "--reviewer", "bob"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 2
    assert "--rationale" in result.stderr and "required" in result.stderr


def test_cli_workflow_reject_test_case_v61_test_case_blocked(workflow_with_ai_test_cases, temp_dirs):
    """Test reject-test-case rejects V6.1 test cases (task_id != None)."""
    workflow = workflow_with_ai_test_cases
    
    from agent.workflow_orchestration import WorkflowOrchestrator
    orchestrator = WorkflowOrchestrator()
    
    # Add a V6.1 test case (with task_id set)
    hypothesis_id = workflow.hypotheses[0].hypothesis_id if workflow.hypotheses else "test-hypothesis"
    v61_test_case = _make_test_case(
        test_case_id="v61-tc-002",
        program_id=workflow.program_id,
        hypothesis_id=hypothesis_id,
        task_id=workflow.research_tasks[0].task_id,
    )
    updated_workflow = orchestrator._with_workflow_updates(
        workflow,
        security_test_cases=workflow.security_test_cases + [v61_test_case],
    )
    repo = WorkflowRepository(temp_dirs["workflows_dir"])
    repo.update(updated_workflow)

    result = run_cli([
        "workflow", "reject-test-case", workflow.workflow_id, v61_test_case.test_case_id,
        "--reviewer", "bob",
        "--rationale", "Attempt to reject V6.1 test case"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 1
    assert "V6.1" in result.stderr or "ResearchTask" in result.stderr


def test_cli_workflow_reject_test_case_non_valid_blocked(workflow_with_ai_test_cases, temp_dirs):
    """Test reject-test-case rejects non-VALID test cases."""
    workflow = workflow_with_ai_test_cases
    
    from agent.workflow_orchestration import WorkflowOrchestrator
    orchestrator = WorkflowOrchestrator()
    
    hypothesis_id = workflow.hypotheses[0].hypothesis_id if workflow.hypotheses else "test-hypothesis"
    invalid_test_case = _make_test_case(
        test_case_id="invalid-tc-002",
        program_id=workflow.program_id,
        hypothesis_id=hypothesis_id,
        validation_status=TestCaseValidationStatus.INVALID_MISSING_PARAMETERS,
    )
    updated_workflow = orchestrator._with_workflow_updates(
        workflow,
        security_test_cases=workflow.security_test_cases + [invalid_test_case],
    )
    repo = WorkflowRepository(temp_dirs["workflows_dir"])
    repo.update(updated_workflow)

    result = run_cli([
        "workflow", "reject-test-case", workflow.workflow_id, invalid_test_case.test_case_id,
        "--reviewer", "bob",
        "--rationale", "Attempt to reject invalid test case"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 1
    assert "Cannot reject invalid test case" in result.stderr or "invalid" in result.stderr


def test_cli_workflow_reject_test_case_already_rejected(workflow_with_ai_test_cases, temp_dirs):
    """Test reject-test-case fails if already rejected (idempotency)."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    test_case_id = ai_test_case.test_case_id

    # First rejection
    result1 = run_cli([
        "workflow", "reject-test-case", workflow.workflow_id, test_case_id,
        "--reviewer", "bob",
        "--rationale", "First rejection"
    ], temp_dirs["tmpdir"])
    assert result1.returncode == 0

    # Second rejection attempt
    result2 = run_cli([
        "workflow", "reject-test-case", workflow.workflow_id, test_case_id,
        "--reviewer", "alice",
        "--rationale", "Second rejection"
    ], temp_dirs["tmpdir"])

    assert result2.returncode == 1
    assert "already REJECTED" in result2.stderr


# =============================================================================
# Tests: Cannot flip approved to rejected or vice versa
# =============================================================================

def test_cli_approve_then_reject_blocked(workflow_with_ai_test_cases, temp_dirs):
    """Test approved test case cannot be flipped to rejected."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    test_case_id = ai_test_case.test_case_id

    # Approve first
    result1 = run_cli([
        "workflow", "approve-test-case", workflow.workflow_id, test_case_id,
        "--reviewer", "alice",
        "--rationale", "Approved"
    ], temp_dirs["tmpdir"])
    assert result1.returncode == 0

    # Try to reject (should fail)
    result2 = run_cli([
        "workflow", "reject-test-case", workflow.workflow_id, test_case_id,
        "--reviewer", "bob",
        "--rationale", "Changed mind"
    ], temp_dirs["tmpdir"])

    assert result2.returncode == 1
    assert "already APPROVED" in result2.stderr and "cannot be rejected" in result2.stderr


def test_cli_reject_then_approve_blocked(workflow_with_ai_test_cases, temp_dirs):
    """Test rejected test case cannot be flipped to approved."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    test_case_id = ai_test_case.test_case_id

    # Reject first
    result1 = run_cli([
        "workflow", "reject-test-case", workflow.workflow_id, test_case_id,
        "--reviewer", "bob",
        "--rationale", "Rejected"
    ], temp_dirs["tmpdir"])
    assert result1.returncode == 0

    # Try to approve (should fail)
    result2 = run_cli([
        "workflow", "approve-test-case", workflow.workflow_id, test_case_id,
        "--reviewer", "alice",
        "--rationale", "Changed mind"
    ], temp_dirs["tmpdir"])

    assert result2.returncode == 1
    assert "already REJECTED" in result2.stderr and "cannot be approved" in result2.stderr


# =============================================================================
# Tests: Persistence across process restart
# =============================================================================

def test_cli_approve_test_case_persists_across_restart(workflow_with_ai_test_cases, temp_dirs):
    """Test approval decision survives repository reload (fresh process)."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    test_case_id = ai_test_case.test_case_id

    # Approve via CLI
    result = run_cli([
        "workflow", "approve-test-case", workflow.workflow_id, test_case_id,
        "--reviewer", "alice",
        "--rationale", "In scope"
    ], temp_dirs["tmpdir"])
    assert result.returncode == 0

    # Fresh repository instance (simulating new process)
    fresh_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    loaded_workflow = fresh_repo.get(workflow.workflow_id)

    assert loaded_workflow is not None
    assert loaded_workflow.state == workflow.state  # State unchanged
    assert test_case_id in loaded_workflow.test_case_decisions
    decision = loaded_workflow.test_case_decisions[test_case_id]
    assert decision.decision == DecisionType.APPROVED
    assert decision.reviewer == "alice"
    assert decision.rationale == "In scope"
    assert decision.task_id == test_case_id  # task_id field repurposed as test_case_id


def test_cli_reject_test_case_persists_across_restart(workflow_with_ai_test_cases, temp_dirs):
    """Test rejection decision survives repository reload (fresh process)."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    test_case_id = ai_test_case.test_case_id

    # Reject via CLI
    result = run_cli([
        "workflow", "reject-test-case", workflow.workflow_id, test_case_id,
        "--reviewer", "bob",
        "--rationale", "Out of scope"
    ], temp_dirs["tmpdir"])
    assert result.returncode == 0

    # Fresh repository instance (simulating new process)
    fresh_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    loaded_workflow = fresh_repo.get(workflow.workflow_id)

    assert loaded_workflow is not None
    assert loaded_workflow.state == workflow.state  # State unchanged
    assert test_case_id in loaded_workflow.test_case_decisions
    decision = loaded_workflow.test_case_decisions[test_case_id]
    assert decision.decision == DecisionType.REJECTED
    assert decision.reviewer == "bob"
    assert decision.rationale == "Out of scope"
    assert decision.task_id == test_case_id


def test_cli_multiple_test_case_decisions_persist(workflow_with_ai_test_cases, temp_dirs):
    """Test multiple independent test-case decisions survive persistence."""
    workflow = workflow_with_ai_test_cases
    
    from agent.workflow_orchestration import WorkflowOrchestrator
    orchestrator = WorkflowOrchestrator()
    
    hypothesis_id = workflow.hypotheses[0].hypothesis_id if workflow.hypotheses else "test-hypothesis"
    # Add a second AI test case
    ai_test_case_2 = _make_test_case(
        test_case_id="ai-tc-002",
        program_id=workflow.program_id,
        hypothesis_id=hypothesis_id,
    )
    updated_workflow = orchestrator._with_workflow_updates(
        workflow,
        security_test_cases=workflow.security_test_cases + [ai_test_case_2],
    )
    repo = WorkflowRepository(temp_dirs["workflows_dir"])
    repo.update(updated_workflow)
    workflow = updated_workflow

    ai_test_case_1 = next(tc for tc in workflow.security_test_cases if tc.test_case_id == "ai-tc-001")
    
    # Approve first, reject second
    result1 = run_cli([
        "workflow", "approve-test-case", workflow.workflow_id, ai_test_case_1.test_case_id,
        "--reviewer", "alice",
        "--rationale", "Approve first"
    ], temp_dirs["tmpdir"])
    assert result1.returncode == 0

    result2 = run_cli([
        "workflow", "reject-test-case", workflow.workflow_id, ai_test_case_2.test_case_id,
        "--reviewer", "bob",
        "--rationale", "Reject second"
    ], temp_dirs["tmpdir"])
    assert result2.returncode == 0

    # Fresh repository instance
    fresh_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    loaded = fresh_repo.get(workflow.workflow_id)

    assert loaded is not None
    assert ai_test_case_1.test_case_id in loaded.test_case_decisions
    assert ai_test_case_2.test_case_id in loaded.test_case_decisions
    
    decision1 = loaded.test_case_decisions[ai_test_case_1.test_case_id]
    assert decision1.decision == DecisionType.APPROVED
    assert decision1.reviewer == "alice"
    assert decision1.rationale == "Approve first"
    
    decision2 = loaded.test_case_decisions[ai_test_case_2.test_case_id]
    assert decision2.decision == DecisionType.REJECTED
    assert decision2.reviewer == "bob"
    assert decision2.rationale == "Reject second"


# =============================================================================
# Tests: Workflow state and provenance preservation
# =============================================================================

def test_cli_approve_test_case_preserves_workflow_state(workflow_with_ai_test_cases, temp_dirs):
    """Test workflow state is preserved (not changed by approval)."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    original_state = workflow.state
    
    result = run_cli([
        "workflow", "approve-test-case", workflow.workflow_id, ai_test_case.test_case_id,
        "--reviewer", "alice",
        "--rationale", "Test"
    ], temp_dirs["tmpdir"])
    assert result.returncode == 0

    fresh_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    loaded = fresh_repo.get(workflow.workflow_id)
    assert loaded.state == original_state


def test_cli_reject_test_case_preserves_workflow_state(workflow_with_ai_test_cases, temp_dirs):
    """Test workflow state is preserved (not changed by rejection)."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    original_state = workflow.state
    
    result = run_cli([
        "workflow", "reject-test-case", workflow.workflow_id, ai_test_case.test_case_id,
        "--reviewer", "bob",
        "--rationale", "Test"
    ], temp_dirs["tmpdir"])
    assert result.returncode == 0

    fresh_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    loaded = fresh_repo.get(workflow.workflow_id)
    assert loaded.state == original_state


def test_cli_approve_test_case_preserves_other_fields(workflow_with_ai_test_cases, temp_dirs):
    """Test other workflow fields are preserved after approval."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    
    original_tasks_count = len(workflow.research_tasks)
    original_hypotheses_count = len(workflow.hypotheses)
    original_evidence_insights_count = len(workflow.evidence_insights)
    original_execution_history = list(workflow.execution_history)
    
    result = run_cli([
        "workflow", "approve-test-case", workflow.workflow_id, ai_test_case.test_case_id,
        "--reviewer", "alice",
        "--rationale", "Test"
    ], temp_dirs["tmpdir"])
    assert result.returncode == 0

    fresh_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    loaded = fresh_repo.get(workflow.workflow_id)
    
    assert len(loaded.research_tasks) == original_tasks_count
    assert len(loaded.hypotheses) == original_hypotheses_count
    assert len(loaded.evidence_insights) == original_evidence_insights_count
    # execution_history should have one new entry
    assert len(loaded.execution_history) == len(original_execution_history) + 1
    assert "security_test_case_approved" in loaded.execution_history[-1]


# =============================================================================
# Tests: Security - No secret leakage
# =============================================================================

def test_cli_approve_reject_test_case_no_secret_leakage(workflow_with_ai_test_cases, temp_dirs):
    """Verify no API keys or secrets appear in any CLI output."""
    env = os.environ.copy()
    env["OPENROUTER_API_KEY"] = "sk-test-secret-key-12345"
    env["GLM_API_KEY"] = "glm-secret-key-67890"
    env["BUGCROWD_AUTH_TOKEN"] = "user:bugcrowd-secret"

    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    test_case_id = ai_test_case.test_case_id

    for cmd_name in ["approve-test-case", "reject-test-case"]:
        result = run_cli([
            "workflow", cmd_name, workflow.workflow_id, test_case_id,
            "--reviewer", "tester",
            "--rationale", "test"
        ], temp_dirs["tmpdir"], env=env)

        assert "sk-test-secret-key-12345" not in result.stdout, f"Secret leaked in {cmd_name} stdout"
        assert "sk-test-secret-key-12345" not in result.stderr, f"Secret leaked in {cmd_name} stderr"
        assert "glm-secret-key-67890" not in result.stdout, f"Secret leaked in {cmd_name} stdout"
        assert "glm-secret-key-67890" not in result.stderr, f"Secret leaked in {cmd_name} stderr"
        assert "bugcrowd-secret" not in result.stdout, f"Secret leaked in {cmd_name} stdout"
        assert "bugcrowd-secret" not in result.stderr, f"Secret leaked in {cmd_name} stderr"


# =============================================================================
# Tests: CLI does not bypass authorization/validation layers
# =============================================================================

def test_cli_approve_test_case_does_not_authorize(workflow_with_ai_test_cases, temp_dirs):
    """Test approve-test-case does not automatically authorize execution."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    
    result = run_cli([
        "workflow", "approve-test-case", workflow.workflow_id, ai_test_case.test_case_id,
        "--reviewer", "alice",
        "--rationale", "In scope"
    ], temp_dirs["tmpdir"])
    assert result.returncode == 0

    # Verify state is unchanged (not EXECUTING)
    fresh_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    loaded = fresh_repo.get(workflow.workflow_id)
    assert loaded.state == workflow.state
    assert loaded.bounded_research_plan == workflow.bounded_research_plan
    assert loaded.controlled_research_request == workflow.controlled_research_request
    # provenance_token is now propagated through the controlled request
    assert loaded.controlled_research_request.provenance_token == workflow.controlled_research_request.provenance_token


def test_cli_reject_test_case_does_not_execute(workflow_with_ai_test_cases, temp_dirs):
    """Test reject-test-case does not execute anything."""
    workflow = workflow_with_ai_test_cases
    ai_test_case = next(tc for tc in workflow.security_test_cases if tc.task_id is None)
    
    result = run_cli([
        "workflow", "reject-test-case", workflow.workflow_id, ai_test_case.test_case_id,
        "--reviewer", "bob",
        "--rationale", "Out of scope"
    ], temp_dirs["tmpdir"])
    assert result.returncode == 0

    fresh_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    loaded = fresh_repo.get(workflow.workflow_id)
    assert loaded.state == workflow.state
    assert loaded.evidence_result == workflow.evidence_result


# =============================================================================
# Tests: Cross-program isolation after persistence
# =============================================================================

def test_cli_cross_program_isolation_after_persistence(temp_dirs):
    """Test cross-program isolation holds after save/reload."""
    program1 = Program(
        program_id="program-1",
        name="Program 1",
        platform=Platform.BUGCROWD,
        status=ProgramStatus.ACTIVE,
        url="https://bugcrowd.com/program-1",
        scope=Scope(
            program_id="program-1",
            in_scope=[ScopeAsset(value="example1.com", asset_type=AssetType.DOMAIN, description="Main")],
        ),
        reward=RewardInfo(min_reward=100, max_reward=5000, currency="USD", has_bounty=True),
    )
    program2 = Program(
        program_id="program-2",
        name="Program 2",
        platform=Platform.BUGCROWD,
        status=ProgramStatus.ACTIVE,
        url="https://bugcrowd.com/program-2",
        scope=Scope(
            program_id="program-2",
            in_scope=[ScopeAsset(value="example2.com", asset_type=AssetType.DOMAIN, description="Main")],
        ),
        reward=RewardInfo(min_reward=100, max_reward=5000, currency="USD", has_bounty=True),
    )

    orchestrator = WorkflowOrchestrator()
    wf1 = orchestrator.create_workflow(
        program1, 
        generate_recommendation=True, 
        run_analysis=True,
        provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-cross-program-1")
    )
    wf1 = orchestrator.plan_research_tasks(wf1)
    wf1 = orchestrator.await_human_approval(wf1)
    wf1 = orchestrator.record_human_decision(
        wf1, task_id=wf1.research_tasks[0].task_id, decision=DecisionType.APPROVED,
        reviewer="alice", rationale="In scope"
    )
    wf1 = orchestrator.authorize_task(wf1)
    wf1 = orchestrator.execute_controlled_research(wf1)
    # Skip assess_vulnerabilities and generate_evidence_insight - manually add AI test cases
    hypothesis_id_1 = wf1.hypotheses[0].hypothesis_id if wf1.hypotheses else "test-hypothesis-1"
    ai_test_case_1 = _make_test_case(
        test_case_id="ai-tc-001",
        program_id=program1.program_id,
        hypothesis_id=hypothesis_id_1,
    )
    wf1 = orchestrator._with_workflow_updates(
        wf1,
        state=WorkflowState.EXECUTING,
        security_test_cases=[ai_test_case_1],
        execution_history=wf1.execution_history + ["ai_test_cases_generated"],
    )

    wf2 = orchestrator.create_workflow(
        program2, 
        generate_recommendation=True, 
        run_analysis=True,
        provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-cross-program-2")
    )
    wf2 = orchestrator.plan_research_tasks(wf2)
    wf2 = orchestrator.await_human_approval(wf2)
    wf2 = orchestrator.record_human_decision(
        wf2, task_id=wf2.research_tasks[0].task_id, decision=DecisionType.APPROVED,
        reviewer="alice", rationale="In scope"
    )
    wf2 = orchestrator.authorize_task(wf2)
    wf2 = orchestrator.execute_controlled_research(wf2)
    hypothesis_id_2 = wf2.hypotheses[0].hypothesis_id if wf2.hypotheses else "test-hypothesis-2"
    ai_test_case_2 = _make_test_case(
        test_case_id="ai-tc-002",
        program_id=program2.program_id,
        hypothesis_id=hypothesis_id_2,
    )
    wf2 = orchestrator._with_workflow_updates(
        wf2,
        state=WorkflowState.EXECUTING,
        security_test_cases=[ai_test_case_2],
        execution_history=wf2.execution_history + ["ai_test_cases_generated"],
    )

    repo = WorkflowRepository(temp_dirs["workflows_dir"])
    repo.create(wf1)
    repo.create(wf2)

    # Approve test case in workflow 1
    result = run_cli([
        "workflow", "approve-test-case", wf1.workflow_id, ai_test_case_1.test_case_id,
        "--reviewer", "alice",
        "--rationale", "Approve"
    ], temp_dirs["tmpdir"])
    assert result.returncode == 0

    # Fresh load of both workflows
    fresh_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    loaded_wf1 = fresh_repo.get(wf1.workflow_id)
    loaded_wf2 = fresh_repo.get(wf2.workflow_id)

    # Verify isolation: workflow 1 has decision, workflow 2 doesn't
    assert ai_test_case_1.test_case_id in loaded_wf1.test_case_decisions
    assert loaded_wf1.test_case_decisions[ai_test_case_1.test_case_id].decision == DecisionType.APPROVED
    assert ai_test_case_1.test_case_id not in loaded_wf2.test_case_decisions


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
