"""V5.13 Phase 4 Tests: Approve/Reject CLI Commands.

Tests for the production `workflow approve` and `workflow reject` CLI commands.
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
from state.store import StateStore
from agent.approval_gate import DecisionType


# =============================================================================
# Test Fixtures and Helpers
# =============================================================================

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
def workflow_in_awaiting_approval(sample_program, temp_dirs):
    """Create and persist a workflow in AWAITING_APPROVAL state with tasks."""
    orchestrator = WorkflowOrchestrator()
    workflow = orchestrator.create_workflow(sample_program, generate_recommendation=True, run_analysis=True)
    workflow = orchestrator.plan_research_tasks(workflow)
    workflow = orchestrator.await_human_approval(workflow)

    repo = WorkflowRepository(temp_dirs["workflows_dir"])
    repo.create(workflow)

    return workflow


@pytest.fixture
def workflow_in_created_state(sample_program, temp_dirs):
    """Create and persist a workflow in CREATED state (no tasks yet)."""
    orchestrator = WorkflowOrchestrator()
    workflow = orchestrator.create_workflow(sample_program, generate_recommendation=True, run_analysis=True)

    repo = WorkflowRepository(temp_dirs["workflows_dir"])
    repo.create(workflow)

    return workflow


@pytest.fixture
def workflow_in_planned_state(sample_program, temp_dirs):
    """Create and persist a workflow in PLANNED state (tasks exist, not yet awaiting approval)."""
    orchestrator = WorkflowOrchestrator()
    workflow = orchestrator.create_workflow(sample_program, generate_recommendation=True, run_analysis=True)
    workflow = orchestrator.plan_research_tasks(workflow)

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
# Tests: approve command
# =============================================================================

def test_cli_workflow_approve_valid(workflow_in_awaiting_approval, temp_dirs):
    """Test approve command succeeds from valid AWAITING_APPROVAL state."""
    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    result = run_cli([
        "workflow", "approve", workflow.workflow_id, task_id,
        "--reviewer", "alice",
        "--rationale", "In scope and appropriate for testing"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 0
    assert "APPROVED" in result.stdout
    assert workflow.workflow_id in result.stdout
    assert "alice" in result.stdout
    assert "In scope" in result.stdout


def test_cli_workflow_approve_valid_json(workflow_in_awaiting_approval, temp_dirs):
    """Test approve command with --json output."""
    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    result = run_cli([
        "workflow", "approve", workflow.workflow_id, task_id,
        "--reviewer", "alice",
        "--rationale", "In scope",
        "--json"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert data["workflow_id"] == workflow.workflow_id
    assert data["task_id"] == task_id
    assert data["decision"] == "approved"
    assert data["reviewer"] == "alice"
    assert data["rationale"] == "In scope"
    assert data["new_state"] == "approved"
    assert data["task_decision"] is not None
    assert data["task_decision"]["decision"] == "approved"
    assert data["task_decision"]["reviewer"] == "alice"


def test_cli_workflow_approve_invalid_state(workflow_in_created_state, temp_dirs):
    """Test approve fails from CREATED state (not AWAITING_APPROVAL)."""
    workflow = workflow_in_created_state
    # Can't approve a workflow with no tasks - task doesn't exist
    result = run_cli([
        "workflow", "approve", workflow.workflow_id, "nonexistent-task",
        "--reviewer", "alice",
        "--rationale", "test"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 1
    assert "not found" in result.stderr or "Cannot approve" in result.stderr


def test_cli_workflow_approve_missing_workflow(temp_dirs):
    """Test approve with missing workflow ID returns error."""
    result = run_cli([
        "workflow", "approve", "nonexistent-workflow", "task-123",
        "--reviewer", "alice",
        "--rationale", "test"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 1
    assert "Workflow not found" in result.stderr


def test_cli_workflow_approve_missing_task(workflow_in_awaiting_approval, temp_dirs):
    """Test approve with missing task ID returns error."""
    workflow = workflow_in_awaiting_approval
    result = run_cli([
        "workflow", "approve", workflow.workflow_id, "nonexistent-task",
        "--reviewer", "alice",
        "--rationale", "test"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 1
    assert "Task" in result.stderr and "not found" in result.stderr


def test_cli_workflow_approve_missing_reviewer(workflow_in_awaiting_approval, temp_dirs):
    """Test approve without --reviewer fails."""
    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    result = run_cli([
        "workflow", "approve", workflow.workflow_id, task_id,
        "--rationale", "test"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 2
    assert "--reviewer" in result.stderr and "required" in result.stderr


def test_cli_workflow_approve_missing_rationale(workflow_in_awaiting_approval, temp_dirs):
    """Test approve without --rationale fails."""
    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    result = run_cli([
        "workflow", "approve", workflow.workflow_id, task_id,
        "--reviewer", "alice"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 2
    assert "--rationale" in result.stderr and "required" in result.stderr


def test_cli_workflow_approve_invalid_state_planned(workflow_in_planned_state, temp_dirs):
    """Test approve works from PLANNED state (auto-advances to AWAITING_APPROVAL)."""
    workflow = workflow_in_planned_state
    task_id = workflow.research_tasks[0].task_id

    result = run_cli([
        "workflow", "approve", workflow.workflow_id, task_id,
        "--reviewer", "alice",
        "--rationale", "In scope"
    ], temp_dirs["tmpdir"])

    # Should succeed because _ensure_awaiting_approval auto-advances from PLANNED
    assert result.returncode == 0
    assert "APPROVED" in result.stdout


def test_cli_workflow_approve_invalid_state_completed(temp_dirs):
    """Test approve fails from COMPLETED state."""
    # Create a workflow that has already been approved
    orchestrator = WorkflowOrchestrator()
    program = Program(
        program_id="test-program-123",
        name="Test Program",
        platform=Platform.BUGCROWD,
        status=ProgramStatus.ACTIVE,
        url="https://bugcrowd.com/test-program",
        scope=Scope(
            program_id="test-program-123",
            in_scope=[ScopeAsset(value="example.com", asset_type=AssetType.DOMAIN, description="Main")],
        ),
        reward=RewardInfo(min_reward=100, max_reward=5000, currency="USD", has_bounty=True),
    )
    workflow = orchestrator.create_workflow(program, generate_recommendation=True, run_analysis=True)
    workflow = orchestrator.plan_research_tasks(workflow)
    workflow = orchestrator.await_human_approval(workflow)
    task_id = workflow.research_tasks[0].task_id
    workflow = orchestrator.record_human_decision(
        workflow, task_id=task_id, decision=DecisionType.APPROVED,
        reviewer="alice", rationale="test"
    )
    # Now in APPROVED state

    repo = WorkflowRepository(temp_dirs["workflows_dir"])
    repo.create(workflow)

    result = run_cli([
        "workflow", "approve", workflow.workflow_id, task_id,
        "--reviewer", "bob",
        "--rationale", "test again"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 1
    assert "Cannot approve" in result.stderr or "approved" in result.stderr


def test_cli_workflow_approve_already_approved(workflow_in_awaiting_approval, temp_dirs):
    """Test approve fails if workflow already approved (double decision)."""
    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    # First approval
    result1 = run_cli([
        "workflow", "approve", workflow.workflow_id, task_id,
        "--reviewer", "alice",
        "--rationale", "First approval"
    ], temp_dirs["tmpdir"])
    assert result1.returncode == 0

    # Second approval attempt on same workflow (now in APPROVED state)
    result2 = run_cli([
        "workflow", "approve", workflow.workflow_id, task_id,
        "--reviewer", "bob",
        "--rationale", "Second approval"
    ], temp_dirs["tmpdir"])

    assert result2.returncode == 1
    assert "Cannot approve" in result2.stderr or "approved" in result2.stderr


# =============================================================================
# Tests: reject command
# =============================================================================

def test_cli_workflow_reject_valid(workflow_in_awaiting_approval, temp_dirs):
    """Test reject command succeeds from valid AWAITING_APPROVAL state."""
    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    result = run_cli([
        "workflow", "reject", workflow.workflow_id, task_id,
        "--reviewer", "bob",
        "--rationale", "Out of scope for this engagement"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 0
    assert "REJECTED" in result.stdout
    assert workflow.workflow_id in result.stdout
    assert "bob" in result.stdout
    assert "Out of scope" in result.stdout


def test_cli_workflow_reject_valid_json(workflow_in_awaiting_approval, temp_dirs):
    """Test reject command with --json output."""
    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    result = run_cli([
        "workflow", "reject", workflow.workflow_id, task_id,
        "--reviewer", "bob",
        "--rationale", "Out of scope",
        "--json"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert data["workflow_id"] == workflow.workflow_id
    assert data["task_id"] == task_id
    assert data["decision"] == "rejected"
    assert data["reviewer"] == "bob"
    assert data["rationale"] == "Out of scope"
    assert data["new_state"] == "blocked"
    assert data["task_decision"] is not None
    assert data["task_decision"]["decision"] == "rejected"
    assert data["task_decision"]["reviewer"] == "bob"


def test_cli_workflow_reject_invalid_state(workflow_in_created_state, temp_dirs):
    """Test reject fails from CREATED state."""
    workflow = workflow_in_created_state
    result = run_cli([
        "workflow", "reject", workflow.workflow_id, "nonexistent-task",
        "--reviewer", "bob",
        "--rationale", "test"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 1
    assert "not found" in result.stderr or "Cannot" in result.stderr


def test_cli_workflow_reject_missing_workflow(temp_dirs):
    """Test reject with missing workflow ID returns error."""
    result = run_cli([
        "workflow", "reject", "nonexistent-workflow", "task-123",
        "--reviewer", "bob",
        "--rationale", "test"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 1
    assert "Workflow not found" in result.stderr


def test_cli_workflow_reject_missing_task(workflow_in_awaiting_approval, temp_dirs):
    """Test reject with missing task ID returns error."""
    workflow = workflow_in_awaiting_approval
    result = run_cli([
        "workflow", "reject", workflow.workflow_id, "nonexistent-task",
        "--reviewer", "bob",
        "--rationale", "test"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 1
    assert "Task" in result.stderr and "not found" in result.stderr


def test_cli_workflow_reject_missing_reviewer(workflow_in_awaiting_approval, temp_dirs):
    """Test reject without --reviewer fails."""
    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    result = run_cli([
        "workflow", "reject", workflow.workflow_id, task_id,
        "--rationale", "test"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 2
    assert "--reviewer" in result.stderr and "required" in result.stderr


def test_cli_workflow_reject_missing_rationale(workflow_in_awaiting_approval, temp_dirs):
    """Test reject without --rationale fails."""
    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    result = run_cli([
        "workflow", "reject", workflow.workflow_id, task_id,
        "--reviewer", "bob"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 2
    assert "--rationale" in result.stderr and "required" in result.stderr


def test_cli_workflow_reject_invalid_state_planned(workflow_in_planned_state, temp_dirs):
    """Test reject works from PLANNED state (auto-advances to AWAITING_APPROVAL)."""
    workflow = workflow_in_planned_state
    task_id = workflow.research_tasks[0].task_id

    result = run_cli([
        "workflow", "reject", workflow.workflow_id, task_id,
        "--reviewer", "bob",
        "--rationale", "Not in scope"
    ], temp_dirs["tmpdir"])

    # Should succeed because _ensure_awaiting_approval auto-advances from PLANNED
    assert result.returncode == 0
    assert "REJECTED" in result.stdout


def test_cli_workflow_reject_already_rejected(workflow_in_awaiting_approval, temp_dirs):
    """Test reject fails if workflow already rejected (double decision)."""
    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    # First rejection
    result1 = run_cli([
        "workflow", "reject", workflow.workflow_id, task_id,
        "--reviewer", "bob",
        "--rationale", "First rejection"
    ], temp_dirs["tmpdir"])
    assert result1.returncode == 0

    # Second rejection attempt on same workflow (now in BLOCKED state)
    result2 = run_cli([
        "workflow", "reject", workflow.workflow_id, task_id,
        "--reviewer", "alice",
        "--rationale", "Second rejection"
    ], temp_dirs["tmpdir"])

    assert result2.returncode == 1
    assert "Cannot" in result2.stderr or "blocked" in result2.stderr


# =============================================================================
# Tests: Persistence across process restart
# =============================================================================

def test_cli_approve_persists_across_restart(workflow_in_awaiting_approval, temp_dirs):
    """Test approval decision survives repository reload (fresh process)."""
    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    # Approve via CLI
    result = run_cli([
        "workflow", "approve", workflow.workflow_id, task_id,
        "--reviewer", "alice",
        "--rationale", "In scope"
    ], temp_dirs["tmpdir"])
    assert result.returncode == 0

    # Fresh repository instance (simulating new process)
    fresh_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    loaded_workflow = fresh_repo.get(workflow.workflow_id)

    assert loaded_workflow is not None
    assert loaded_workflow.state == WorkflowState.APPROVED
    assert loaded_workflow.task_decision is not None
    assert loaded_workflow.task_decision.decision == DecisionType.APPROVED
    assert loaded_workflow.task_decision.reviewer == "alice"
    assert loaded_workflow.task_decision.rationale == "In scope"
    assert loaded_workflow.task_decision.task_id == task_id


def test_cli_reject_persists_across_restart(workflow_in_awaiting_approval, temp_dirs):
    """Test rejection decision survives repository reload (fresh process)."""
    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    # Reject via CLI
    result = run_cli([
        "workflow", "reject", workflow.workflow_id, task_id,
        "--reviewer", "bob",
        "--rationale", "Out of scope"
    ], temp_dirs["tmpdir"])
    assert result.returncode == 0

    # Fresh repository instance (simulating new process)
    fresh_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    loaded_workflow = fresh_repo.get(workflow.workflow_id)

    assert loaded_workflow is not None
    assert loaded_workflow.state == WorkflowState.BLOCKED
    assert loaded_workflow.task_decision is not None
    assert loaded_workflow.task_decision.decision == DecisionType.REJECTED
    assert loaded_workflow.task_decision.reviewer == "bob"
    assert loaded_workflow.task_decision.rationale == "Out of scope"
    assert loaded_workflow.task_decision.task_id == task_id


# =============================================================================
# Tests: No secret leakage
# =============================================================================

def test_cli_approve_reject_no_secret_leakage(workflow_in_awaiting_approval, temp_dirs):
    """Verify no API keys or secrets appear in any CLI output."""
    env = os.environ.copy()
    env["OPENROUTER_API_KEY"] = "sk-test-secret-key-12345"
    env["GLM_API_KEY"] = "glm-secret-key-67890"
    env["BUGCROWD_AUTH_TOKEN"] = "user:bugcrowd-secret"

    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    for cmd_name in ["approve", "reject"]:
        result = run_cli([
            "workflow", cmd_name, workflow.workflow_id, task_id,
            "--reviewer", "tester",
            "--rationale", "test"
        ], temp_dirs["tmpdir"], env=env)

        assert "sk-test-secret-key-12345" not in result.stdout, f"Secret leaked in approve stdout"
        assert "sk-test-secret-key-12345" not in result.stderr, f"Secret leaked in approve stderr"
        assert "glm-secret-key-67890" not in result.stdout, f"Secret leaked in approve stdout"
        assert "glm-secret-key-67890" not in result.stderr, f"Secret leaked in approve stderr"
        assert "bugcrowd-secret" not in result.stdout, f"Secret leaked in approve stdout"
        assert "bugcrowd-secret" not in result.stderr, f"Secret leaked in approve stderr"


# =============================================================================
# Tests: Read-only commands still work after approve/reject
# =============================================================================

def test_cli_approve_read_only_commands_still_work(workflow_in_awaiting_approval, temp_dirs):
    """Test read-only commands work after approval."""
    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    # Approve
    run_cli([
        "workflow", "approve", workflow.workflow_id, task_id,
        "--reviewer", "alice",
        "--rationale", "In scope"
    ], temp_dirs["tmpdir"])

    # All read-only commands should still work
    for cmd in ["list", "show", "brief", "tasks", "evidence"]:
        if cmd == "list":
            args = ["workflow", "list"]
        else:
            args = ["workflow", cmd, workflow.workflow_id]

        result = run_cli(args, temp_dirs["tmpdir"])
        assert result.returncode == 0, f"Read-only command {cmd} failed after approve"


def test_cli_reject_read_only_commands_still_work(workflow_in_awaiting_approval, temp_dirs):
    """Test read-only commands work after rejection."""
    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    # Reject
    run_cli([
        "workflow", "reject", workflow.workflow_id, task_id,
        "--reviewer", "bob",
        "--rationale", "Out of scope"
    ], temp_dirs["tmpdir"])

    # All read-only commands should still work
    for cmd in ["list", "show", "brief", "tasks", "evidence"]:
        if cmd == "list":
            args = ["workflow", "list"]
        else:
            args = ["workflow", cmd, workflow.workflow_id]

        result = run_cli(args, temp_dirs["tmpdir"])
        assert result.returncode == 0, f"Read-only command {cmd} failed after reject"


# =============================================================================
# Tests: Approve does NOT authorize/execute/replan
# =============================================================================

def test_cli_approve_does_not_authorize(workflow_in_awaiting_approval, temp_dirs):
    """Test approve does not automatically authorize the task."""
    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    result = run_cli([
        "workflow", "approve", workflow.workflow_id, task_id,
        "--reviewer", "alice",
        "--rationale", "In scope"
    ], temp_dirs["tmpdir"])
    assert result.returncode == 0

    # Verify state is APPROVED, not EXECUTING or EVIDENCE_COLLECTED
    fresh_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    loaded = fresh_repo.get(workflow.workflow_id)
    assert loaded.state == WorkflowState.APPROVED
    assert loaded.bounded_research_plan is None
    assert loaded.controlled_research_request is None
    assert loaded.evidence_result is None


def test_cli_approve_does_not_execute(workflow_in_awaiting_approval, temp_dirs):
    """Test approve does not automatically execute research."""
    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    run_cli([
        "workflow", "approve", workflow.workflow_id, task_id,
        "--reviewer", "alice",
        "--rationale", "In scope"
    ], temp_dirs["tmpdir"])

    fresh_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    loaded = fresh_repo.get(workflow.workflow_id)
    assert loaded.state == WorkflowState.APPROVED
    assert loaded.evidence_result is None
    assert loaded.evidence_insight is None


def test_cli_reject_does_not_execute(workflow_in_awaiting_approval, temp_dirs):
    """Test reject does not execute anything."""
    workflow = workflow_in_awaiting_approval
    task_id = workflow.research_tasks[0].task_id

    run_cli([
        "workflow", "reject", workflow.workflow_id, task_id,
        "--reviewer", "bob",
        "--rationale", "Out of scope"
    ], temp_dirs["tmpdir"])

    fresh_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    loaded = fresh_repo.get(workflow.workflow_id)
    assert loaded.state == WorkflowState.BLOCKED
    assert loaded.bounded_research_plan is None
    assert loaded.controlled_research_request is None
    assert loaded.evidence_result is None
    assert loaded.evidence_insight is None


# =============================================================================
# Tests: Cross-program isolation
# =============================================================================

def test_cli_approve_cross_program_isolation(temp_dirs):
    """Test approve validates task belongs to workflow's program."""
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
    wf1 = orchestrator.create_workflow(program1, generate_recommendation=True, run_analysis=True)
    wf1 = orchestrator.plan_research_tasks(wf1)
    wf1 = orchestrator.await_human_approval(wf1)
    task_id_1 = wf1.research_tasks[0].task_id

    wf2 = orchestrator.create_workflow(program2, generate_recommendation=True, run_analysis=True)
    wf2 = orchestrator.plan_research_tasks(wf2)
    wf2 = orchestrator.await_human_approval(wf2)
    task_id_2 = wf2.research_tasks[0].task_id

    repo = WorkflowRepository(temp_dirs["workflows_dir"])
    repo.create(wf1)
    repo.create(wf2)

    # Try to approve workflow 1's task using workflow 2's task ID (should fail)
    result = run_cli([
        "workflow", "approve", wf1.workflow_id, task_id_2,
        "--reviewer", "alice",
        "--rationale", "Cross-program attempt"
    ], temp_dirs["tmpdir"])

    assert result.returncode == 1
    assert "not found" in result.stderr


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
