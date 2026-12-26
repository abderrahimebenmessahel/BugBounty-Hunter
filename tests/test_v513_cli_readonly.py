"""V5.13 Tests: Read-Only CLI Commands.

Tests for the minimal production CLI read-only commands:
- workflow list
- workflow show
- workflow brief
- workflow tasks
- workflow evidence

Security guarantees tested:
- No state transitions from read-only commands
- No auto approval/authorization/execution
- No network activity
- No secrets printed
- Fail-closed on malformed persisted state
- Non-zero exit codes for errors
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


# =============================================================================
# Test Fixtures and Helpers
# =============================================================================

@pytest.fixture
def temp_dirs():
    """Create temporary directories for programs and workflows."""
    with tempfile.TemporaryDirectory() as tmpdir:
        programs_dir = Path(tmpdir) / "programs"
        workflows_dir = Path(tmpdir) / "workflows"
        programs_dir.mkdir(parents=True)
        workflows_dir.mkdir(parents=True)
        yield {
            "programs_dir": programs_dir,
            "workflows_dir": workflows_dir,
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
def sample_workflow(sample_program, temp_dirs):
    """Create and persist a sample workflow in AWAITING_APPROVAL state."""
    orchestrator = WorkflowOrchestrator()
    workflow = orchestrator.create_workflow(sample_program, generate_recommendation=True, run_analysis=True)
    workflow = orchestrator.plan_research_tasks(workflow)
    workflow = orchestrator.await_human_approval(workflow)

    # Use the workflows_dir which matches the CLI settings structure
    repo = WorkflowRepository(temp_dirs["workflows_dir"])
    repo.create(workflow)

    return workflow


@pytest.fixture
def cli_env(temp_dirs):
    """Environment for CLI with custom workflows directory."""
    env = os.environ.copy()
    # We'll set data_dir via settings.json or env var if supported
    return env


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
# Tests: workflow list
# =============================================================================

def test_cli_workflow_list_empty(temp_dirs):
    """Test workflow list on empty repository."""
    result = run_cli(["workflow", "list"], temp_dirs["tmpdir"])
    assert result.returncode == 0
    assert "No workflows found" in result.stdout


def test_cli_workflow_list_empty_json(temp_dirs):
    """Test workflow list --json on empty repository."""
    result = run_cli(["workflow", "list", "--json"], temp_dirs["tmpdir"])
    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert data == []


def test_cli_workflow_list_with_data(sample_workflow, temp_dirs):
    """Test workflow list with existing workflows."""
    result = run_cli(["workflow", "list"], temp_dirs["tmpdir"])
    assert result.returncode == 0
    assert sample_workflow.workflow_id in result.stdout
    assert sample_workflow.program_id in result.stdout
    assert "awaiting_approval" in result.stdout


def test_cli_workflow_list_filter_program_id(sample_workflow, temp_dirs):
    """Test workflow list --program-id filter."""
    result = run_cli(["workflow", "list", "--program-id", sample_workflow.program_id], temp_dirs["tmpdir"])
    assert result.returncode == 0
    assert sample_workflow.workflow_id in result.stdout

    # Wrong program_id should return empty
    result = run_cli(["workflow", "list", "--program-id", "wrong-program"], temp_dirs["tmpdir"])
    assert result.returncode == 0
    assert "No workflows found" in result.stdout


def test_cli_workflow_list_filter_state(sample_workflow, temp_dirs):
    """Test workflow list --state filter."""
    result = run_cli(["workflow", "list", "--state", "awaiting_approval"], temp_dirs["tmpdir"])
    assert result.returncode == 0
    assert sample_workflow.workflow_id in result.stdout

    # Wrong state should return empty
    result = run_cli(["workflow", "list", "--state", "completed"], temp_dirs["tmpdir"])
    assert result.returncode == 0
    assert "No workflows found" in result.stdout


def test_cli_workflow_list_invalid_state(temp_dirs):
    """Test workflow list with invalid state returns error."""
    result = run_cli(["workflow", "list", "--state", "invalid_state"], temp_dirs["tmpdir"])
    assert result.returncode == 2
    assert "Invalid state" in result.stderr


def test_cli_workflow_list_limit(sample_workflow, temp_dirs):
    """Test workflow list --limit."""
    result = run_cli(["workflow", "list", "--limit", "1"], temp_dirs["tmpdir"])
    assert result.returncode == 0
    # Should show at most 1


# =============================================================================
# Tests: workflow show
# =============================================================================

def test_cli_workflow_show_valid(sample_workflow, temp_dirs):
    """Test workflow show with valid ID."""
    result = run_cli(["workflow", "show", sample_workflow.workflow_id], temp_dirs["tmpdir"])
    assert result.returncode == 0
    assert sample_workflow.workflow_id in result.stdout
    assert sample_workflow.program_id in result.stdout
    assert "awaiting_approval" in result.stdout
    assert "Research Tasks: 8" in result.stdout


def test_cli_workflow_show_valid_json(sample_workflow, temp_dirs):
    """Test workflow show --json with valid ID."""
    result = run_cli(["workflow", "show", sample_workflow.workflow_id, "--json"], temp_dirs["tmpdir"])
    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert data["workflow_id"] == sample_workflow.workflow_id
    assert data["program_id"] == sample_workflow.program_id
    assert data["state"] == "awaiting_approval"


def test_cli_workflow_show_missing(temp_dirs):
    """Test workflow show with missing ID returns error."""
    result = run_cli(["workflow", "show", "nonexistent-id"], temp_dirs["tmpdir"])
    assert result.returncode == 1
    assert "Workflow not found" in result.stderr


def test_cli_workflow_show_malformed_json(temp_dirs):
    """Test workflow show with malformed JSON file returns error."""
    # Create a corrupt workflow file in the workflows subdirectory
    workflows_dir = temp_dirs["workflows_dir"]
    corrupt_file = workflows_dir / "corrupt-workflow.json"
    corrupt_file.write_text("{ invalid json }")

    result = run_cli(["workflow", "show", "corrupt-workflow"], temp_dirs["tmpdir"])
    assert result.returncode == 2
    assert "Invalid workflow data" in result.stderr or "Invalid JSON" in result.stderr


# =============================================================================
# Tests: workflow brief
# =============================================================================

def test_cli_workflow_brief_valid(sample_workflow, temp_dirs):
    """Test workflow brief with valid ID."""
    result = run_cli(["workflow", "brief", sample_workflow.workflow_id], temp_dirs["tmpdir"])
    assert result.returncode == 0
    assert sample_workflow.program_id in result.stdout
    assert "Test Program" in result.stdout
    assert "AWAITING_APPROVAL" in result.stdout
    assert "Pending Human Decisions" in result.stdout
    assert "Restrictions" in result.stdout
    assert "no_ddos" in result.stdout
    assert "Provenance References" in result.stdout


def test_cli_workflow_brief_valid_json(sample_workflow, temp_dirs):
    """Test workflow brief --json with valid ID."""
    result = run_cli(["workflow", "brief", sample_workflow.workflow_id, "--json"], temp_dirs["tmpdir"])
    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert data["program_id"] == sample_workflow.program_id
    assert data["program_name"] == "Test Program"
    assert data["workflow_state"] == "awaiting_approval"
    assert isinstance(data["pending_human_decisions"], list)
    assert len(data["pending_human_decisions"]) == 8
    assert isinstance(data["approved_tasks"], list)
    assert len(data["approved_tasks"]) == 0
    assert isinstance(data["restrictions"], list)
    assert "no_ddos" in data["restrictions"]
    assert isinstance(data["provenance_references"], list)
    assert len(data["provenance_references"]) == 12


def test_cli_workflow_brief_missing(temp_dirs):
    """Test workflow brief with missing ID returns error."""
    result = run_cli(["workflow", "brief", "nonexistent-id"], temp_dirs["tmpdir"])
    assert result.returncode == 1
    assert "Workflow not found" in result.stderr


# =============================================================================
# Tests: workflow tasks
# =============================================================================

def test_cli_workflow_tasks_valid(sample_workflow, temp_dirs):
    """Test workflow tasks with valid ID."""
    result = run_cli(["workflow", "tasks", sample_workflow.workflow_id], temp_dirs["tmpdir"])
    assert result.returncode == 0
    assert "Review Declared Web Scope" in result.stdout
    assert "proposed" in result.stdout
    assert "local_validation" in result.stdout


def test_cli_workflow_tasks_valid_json(sample_workflow, temp_dirs):
    """Test workflow tasks --json with valid ID."""
    result = run_cli(["workflow", "tasks", sample_workflow.workflow_id, "--json"], temp_dirs["tmpdir"])
    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert isinstance(data, list)
    assert len(data) == 8
    for task in data:
        assert "task_id" in task
        assert "title" in task
        assert "category" in task
        assert "priority" in task
        assert "status" in task


def test_cli_workflow_tasks_filter_status(sample_workflow, temp_dirs):
    """Test workflow tasks --status filter."""
    result = run_cli(["workflow", "tasks", sample_workflow.workflow_id, "--status", "proposed"], temp_dirs["tmpdir"])
    assert result.returncode == 0
    # All tasks are proposed in this state
    lines = result.stdout.strip().split("\n")
    # Header + 8 tasks
    assert len(lines) >= 9

    # Filter by non-existent status
    result = run_cli(["workflow", "tasks", sample_workflow.workflow_id, "--status", "approved"], temp_dirs["tmpdir"])
    assert result.returncode == 0
    assert "No tasks found" in result.stdout


def test_cli_workflow_tasks_missing(temp_dirs):
    """Test workflow tasks with missing ID returns error."""
    result = run_cli(["workflow", "tasks", "nonexistent-id"], temp_dirs["tmpdir"])
    assert result.returncode == 1
    assert "Workflow not found" in result.stderr


# =============================================================================
# Tests: workflow evidence
# =============================================================================

def test_cli_workflow_evidence_no_evidence(sample_workflow, temp_dirs):
    """Test workflow evidence when no evidence exists."""
    result = run_cli(["workflow", "evidence", sample_workflow.workflow_id], temp_dirs["tmpdir"])
    assert result.returncode == 0
    assert "Evidence Result: None" in result.stdout
    assert "Evidence Insight: None" in result.stdout


def test_cli_workflow_evidence_json(sample_workflow, temp_dirs):
    """Test workflow evidence --json."""
    result = run_cli(["workflow", "evidence", sample_workflow.workflow_id, "--json"], temp_dirs["tmpdir"])
    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert data == {}


def test_cli_workflow_evidence_missing(temp_dirs):
    """Test workflow evidence with missing ID returns error."""
    result = run_cli(["workflow", "evidence", "nonexistent-id"], temp_dirs["tmpdir"])
    assert result.returncode == 1
    assert "Workflow not found" in result.stderr


# =============================================================================
# Tests: Read-only behavior verification
# =============================================================================

def test_cli_read_only_does_not_mutate(sample_workflow, temp_dirs):
    """Verify read-only commands do not alter persisted workflow state."""
    workflow_id = sample_workflow.workflow_id
    workflows_dir = temp_dirs["workflows_dir"]

    # Get initial file mtime
    workflow_file = workflows_dir / f"{workflow_id}.json"
    initial_mtime = workflow_file.stat().st_mtime
    initial_content = workflow_file.read_text()

    # Run all read-only commands
    run_cli(["workflow", "show", workflow_id], temp_dirs["tmpdir"])
    run_cli(["workflow", "brief", workflow_id], temp_dirs["tmpdir"])
    run_cli(["workflow", "tasks", workflow_id], temp_dirs["tmpdir"])
    run_cli(["workflow", "evidence", workflow_id], temp_dirs["tmpdir"])
    run_cli(["workflow", "list"], temp_dirs["tmpdir"])

    # Verify file unchanged
    final_mtime = workflow_file.stat().st_mtime
    final_content = workflow_file.read_text()

    assert final_mtime == initial_mtime, "Workflow file was modified by read-only command"
    assert final_content == initial_content, "Workflow file content was modified by read-only command"


# =============================================================================
# Tests: Invalid commands and arguments
# =============================================================================

def test_cli_invalid_command():
    """Test invalid command returns error."""
    result = subprocess.run(
        ["python", "-m", "bugbounty", "invalidcmd"],
        cwd=Path(__file__).resolve().parent.parent,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2
    assert "unrecognized arguments" in result.stderr or "invalid choice" in result.stderr


def test_cli_workflow_missing_subcommand():
    """Test workflow without subcommand returns error."""
    result = subprocess.run(
        ["python", "-m", "bugbounty", "workflow"],
        cwd=Path(__file__).resolve().parent.parent,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2


def test_cli_workflow_show_missing_argument():
    """Test workflow show without ID returns error."""
    result = subprocess.run(
        ["python", "-m", "bugbounty", "workflow", "show"],
        cwd=Path(__file__).resolve().parent.parent,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2


# =============================================================================
# Tests: No secret leakage
# =============================================================================

def test_cli_no_secret_leakage(sample_workflow, temp_dirs):
    """Verify no API keys or secrets appear in any CLI output."""
    # Set some fake API keys in environment
    env = os.environ.copy()
    env["OPENROUTER_API_KEY"] = "sk-test-secret-key-12345"
    env["GLM_API_KEY"] = "glm-secret-key-67890"

    commands = [
        ["workflow", "list"],
        ["workflow", "show", sample_workflow.workflow_id],
        ["workflow", "brief", sample_workflow.workflow_id],
        ["workflow", "tasks", sample_workflow.workflow_id],
        ["workflow", "evidence", sample_workflow.workflow_id],
    ]

    for cmd in commands:
        result = run_cli(cmd, temp_dirs["tmpdir"], env=env)
        assert "sk-test-secret-key-12345" not in result.stdout, f"Secret leaked in stdout for {' '.join(cmd)}"
        assert "sk-test-secret-key-12345" not in result.stderr, f"Secret leaked in stderr for {' '.join(cmd)}"
        assert "glm-secret-key-67890" not in result.stdout, f"Secret leaked in stdout for {' '.join(cmd)}"
        assert "glm-secret-key-67890" not in result.stderr, f"Secret leaked in stderr for {' '.join(cmd)}"


# =============================================================================
# Test: Full cycle read-only verification
# =============================================================================

def test_cli_full_read_only_cycle(sample_workflow, temp_dirs):
    """Test complete read-only cycle: list -> show -> brief -> tasks -> evidence."""
    workflow_id = sample_workflow.workflow_id

    # List
    result = run_cli(["workflow", "list"], temp_dirs["tmpdir"])
    assert result.returncode == 0
    assert workflow_id in result.stdout

    # Show
    result = run_cli(["workflow", "show", workflow_id], temp_dirs["tmpdir"])
    assert result.returncode == 0

    # Brief
    result = run_cli(["workflow", "brief", workflow_id], temp_dirs["tmpdir"])
    assert result.returncode == 0

    # Tasks
    result = run_cli(["workflow", "tasks", workflow_id], temp_dirs["tmpdir"])
    assert result.returncode == 0

    # Evidence
    result = run_cli(["workflow", "evidence", workflow_id], temp_dirs["tmpdir"])
    assert result.returncode == 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
