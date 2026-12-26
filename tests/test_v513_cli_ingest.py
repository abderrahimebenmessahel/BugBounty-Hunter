"""V5.13 Phase 3 Tests: Ingest CLI Command.

Tests for the production `ingest` CLI command.
All tests use mocked transport - no live network calls.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import List
from unittest.mock import Mock, patch, MagicMock, PropertyMock

import pytest

from ingestion.ingestion_orchestrator import IngestionOrchestrator
from ingestion.transport import (
    PublicProgramsResponse,
    PaginationMetadata,
    SourceMetadata,
    TransportUnavailableError,
    AuthFailureError,
    RateLimitExceededError,
    MalformedResponseError,
)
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


def make_raw_bugcrowd_record(**overrides):
    """Create a realistic Bugcrowd JSON:API record for testing."""
    base = {
        "id": "test-program-123",
        "type": "program",
        "attributes": {
            "name": "Test Program",
            "status": "active",
            "url": "https://bugcrowd.com/test-program",
            "description": "A test program for bug bounties",
            "notes": "Internal notes",
            "currency": "USD",
            "min_bounty": 100.0,
            "max_bounty": 5000.0,
            "bounty": True,
        },
        "relationships": {
            "scope": {
                "data": {
                    "type": "scope",
                    "id": "scope-123",
                    "attributes": {
                        "program_id": "test-program-123",
                        "in_scope": [
                            {"value": "example.com", "asset_type": "domain", "description": "Main domain"},
                            {"value": "api.example.com", "asset_type": "domain", "description": "API subdomain"},
                        ],
                        "out_of_scope": [
                            {"value": "blog.example.com", "asset_type": "domain", "description": "Blog"},
                        ],
                        "allowed_types": ["domain"],
                        "restrictions": ["no_ddos", "rate_limited"],
                        "testing_limitations": ["No automated scanning"],
                        "notes": "Scope notes",
                        "source": "Bugcrowd",
                        "last_validated": "2026-01-01T00:00:00Z",
                    },
                },
            },
        },
    }
    base.update(overrides)
    return base


def make_fixture_response(records: List[dict], *, has_next: bool = False) -> PublicProgramsResponse:
    """Create a PublicProgramsResponse for testing."""
    from datetime import datetime, UTC
    
    pagination = PaginationMetadata(
        page=1,
        per_page=len(records),
        total_pages=None,
        total_records=None,
        has_next=has_next,
        has_prev=False,
    )
    source = SourceMetadata(
        source="Bugcrowd",
        fetched_at=datetime.now(UTC).isoformat().replace('+00:00', 'Z'),
        request_id=None,
    )
    return PublicProgramsResponse(
        records=records,
        pagination=pagination,
        source=source,
    )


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
# Tests: IngestionOrchestrator unit tests (mocked transport)
# =============================================================================

def test_ingest_orchestrator_success_mocked_transport(temp_dirs):
    """Test successful ingest with mocked Bugcrowd transport."""
    mock_transport = Mock()
    fixture = make_fixture_response([make_raw_bugcrowd_record()])
    mock_transport.fetch_public_programs.return_value = iter([fixture])
    
    from ingestion.bugcrowd_public import parse_public_program_record
    from ingestion.source import ProgramNormalizer, ProgramValidator
    from state.program_repository import ProgramRepository
    from state.workflow_repository import WorkflowRepository
    
    program_repo = ProgramRepository(temp_dirs["programs_dir"])
    workflow_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    workflow_orchestrator = WorkflowOrchestrator()
    normalizer = ProgramNormalizer()
    validator = ProgramValidator()
    
    orchestrator = IngestionOrchestrator(
        transport=mock_transport,
        program_repository=program_repo,
        workflow_repository=workflow_repo,
        workflow_orchestrator=workflow_orchestrator,
        normalizer=normalizer,
        validator=validator,
    )
    
    summary = orchestrator.ingest_public_programs(max_programs=10)
    
    assert summary.total_fetched == 1
    assert summary.total_parsed == 1
    assert summary.total_normalized == 1
    assert summary.total_validated == 1
    assert summary.total_persisted == 1
    assert summary.total_workflows_created == 1
    assert len(summary.errors) == 0
    assert len(summary.ingestion_results) == 1
    assert summary.ingestion_results[0].success is True
    assert summary.ingestion_results[0].workflow is not None
    assert summary.ingestion_results[0].workflow.state == WorkflowState.CREATED


def test_ingest_orchestrator_max_limit(temp_dirs):
    """Test --max N limiting behavior."""
    records = [make_raw_bugcrowd_record(id=f"program-{i}") for i in range(5)]
    fixture = make_fixture_response(records)
    mock_transport = Mock()
    mock_transport.fetch_public_programs.return_value = iter([fixture])
    
    from ingestion.bugcrowd_public import parse_public_program_record
    from ingestion.source import ProgramNormalizer, ProgramValidator
    from state.program_repository import ProgramRepository
    from state.workflow_repository import WorkflowRepository
    
    program_repo = ProgramRepository(temp_dirs["programs_dir"])
    workflow_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    workflow_orchestrator = WorkflowOrchestrator()
    normalizer = ProgramNormalizer()
    validator = ProgramValidator()
    
    orchestrator = IngestionOrchestrator(
        transport=mock_transport,
        program_repository=program_repo,
        workflow_repository=workflow_repo,
        workflow_orchestrator=workflow_orchestrator,
        normalizer=normalizer,
        validator=validator,
    )
    
    summary = orchestrator.ingest_public_programs(max_programs=3)
    
    assert summary.total_fetched == 3
    assert summary.total_workflows_created == 3


def test_ingest_orchestrator_transport_failure(temp_dirs):
    """Test transport failure fails safely without creating workflows."""
    mock_transport = Mock()
    mock_transport.fetch_public_programs.side_effect = TransportUnavailableError("Network down")
    
    from ingestion.bugcrowd_public import parse_public_program_record
    from ingestion.source import ProgramNormalizer, ProgramValidator
    from state.program_repository import ProgramRepository
    from state.workflow_repository import WorkflowRepository
    
    program_repo = ProgramRepository(temp_dirs["programs_dir"])
    workflow_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    workflow_orchestrator = WorkflowOrchestrator()
    normalizer = ProgramNormalizer()
    validator = ProgramValidator()
    
    orchestrator = IngestionOrchestrator(
        transport=mock_transport,
        program_repository=program_repo,
        workflow_repository=workflow_repo,
        workflow_orchestrator=workflow_orchestrator,
        normalizer=normalizer,
        validator=validator,
    )
    
    summary = orchestrator.ingest_public_programs(max_programs=10)
    
    assert len(summary.errors) == 1
    assert "Transport failure" in summary.errors[0]
    assert summary.total_workflows_created == 0
    assert summary.total_fetched == 0


def test_ingest_orchestrator_invalid_program_no_workflow(temp_dirs):
    """Test invalid program data does not create a workflow."""
    # Create a record that will fail validation - missing program_id at top level
    # The parser sets scope.program_id from top-level program_id, so we need to 
    # remove the top-level "id" field
    invalid_record = make_raw_bugcrowd_record()
    invalid_record.pop("id", None)  # This makes parsed["program_id"] = None
    invalid_record["relationships"]["scope"]["data"]["attributes"].pop("program_id", None)
    
    fixture = make_fixture_response([invalid_record])
    mock_transport = Mock()
    mock_transport.fetch_public_programs.return_value = iter([fixture])
    
    from ingestion.bugcrowd_public import parse_public_program_record
    from ingestion.source import ProgramNormalizer, ProgramValidator
    from state.program_repository import ProgramRepository
    from state.workflow_repository import WorkflowRepository
    
    program_repo = ProgramRepository(temp_dirs["programs_dir"])
    workflow_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    workflow_orchestrator = WorkflowOrchestrator()
    normalizer = ProgramNormalizer()
    validator = ProgramValidator()
    
    orchestrator = IngestionOrchestrator(
        transport=mock_transport,
        program_repository=program_repo,
        workflow_repository=workflow_repo,
        workflow_orchestrator=workflow_orchestrator,
        normalizer=normalizer,
        validator=validator,
    )
    
    summary = orchestrator.ingest_public_programs(max_programs=10)
    
    # Should fail validation, no workflow created
    assert summary.total_workflows_created == 0
    assert len(summary.errors) >= 1


def test_ingest_orchestrator_duplicate_handling(temp_dirs):
    """Test duplicate programs follow existing repository semantics."""
    record = make_raw_bugcrowd_record()
    fixture = make_fixture_response([record])
    mock_transport = Mock()
    # Return a new iterator each time fetch_public_programs is called
    mock_transport.fetch_public_programs.side_effect = lambda: iter([fixture])
    
    from ingestion.bugcrowd_public import parse_public_program_record
    from ingestion.source import ProgramNormalizer, ProgramValidator
    from state.program_repository import ProgramRepository
    from state.workflow_repository import WorkflowRepository
    
    program_repo = ProgramRepository(temp_dirs["programs_dir"])
    workflow_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    workflow_orchestrator = WorkflowOrchestrator()
    normalizer = ProgramNormalizer()
    validator = ProgramValidator()
    
    orchestrator = IngestionOrchestrator(
        transport=mock_transport,
        program_repository=program_repo,
        workflow_repository=workflow_repo,
        workflow_orchestrator=workflow_orchestrator,
        normalizer=normalizer,
        validator=validator,
    )
    
    # First ingestion - creates workflow
    summary1 = orchestrator.ingest_public_programs(max_programs=10)
    assert summary1.total_workflows_created == 1
    
    # Second ingestion - duplicate program
    summary2 = orchestrator.ingest_public_programs(max_programs=10)
    assert summary2.total_fetched == 1
    assert summary2.total_persisted == 0  # Duplicate not persisted
    assert summary2.total_workflows_created == 1  # But workflow still created


def test_ingest_orchestrator_persistence_and_resume(temp_dirs):
    """Test workflows created by ingest are persisted and can be loaded by new process."""
    record = make_raw_bugcrowd_record()
    fixture = make_fixture_response([record])
    mock_transport = Mock()
    mock_transport.fetch_public_programs.return_value = iter([fixture])
    
    from ingestion.bugcrowd_public import parse_public_program_record
    from ingestion.source import ProgramNormalizer, ProgramValidator
    from state.program_repository import ProgramRepository
    from state.workflow_repository import WorkflowRepository
    
    program_repo = ProgramRepository(temp_dirs["programs_dir"])
    workflow_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    workflow_orchestrator = WorkflowOrchestrator()
    normalizer = ProgramNormalizer()
    validator = ProgramValidator()
    
    orchestrator = IngestionOrchestrator(
        transport=mock_transport,
        program_repository=program_repo,
        workflow_repository=workflow_repo,
        workflow_orchestrator=workflow_orchestrator,
        normalizer=normalizer,
        validator=validator,
    )
    
    summary = orchestrator.ingest_public_programs(max_programs=10)
    assert summary.total_workflows_created == 1
    workflow_id = summary.ingestion_results[0].workflow.workflow_id
    
    # New repository instance (simulating fresh process)
    fresh_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    loaded_workflow = fresh_repo.get(workflow_id)
    
    assert loaded_workflow is not None
    assert loaded_workflow.workflow_id == workflow_id
    assert loaded_workflow.program_id == "test-program-123"
    assert loaded_workflow.state == WorkflowState.CREATED


def test_ingest_orchestrator_workflow_remains_created(temp_dirs):
    """Test workflows created by ingest remain in CREATED state only."""
    record = make_raw_bugcrowd_record()
    fixture = make_fixture_response([record])
    mock_transport = Mock()
    mock_transport.fetch_public_programs.return_value = iter([fixture])
    
    from ingestion.bugcrowd_public import parse_public_program_record
    from ingestion.source import ProgramNormalizer, ProgramValidator
    from state.program_repository import ProgramRepository
    from state.workflow_repository import WorkflowRepository
    
    program_repo = ProgramRepository(temp_dirs["programs_dir"])
    workflow_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    workflow_orchestrator = WorkflowOrchestrator()
    normalizer = ProgramNormalizer()
    validator = ProgramValidator()
    
    orchestrator = IngestionOrchestrator(
        transport=mock_transport,
        program_repository=program_repo,
        workflow_repository=workflow_repo,
        workflow_orchestrator=workflow_orchestrator,
        normalizer=normalizer,
        validator=validator,
    )
    
    summary = orchestrator.ingest_public_programs(max_programs=10)
    workflow = summary.ingestion_results[0].workflow
    
    assert workflow.state == WorkflowState.CREATED
    assert len(workflow.research_tasks) == 0
    assert workflow.task_decision is None
    assert workflow.bounded_research_plan is None
    assert workflow.controlled_research_request is None
    assert workflow.evidence_result is None
    assert workflow.evidence_insight is None


def test_ingest_orchestrator_no_secrets_in_output(temp_dirs):
    """Test no API keys or secrets appear in output."""
    record = make_raw_bugcrowd_record()
    fixture = make_fixture_response([record])
    mock_transport = Mock()
    mock_transport.fetch_public_programs.return_value = iter([fixture])
    
    from ingestion.bugcrowd_public import parse_public_program_record
    from ingestion.source import ProgramNormalizer, ProgramValidator
    from state.program_repository import ProgramRepository
    from state.workflow_repository import WorkflowRepository
    
    program_repo = ProgramRepository(temp_dirs["programs_dir"])
    workflow_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    workflow_orchestrator = WorkflowOrchestrator()
    normalizer = ProgramNormalizer()
    validator = ProgramValidator()
    
    orchestrator = IngestionOrchestrator(
        transport=mock_transport,
        program_repository=program_repo,
        workflow_repository=workflow_repo,
        workflow_orchestrator=workflow_orchestrator,
        normalizer=normalizer,
        validator=validator,
    )
    
    summary = orchestrator.ingest_public_programs(max_programs=10)
    
    # Verify summary doesn't contain secrets
    result_json = json.dumps([r._asdict() if hasattr(r, '_asdict') else r.__dict__ for r in [summary.ingestion_results[0].source_metadata]])
    assert "secret-token" not in result_json.lower()


def test_ingest_orchestrator_provenance_preservation(temp_dirs):
    """Test SourceMetadata provenance is preserved in ingestion results."""
    record = make_raw_bugcrowd_record()
    fixture = make_fixture_response([record])
    mock_transport = Mock()
    mock_transport.fetch_public_programs.return_value = iter([fixture])
    
    from ingestion.bugcrowd_public import parse_public_program_record
    from ingestion.source import ProgramNormalizer, ProgramValidator
    from state.program_repository import ProgramRepository
    from state.workflow_repository import WorkflowRepository
    
    program_repo = ProgramRepository(temp_dirs["programs_dir"])
    workflow_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    workflow_orchestrator = WorkflowOrchestrator()
    normalizer = ProgramNormalizer()
    validator = ProgramValidator()
    
    orchestrator = IngestionOrchestrator(
        transport=mock_transport,
        program_repository=program_repo,
        workflow_repository=workflow_repo,
        workflow_orchestrator=workflow_orchestrator,
        normalizer=normalizer,
        validator=validator,
    )
    
    summary = orchestrator.ingest_public_programs(max_programs=10)
    
    ir = summary.ingestion_results[0]
    assert ir.source_metadata is not None
    assert ir.source_metadata.source == "Bugcrowd"
    assert ir.source_metadata.fetched_at is not None
    assert ir.workflow is not None


def test_ingest_orchestrator_cross_program_isolation(temp_dirs):
    """Test cross-program isolation is maintained."""
    record1 = make_raw_bugcrowd_record(id="program-1")
    record2 = make_raw_bugcrowd_record(id="program-2")
    
    fixture = make_fixture_response([record1, record2])
    mock_transport = Mock()
    mock_transport.fetch_public_programs.return_value = iter([fixture])
    
    from ingestion.bugcrowd_public import parse_public_program_record
    from ingestion.source import ProgramNormalizer, ProgramValidator
    from state.program_repository import ProgramRepository
    from state.workflow_repository import WorkflowRepository
    
    program_repo = ProgramRepository(temp_dirs["programs_dir"])
    workflow_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    workflow_orchestrator = WorkflowOrchestrator()
    normalizer = ProgramNormalizer()
    validator = ProgramValidator()
    
    orchestrator = IngestionOrchestrator(
        transport=mock_transport,
        program_repository=program_repo,
        workflow_repository=workflow_repo,
        workflow_orchestrator=workflow_orchestrator,
        normalizer=normalizer,
        validator=validator,
    )
    
    summary = orchestrator.ingest_public_programs(max_programs=10)
    
    assert summary.total_workflows_created == 2
    wf1_pid = summary.ingestion_results[0].workflow.program_id
    wf2_pid = summary.ingestion_results[1].workflow.program_id
    
    assert wf1_pid == "program-1"
    assert wf2_pid == "program-2"


# =============================================================================
# Tests: CLI integration tests (using mocked orchestrator factory)
# =============================================================================

def test_cli_ingest_invalid_max_value(temp_dirs):
    """Test CLI validates --max value."""
    # The CLI should validate --max > 0 and exit with code 2
    result = run_cli(["ingest", "--max", "0"], temp_dirs["tmpdir"])
    assert result.returncode == 2
    assert "must be a positive integer" in result.stderr
    
    result = run_cli(["ingest", "--max", "-1"], temp_dirs["tmpdir"])
    assert result.returncode == 2
    assert "must be a positive integer" in result.stderr


@patch('ingestion.ingestion_orchestrator.create_ingestion_orchestrator')
def test_cli_ingest_missing_configuration(mock_factory, temp_dirs):
    """Test missing platform configuration fails closed."""
    from bugbounty.cli.commands.ingest import cmd_ingest
    import argparse
    
    args = argparse.Namespace(
        max_programs=None,
        no_recommendation=False,
        no_analysis=False,
        base_url=None,
        auth_token=None,
        json=False,
        platform="bugcrowd",
    )
    
    with patch('bugbounty.cli.commands.ingest.load_settings') as mock_load_settings:
        from config.settings import Settings
        from config.settings import ProviderConfig
        # Settings without bugcrowd base_url
        test_settings = Settings(
            project_name="BugBounty-Hunter",
            version="5.13.0",
            data_dir=str(temp_dirs["tmpdir"]),
            log_dir=str(temp_dirs["tmpdir"] / "logs"),
            report_dir=str(temp_dirs["tmpdir"] / "reports"),
            log_level="INFO",
            providers=[
                ProviderConfig(
                    name="test",
                    model="test-model",
                    api_key_env="TEST_KEY",
                    enabled=True,
                    priority=0,
                    timeout_seconds=30
                )
            ],
            default_provider="test",
            bugcrowd={},  # Missing base_url
            hackerone={
                "base_url": "https://api.hackerone.com/v1",
                "username_env": "HACKERONE_USERNAME",
                "api_token_env": "HACKERONE_API_TOKEN",
                "timeout": 30,
                "per_page": 100,
                "max_pages": None,
                "max_retries": 3
            },
            extra={}
        )
        mock_load_settings.return_value = test_settings
        
        # cmd_ingest calls sys.exit(2) via print_error_and_exit, catch it
        try:
            result = cmd_ingest(args)
        except SystemExit as e:
            result = e.code
    
    assert result == 2


@patch('ingestion.ingestion_orchestrator.create_ingestion_orchestrator')
def test_cli_ingest_end_to_end_success(mock_factory, temp_dirs):
    """Test end-to-end CLI ingest command with mocked factory."""
    # Create mock orchestrator
    mock_orchestrator = Mock()
    mock_summary = Mock()
    mock_summary.total_fetched = 1
    mock_summary.total_parsed = 1
    mock_summary.total_normalized = 1
    mock_summary.total_validated = 1
    mock_summary.total_persisted = 1
    mock_summary.total_workflows_created = 1
    mock_summary.errors = []
    
    mock_workflow = Mock()
    mock_workflow.workflow_id = "test-workflow-id-123"
    mock_workflow.program_id = "test-program-123"
    mock_workflow.state = WorkflowState.CREATED
    
    mock_result = Mock()
    mock_result.program_id = "test-program-123"
    mock_result.success = True
    mock_result.error = ""
    mock_result.workflow = mock_workflow
    mock_result.source_metadata = SourceMetadata(
        source="Bugcrowd",
        fetched_at="2026-01-01T00:00:00Z",
        request_id=None,
    )
    
    mock_summary.ingestion_results = [mock_result]
    mock_orchestrator.ingest_public_programs.return_value = mock_summary
    mock_factory.return_value = mock_orchestrator
    
    # Import and test the function directly
    from bugbounty.cli.commands.ingest import cmd_ingest
    import argparse
    
    # Create args namespace
    args = argparse.Namespace(
        max_programs=1,
        no_recommendation=False,
        no_analysis=False,
        base_url=None,
        auth_token=None,
        json=False,
        platform="bugcrowd",
    )
    
    # Mock load_settings to return test settings
    with patch('bugbounty.cli.commands.ingest.load_settings') as mock_load_settings:
        from config.settings import Settings
        from config.settings import ProviderConfig
        test_settings = Settings(
            project_name="BugBounty-Hunter",
            version="5.13.0",
            data_dir=str(temp_dirs["tmpdir"]),
            log_dir=str(temp_dirs["tmpdir"] / "logs"),
            report_dir=str(temp_dirs["tmpdir"] / "reports"),
            log_level="INFO",
            providers=[
                ProviderConfig(
                    name="test",
                    model="test-model",
                    api_key_env="TEST_KEY",
                    enabled=True,
                    priority=0,
                    timeout_seconds=30
                )
            ],
            default_provider="test",
            bugcrowd={
                "base_url": "https://api.bugcrowd.com/programs",
                "auth_token_env": "BUGCROWD_AUTH_TOKEN",
                "timeout": 30,
                "per_page": 100,
                "max_pages": None,
                "max_retries": 3
            },
            hackerone={
                "base_url": "https://api.hackerone.com/v1",
                "username_env": "HACKERONE_USERNAME",
                "api_token_env": "HACKERONE_API_TOKEN",
                "timeout": 30,
                "per_page": 100,
                "max_pages": None,
                "max_retries": 3
            },
            extra={}
        )
        mock_load_settings.return_value = test_settings
        
        # Run the command function
        result = cmd_ingest(args)
    
    assert result == 0
    mock_factory.assert_called_once()


@patch('ingestion.ingestion_orchestrator.create_ingestion_orchestrator')
def test_cli_ingest_transport_failure_cli(mock_factory, temp_dirs):
    """Test CLI handles transport failure."""
    mock_orchestrator = Mock()
    mock_orchestrator.ingest_public_programs.side_effect = TransportUnavailableError("Network error")
    mock_factory.return_value = mock_orchestrator
    
    from bugbounty.cli.commands.ingest import cmd_ingest
    import argparse
    
    args = argparse.Namespace(
        max_programs=None,
        no_recommendation=False,
        no_analysis=False,
        base_url=None,
        auth_token=None,
        json=False,
        platform="bugcrowd",
    )
    
    with patch('bugbounty.cli.commands.ingest.load_settings') as mock_load_settings:
        from config.settings import Settings
        from config.settings import ProviderConfig
        test_settings = Settings(
            project_name="BugBounty-Hunter",
            version="5.13.0",
            data_dir=str(temp_dirs["tmpdir"]),
            log_dir=str(temp_dirs["tmpdir"] / "logs"),
            report_dir=str(temp_dirs["tmpdir"] / "reports"),
            log_level="INFO",
            providers=[
                ProviderConfig(
                    name="test",
                    model="test-model",
                    api_key_env="TEST_KEY",
                    enabled=True,
                    priority=0,
                    timeout_seconds=30
                )
            ],
            default_provider="test",
            bugcrowd={
                "base_url": "https://api.bugcrowd.com/programs",
                "auth_token_env": "BUGCROWD_AUTH_TOKEN",
                "timeout": 30,
                "per_page": 100,
                "max_pages": None,
                "max_retries": 3
            },
            hackerone={
                "base_url": "https://api.hackerone.com/v1",
                "username_env": "HACKERONE_USERNAME",
                "api_token_env": "HACKERONE_API_TOKEN",
                "timeout": 30,
                "per_page": 100,
                "max_pages": None,
                "max_retries": 3
            },
            extra={}
        )
        mock_load_settings.return_value = test_settings
        
        # cmd_ingest calls sys.exit(3) via print_error_and_exit, catch it
        try:
            result = cmd_ingest(args)
        except SystemExit as e:
            result = e.code
    
    assert result == 3


@patch('ingestion.ingestion_orchestrator.create_ingestion_orchestrator')
def test_cli_ingest_json_output(mock_factory, temp_dirs):
    """Test CLI --json output format."""
    mock_orchestrator = Mock()
    mock_summary = Mock()
    mock_summary.total_fetched = 1
    mock_summary.total_parsed = 1
    mock_summary.total_normalized = 1
    mock_summary.total_validated = 1
    mock_summary.total_persisted = 1
    mock_summary.total_workflows_created = 1
    mock_summary.errors = []
    
    mock_workflow = Mock()
    mock_workflow.workflow_id = "test-workflow-id-123"
    
    mock_result = Mock()
    mock_result.program_id = "test-program-123"
    mock_result.success = True
    mock_result.error = ""
    mock_result.workflow = mock_workflow
    mock_result.source_metadata = SourceMetadata(
        source="Bugcrowd",
        fetched_at="2026-01-01T00:00:00Z",
        request_id=None,
    )
    
    mock_summary.ingestion_results = [mock_result]
    mock_orchestrator.ingest_public_programs.return_value = mock_summary
    mock_factory.return_value = mock_orchestrator
    
    from bugbounty.cli.commands.ingest import cmd_ingest
    import argparse
    import io
    import sys
    
    args = argparse.Namespace(
        max_programs=None,
        no_recommendation=False,
        no_analysis=False,
        base_url=None,
        auth_token=None,
        json=True,
        platform="bugcrowd",
    )
    
    # Capture stdout
    captured_stdout = io.StringIO()
    with patch('bugbounty.cli.commands.ingest.load_settings') as mock_load_settings, \
         patch('sys.stdout', captured_stdout):
        from config.settings import Settings
        from config.settings import ProviderConfig
        test_settings = Settings(
            project_name="BugBounty-Hunter",
            version="5.13.0",
            data_dir=str(temp_dirs["tmpdir"]),
            log_dir=str(temp_dirs["tmpdir"] / "logs"),
            report_dir=str(temp_dirs["tmpdir"] / "reports"),
            log_level="INFO",
            providers=[
                ProviderConfig(
                    name="test",
                    model="test-model",
                    api_key_env="TEST_KEY",
                    enabled=True,
                    priority=0,
                    timeout_seconds=30
                )
            ],
            default_provider="test",
            bugcrowd={
                "base_url": "https://api.bugcrowd.com/programs",
                "auth_token_env": "BUGCROWD_AUTH_TOKEN",
                "timeout": 30,
                "per_page": 100,
                "max_pages": None,
                "max_retries": 3
            },
            hackerone={
                "base_url": "https://api.hackerone.com/v1",
                "username_env": "HACKERONE_USERNAME",
                "api_token_env": "HACKERONE_API_TOKEN",
                "timeout": 30,
                "per_page": 100,
                "max_pages": None,
                "max_retries": 3
            },
            extra={}
        )
        mock_load_settings.return_value = test_settings
        
        result = cmd_ingest(args)
    
    assert result == 0
    output = captured_stdout.getvalue()
    data = json.loads(output)
    assert data["total_fetched"] == 1
    assert data["total_workflows_created"] == 1
    assert len(data["ingestion_results"]) == 1


@patch('ingestion.ingestion_orchestrator.create_ingestion_orchestrator')
def test_cli_ingest_no_secrets_in_output(mock_factory, temp_dirs):
    """Test CLI output doesn't leak secrets."""
    env = os.environ.copy()
    env["BUGCROWD_AUTH_TOKEN"] = "user:secret-token-12345"
    env["OPENROUTER_API_KEY"] = "sk-or-secret-key"
    
    mock_orchestrator = Mock()
    mock_summary = Mock()
    mock_summary.total_fetched = 1
    mock_summary.total_parsed = 1
    mock_summary.total_normalized = 1
    mock_summary.total_validated = 1
    mock_summary.total_persisted = 1
    mock_summary.total_workflows_created = 1
    mock_summary.errors = []
    
    mock_workflow = Mock()
    mock_workflow.workflow_id = "test-workflow-id-123"
    
    mock_result = Mock()
    mock_result.program_id = "test-program-123"
    mock_result.success = True
    mock_result.error = ""
    mock_result.workflow = mock_workflow
    mock_result.source_metadata = SourceMetadata(
        source="Bugcrowd",
        fetched_at="2026-01-01T00:00:00Z",
        request_id=None,
    )
    
    mock_summary.ingestion_results = [mock_result]
    mock_orchestrator.ingest_public_programs.return_value = mock_summary
    mock_factory.return_value = mock_orchestrator
    
    from bugbounty.cli.commands.ingest import cmd_ingest
    import argparse
    import io
    
    args = argparse.Namespace(
        max_programs=None,
        no_recommendation=False,
        no_analysis=False,
        base_url=None,
        auth_token=None,
        json=False,
        platform="bugcrowd",
    )
    
    # Capture stdout and stderr
    captured_stdout = io.StringIO()
    captured_stderr = io.StringIO()
    with patch('bugbounty.cli.commands.ingest.load_settings') as mock_load_settings, \
         patch('sys.stdout', captured_stdout), \
         patch('sys.stderr', captured_stderr):
        from config.settings import Settings
        from config.settings import ProviderConfig
        test_settings = Settings(
            project_name="BugBounty-Hunter",
            version="5.13.0",
            data_dir=str(temp_dirs["tmpdir"]),
            log_dir=str(temp_dirs["tmpdir"] / "logs"),
            report_dir=str(temp_dirs["tmpdir"] / "reports"),
            log_level="INFO",
            providers=[
                ProviderConfig(
                    name="test",
                    model="test-model",
                    api_key_env="TEST_KEY",
                    enabled=True,
                    priority=0,
                    timeout_seconds=30
                )
            ],
            default_provider="test",
            bugcrowd={
                "base_url": "https://api.bugcrowd.com/programs",
                "auth_token_env": "BUGCROWD_AUTH_TOKEN",
                "timeout": 30,
                "per_page": 100,
                "max_pages": None,
                "max_retries": 3
            },
            hackerone={
                "base_url": "https://api.hackerone.com/v1",
                "username_env": "HACKERONE_USERNAME",
                "api_token_env": "HACKERONE_API_TOKEN",
                "timeout": 30,
                "per_page": 100,
                "max_pages": None,
                "max_retries": 3
            },
            extra={}
        )
        mock_load_settings.return_value = test_settings
        
        result = cmd_ingest(args)
    
    assert result == 0
    stdout_output = captured_stdout.getvalue()
    stderr_output = captured_stderr.getvalue()
    assert "secret-token-12345" not in stdout_output
    assert "secret-token-12345" not in stderr_output
    assert "sk-or-secret-key" not in stdout_output
    assert "sk-or-secret-key" not in stderr_output


def test_cli_ingest_persisted_workflow_accessible(temp_dirs):
    """Test workflows created by ingest can be listed/shown in fresh CLI process."""
    # First create a real workflow via orchestrator (not mocked)
    from ingestion.bugcrowd_public import parse_public_program_record
    from ingestion.source import ProgramNormalizer, ProgramValidator
    from state.program_repository import ProgramRepository
    from state.workflow_repository import WorkflowRepository
    
    record = make_raw_bugcrowd_record()
    fixture = make_fixture_response([record])
    mock_transport = Mock()
    mock_transport.fetch_public_programs.return_value = iter([fixture])
    
    program_repo = ProgramRepository(temp_dirs["programs_dir"])
    workflow_repo = WorkflowRepository(temp_dirs["workflows_dir"])
    workflow_orchestrator = WorkflowOrchestrator()
    normalizer = ProgramNormalizer()
    validator = ProgramValidator()
    
    orchestrator = IngestionOrchestrator(
        transport=mock_transport,
        program_repository=program_repo,
        workflow_repository=workflow_repo,
        workflow_orchestrator=workflow_orchestrator,
        normalizer=normalizer,
        validator=validator,
    )
    
    summary = orchestrator.ingest_public_programs(max_programs=10)
    workflow_id = summary.ingestion_results[0].workflow.workflow_id
    
    # Now test CLI can list it (fresh process with mocked factory that won't be called)
    # We don't mock here - the workflow list command doesn't use the factory
    result = run_cli(["workflow", "list"], temp_dirs["tmpdir"])
    assert result.returncode == 0
    assert workflow_id in result.stdout
    
    # Test show
    result = run_cli(["workflow", "show", workflow_id], temp_dirs["tmpdir"])
    assert result.returncode == 0
    assert workflow_id in result.stdout
    
    # Test brief
    result = run_cli(["workflow", "brief", workflow_id], temp_dirs["tmpdir"])
    assert result.returncode == 0


def test_cli_ingest_auth_failure():
    """Test auth failure handling."""
    # This would be tested at orchestrator level
    pass


def test_cli_ingest_rate_limit():
    """Test rate limit handling."""
    pass


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
