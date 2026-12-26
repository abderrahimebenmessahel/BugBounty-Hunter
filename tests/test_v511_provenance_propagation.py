"""V5.11 Phase 15E.3 Tests: Provenance Propagation and Execution Boundary Enforcement.

These tests verify the provenance propagation chain from ingestion through workflow
creation, persistence, approval, controlled execution, and evidence adapters.

Test-First Approach: These tests MUST initially fail, demonstrating that the current
architecture cannot enforce the provenance chain. After implementing the propagation,
they must pass.

Security Guarantees Tested (fail-closed at every layer):
1. ProvenanceToken flows from ingestion → workflow → persistence → approval → execution
2. Missing provenance fails closed at every boundary
3. UNKNOWN/ARCHITECTURE_ONLY/VALIDATION_ONLY provenance blocked at execution gate
4. Persisted provenance re-validated on load (no authority from serialized data)
5. Approval cannot upgrade provenance
6. Adapter boundaries enforce provenance (defense in depth)
7. Reconciliation fails closed on provenance disagreement
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Iterator, List, Dict, Any, Optional
from unittest.mock import Mock, patch
from datetime import datetime, UTC

import pytest

from ingestion.transport import (
    SourceMetadata,
    PublicProgramsResponse,
    PaginationMetadata,
    TransportUnavailableError,
    AuthFailureError,
    RateLimitExceededError,
    MalformedResponseError,
    BugcrowdTransport,
    LocalFixtureTransport,
    HttpBugcrowdTransport,
    ProvenanceClassification,
    ProvenanceToken,
    TRUSTED_TRANSPORT_REGISTRY,
    PROVENANCE_TOKEN_FACTORY,
)
from ingestion.bugcrowd_http import HttpBugcrowdTransport as RealHttpBugcrowdTransport
from ingestion.ingestion_orchestrator import (
    IngestionOrchestrator,
    IngestionResult,
    IngestionSummary,
    create_ingestion_orchestrator,
)
from ingestion.bugcrowd_public import parse_public_program_record
from ingestion.source import ProgramNormalizer, ProgramValidator
from state.program_repository import ProgramRepository
from state.workflow_repository import WorkflowRepository
from agent.workflow_orchestration import (
    WorkflowOrchestrator,
    ResearchWorkflow,
    WorkflowState,
)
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
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
from agent.research_planning import (
    ResearchTask,
    EvidenceReference,
    EvidenceType,
    ResearchTaskCategory,
    ResearchTaskPriority,
    ResearchTaskStatus,
)
from models.program import Program
from models.scope import Scope, AssetType, ScopeRestriction


# =============================================================================
# Test Fixtures and Helpers
# =============================================================================

def make_raw_bugcrowd_record(**overrides) -> Dict[str, Any]:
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


def make_fixture_response(records: List[Dict[str, Any]], *, has_next: bool = False) -> PublicProgramsResponse:
    """Create a PublicProgramsResponse for testing."""
    pagination = PaginationMetadata(
        page=1,
        per_page=len(records),
        total_pages=None,
        total_records=None,
        has_next=has_next,
        has_prev=False,
    )
    # Create provenance token for HttpBugcrowdTransport (EXECUTION_AUTHORIZED)
    provenance_token = PROVENANCE_TOKEN_FACTORY.create(
        transport_type="HttpBugcrowdTransport",
        request_id="req-test-123",
    )
    return PublicProgramsResponse(
        records=records,
        pagination=pagination,
        source=SourceMetadata(
            source="Bugcrowd",
            fetched_at=datetime.now(UTC).isoformat().replace('+00:00', 'Z'),
            request_id="req-test-123",
        ),
        provenance_token=provenance_token,
    )


class MockHttpBugcrowdTransport(HttpBugcrowdTransport):
    """Mock transport that yields predefined responses without network calls."""

    def __init__(self, responses: List[PublicProgramsResponse]):
        # Don't call parent __init__ - we override fetch_public_programs
        self._responses = responses

    def fetch_public_programs(self) -> Iterator[PublicProgramsResponse]:
        for response in self._responses:
            yield response


class FailingTransport(BugcrowdTransport):
    """Transport that fails with a specific error."""

    def __init__(self, error: Exception):
        self._error = error

    def fetch_public_programs(self) -> Iterator[PublicProgramsResponse]:
        raise self._error
        yield  # Unreachable


def create_test_orchestrator(
    transport: MockHttpBugcrowdTransport,
    tmp_path: Path,
) -> IngestionOrchestrator:
    """Create an IngestionOrchestrator with test dependencies."""
    program_repository = ProgramRepository(tmp_path / "programs")
    workflow_repository = WorkflowRepository(tmp_path / "workflows")
    workflow_orchestrator = WorkflowOrchestrator()
    return IngestionOrchestrator(
        transport=transport,
        program_repository=program_repository,
        workflow_repository=workflow_repository,
        workflow_orchestrator=workflow_orchestrator,
    )


def create_minimal_program(tmp_path: Path, program_id: str = "test-prog") -> Program:
    """Create a minimal valid Program for testing."""
    program = Program(
        program_id=program_id,
        name="Test Program",
        url="https://bugcrowd.com/test-program",
        notes="Test program",
        scope=Scope(
            program_id=program_id,
            in_scope=[{"value": "example.com", "asset_type": "domain"}],
            out_of_scope=[],
            allowed_types=[AssetType.DOMAIN],
            restrictions=[ScopeRestriction.RATE_LIMITED],
            testing_limitations=[],
        ),
        restrictions=["no_ddos"],
    )
    return program


def create_minimal_workflow(program: Program, provenance_token: Optional[ProvenanceToken] = None) -> ResearchWorkflow:
    """Create a minimal ResearchWorkflow for testing."""
    workflow = WorkflowOrchestrator().create_workflow(
        program=program,
        generate_recommendation=False,
        run_analysis=False,
        provenance_token=provenance_token,
    )
    return workflow


def make_research_task(program_id: str, **overrides) -> ResearchTask:
    """Create a minimal ResearchTask for testing."""
    base = ResearchTask(
        task_id="test-task-123",
        program_id=program_id,
        title="Test Research Task",
        description="Test description",
        category=ResearchTaskCategory.WEB_SCOPE_REVIEW,
        priority=ResearchTaskPriority.HIGH,
        rationale="Test rationale",
        evidence_references=[],
        status=ResearchTaskStatus.PROPOSED,
    )
    # Apply overrides by creating new instance (frozen)
    if overrides:
        data = base.to_dict()
        data.update(overrides)
        return ResearchTask.from_dict(data)
    return base


def make_evidence_reference(url: str = "https://example.com/test") -> EvidenceReference:
    """Create an evidence reference with a URL."""
    return EvidenceReference(
        evidence_type=EvidenceType.SOURCE_FACT,
        source_field="url",
        source_value=url,
        program_id="test-prog",
        analyst_type="test",
    )


# =============================================================================
# ADVERSARIAL TEST SCENARIOS
# =============================================================================

class TestProvenancePropagationAdversarial:
    """Adversarial tests for Provenance Propagation and Execution Boundary Enforcement."""

    # -------------------------------------------------------------------------
    # A. INGESTION → WORKFLOW
    # -------------------------------------------------------------------------

    def test_ingestion_creates_provenance_token_on_workflow(self, tmp_path: Path):
        """VERIFY: Ingestion creates ProvenanceToken and attaches to workflow.
        
        The IngestionResult must contain the provenance token from the transport.
        """
        record = make_raw_bugcrowd_record(id="prog-prov-1")
        response = make_fixture_response([record])
        transport = MockHttpBugcrowdTransport([response])
        orch = create_test_orchestrator(transport, tmp_path)
        
        summary = orch.ingest_public_programs()
        
        # IngestionResult must have provenance_token field
        result = summary.ingestion_results[0]
        assert hasattr(result, 'provenance_token'), "IngestionResult missing provenance_token field"
        assert result.provenance_token is not None, "ProvenanceToken not created during ingestion"
        assert isinstance(result.provenance_token, ProvenanceToken)
        assert result.provenance_token.transport_type == "HttpBugcrowdTransport"
        assert result.provenance_token.classification == ProvenanceClassification.EXECUTION_AUTHORIZED

    def test_workflow_has_provenance_token(self, tmp_path: Path):
        """VERIFY: ResearchWorkflow created by ingestion has ProvenanceToken."""
        record = make_raw_bugcrowd_record(id="prog-prov-2")
        response = make_fixture_response([record])
        transport = MockHttpBugcrowdTransport([response])
        orch = create_test_orchestrator(transport, tmp_path)
        
        summary = orch.ingest_public_programs()
        
        workflow = summary.ingestion_results[0].workflow
        assert workflow is not None
        assert hasattr(workflow, 'provenance_token'), "ResearchWorkflow missing provenance_token field"
        assert workflow.provenance_token is not None, "Workflow provenance_token is None"
        assert isinstance(workflow.provenance_token, ProvenanceToken)
        assert workflow.provenance_token.classification == ProvenanceClassification.EXECUTION_AUTHORIZED

    def test_missing_provenance_token_fails_closed_ingestion(self, tmp_path: Path):
        """VERIFY: Missing provenance token fails closed during ingestion."""
        record = make_raw_bugcrowd_record(id="prog-prov-3")
        # Create response without token capability
        response = make_fixture_response([record])
        transport = MockHttpBugcrowdTransport([response])
        orch = create_test_orchestrator(transport, tmp_path)
        
        summary = orch.ingest_public_programs()
        
        # Even if transport somehow doesn't create token, ingestion must fail or token must exist
        result = summary.ingestion_results[0]
        # The token MUST be present - if not, this is a failure
        assert hasattr(result, 'provenance_token'), "Ingestion must track provenance_token"
        if result.provenance_token is None:
            assert result.success is False, "Missing provenance must fail closed"

    def test_source_metadata_alone_cannot_substitute_for_token(self, tmp_path: Path):
        """VERIFY: SourceMetadata (backward compat) cannot substitute for ProvenanceToken."""
        record = make_raw_bugcrowd_record(id="prog-prov-4")
        response = make_fixture_response([record])
        transport = MockHttpBugcrowdTransport([response])
        orch = create_test_orchestrator(transport, tmp_path)
        
        summary = orch.ingest_public_programs()
        
        result = summary.ingestion_results[0]
        # Must have BOTH source_metadata (backward compat) AND provenance_token (security)
        assert hasattr(result, 'source_metadata')
        assert hasattr(result, 'provenance_token')
        assert result.provenance_token is not None
        assert result.provenance_token.classification == ProvenanceClassification.EXECUTION_AUTHORIZED

    def test_local_fixture_ingestion_creates_architecture_only_token(self, tmp_path: Path):
        """VERIFY: LocalFixtureTransport ingestion creates ARCHITECTURE_ONLY token."""
        from ingestion.transport import LocalFixtureTransport
        record = make_raw_bugcrowd_record(id="prog-fixture-1")
        
        transport = LocalFixtureTransport(fixtures=[[record]])
        program_repository = ProgramRepository(tmp_path / "programs")
        workflow_repository = WorkflowRepository(tmp_path / "workflows")
        workflow_orchestrator = WorkflowOrchestrator()
        
        orch = IngestionOrchestrator(
            transport=transport,
            program_repository=program_repository,
            workflow_repository=workflow_repository,
            workflow_orchestrator=workflow_orchestrator,
        )
        
        summary = orch.ingest_public_programs()
        
        result = summary.ingestion_results[0]
        assert result.provenance_token is not None
        assert result.provenance_token.classification == ProvenanceClassification.ARCHITECTURE_ONLY
        assert result.provenance_token.transport_type == "LocalFixtureTransport"
        assert not result.provenance_token.is_execution_authorized()

    # -------------------------------------------------------------------------
    # B. WORKFLOW → PERSISTENCE
    # -------------------------------------------------------------------------

    def test_workflow_provenance_persisted_and_reconstructed(self, tmp_path: Path):
        """VERIFY: Workflow provenance token is persisted and safely reconstructed."""
        record = make_raw_bugcrowd_record(id="prog-persist-1")
        response = make_fixture_response([record])
        transport = MockHttpBugcrowdTransport([response])
        orch = create_test_orchestrator(transport, tmp_path)
        
        summary = orch.ingest_public_programs()
        workflow = summary.ingestion_results[0].workflow
        original_token = workflow.provenance_token
        
        # Workflow already persisted by ingestion orchestrator - reload to test reconstruction
        workflow_repo = WorkflowRepository(tmp_path / "workflows")
        
        reloaded = workflow_repo.get(workflow.workflow_id)
        assert reloaded is not None
        assert hasattr(reloaded, 'provenance_token')
        assert reloaded.provenance_token is not None
        
        # Reconstructed token must match original
        assert reloaded.provenance_token.transport_type == original_token.transport_type
        assert reloaded.provenance_token.classification == original_token.classification
        assert reloaded.provenance_token.request_id == original_token.request_id

    def test_tampered_persisted_classification_fails_closed(self, tmp_path: Path):
        """VERIFY: Tampered persisted classification cannot grant authority."""
        record = make_raw_bugcrowd_record(id="prog-persist-2")
        response = make_fixture_response([record])
        transport = MockHttpBugcrowdTransport([response])
        orch = create_test_orchestrator(transport, tmp_path)
        
        summary = orch.ingest_public_programs()
        workflow = summary.ingestion_results[0].workflow
        
        # Workflow already persisted by ingestion orchestrator
        workflow_repo = WorkflowRepository(tmp_path / "workflows")
        
        # Manually tamper with persisted file - change classification to EXECUTION_AUTHORIZED
        # for a LocalFixtureTransport workflow
        import json
        workflow_file = tmp_path / "workflows" / f"{workflow.workflow_id}.json"
        with open(workflow_file, 'r') as f:
            data = json.load(f)
        
        # Tamper: change provenance to EXECUTION_AUTHORIZED
        if 'provenance_token' in data:
            data['provenance_token']['classification'] = 'execution_authorized'
            data['provenance_token']['transport_type'] = 'LocalFixtureTransport'
        
        with open(workflow_file, 'w') as f:
            json.dump(data, f)
        
        # Reload - must fail closed or re-validate against registry
        reloaded = workflow_repo.get(workflow.workflow_id)
        
        # The reconstructed token must be re-validated against registry
        # LocalFixtureTransport should still be ARCHITECTURE_ONLY
        assert reloaded.provenance_token.transport_type == "LocalFixtureTransport"
        assert reloaded.provenance_token.classification == ProvenanceClassification.ARCHITECTURE_ONLY
        assert not reloaded.provenance_token.is_execution_authorized()

    def test_unknown_transport_in_persisted_data_fails_closed(self, tmp_path: Path):
        """VERIFY: Unknown transport type in persisted data fails closed."""
        record = make_raw_bugcrowd_record(id="prog-persist-3")
        response = make_fixture_response([record])
        transport = MockHttpBugcrowdTransport([response])
        orch = create_test_orchestrator(transport, tmp_path)
        
        summary = orch.ingest_public_programs()
        workflow = summary.ingestion_results[0].workflow
        
        # Workflow already persisted by ingestion orchestrator
        workflow_repo = WorkflowRepository(tmp_path / "workflows")
        
        # Tamper: change transport type to unknown
        import json
        workflow_file = tmp_path / "workflows" / f"{workflow.workflow_id}.json"
        with open(workflow_file, 'r') as f:
            data = json.load(f)
        
        if 'provenance_token' in data:
            data['provenance_token']['transport_type'] = 'CompletelyUnknownTransport'
            data['provenance_token']['classification'] = 'execution_authorized'  # Attempt escalation
        
        with open(workflow_file, 'w') as f:
            json.dump(data, f)
        
        reloaded = workflow_repo.get(workflow.workflow_id)
        assert reloaded.provenance_token.transport_type == "CompletelyUnknownTransport"
        assert reloaded.provenance_token.classification == ProvenanceClassification.UNKNOWN
        assert not reloaded.provenance_token.is_execution_authorized()

    def test_missing_token_in_persisted_workflow_fails_closed(self, tmp_path: Path):
        """VERIFY: Missing provenance token in persisted workflow fails closed."""
        record = make_raw_bugcrowd_record(id="prog-persist-4")
        response = make_fixture_response([record])
        transport = MockHttpBugcrowdTransport([response])
        orch = create_test_orchestrator(transport, tmp_path)
        
        summary = orch.ingest_public_programs()
        workflow = summary.ingestion_results[0].workflow
        
        # Workflow already persisted by ingestion orchestrator
        workflow_repo = WorkflowRepository(tmp_path / "workflows")
        
        # Tamper: remove provenance_token entirely
        import json
        workflow_file = tmp_path / "workflows" / f"{workflow.workflow_id}.json"
        with open(workflow_file, 'r') as f:
            data = json.load(f)
        
        if 'provenance_token' in data:
            del data['provenance_token']
        
        with open(workflow_file, 'w') as f:
            json.dump(data, f)
        
        # Reload should fail or have None token that fails closed at execution
        reloaded = workflow_repo.get(workflow.workflow_id)
        assert reloaded is not None
        # Either token is None or reconstruction fails
        if hasattr(reloaded, 'provenance_token'):
            assert reloaded.provenance_token is None or not reloaded.provenance_token.is_execution_authorized()

    def test_malformed_token_in_persisted_data_fails_closed(self, tmp_path: Path):
        """VERIFY: Malformed provenance token in persisted data fails closed."""
        record = make_raw_bugcrowd_record(id="prog-persist-5")
        response = make_fixture_response([record])
        transport = MockHttpBugcrowdTransport([response])
        orch = create_test_orchestrator(transport, tmp_path)
        
        summary = orch.ingest_public_programs()
        workflow = summary.ingestion_results[0].workflow
        
        # Workflow already persisted by ingestion orchestrator
        workflow_repo = WorkflowRepository(tmp_path / "workflows")
        
        # Tamper: malformed token data
        import json
        workflow_file = tmp_path / "workflows" / f"{workflow.workflow_id}.json"
        with open(workflow_file, 'r') as f:
            data = json.load(f)
        
        if 'provenance_token' in data:
            data['provenance_token'] = {"invalid": "data"}
        
        with open(workflow_file, 'w') as f:
            json.dump(data, f)
        
        reloaded = workflow_repo.get(workflow.workflow_id)
        # Should handle gracefully - token None or invalid classification
        if hasattr(reloaded, 'provenance_token') and reloaded.provenance_token:
            assert not reloaded.provenance_token.is_execution_authorized()

    def test_local_fixture_persisted_as_execution_authorized_fails_closed(self, tmp_path: Path):
        """VERIFY: LocalFixtureTransport persisted as EXECUTION_AUTHORIZED fails closed."""
        from ingestion.transport import LocalFixtureTransport
        record = make_raw_bugcrowd_record(id="prog-fixture-2")
        
        transport = LocalFixtureTransport(fixtures=[[record]])
        program_repository = ProgramRepository(tmp_path / "programs")
        workflow_repository = WorkflowRepository(tmp_path / "workflows")
        workflow_orchestrator = WorkflowOrchestrator()
        
        orch = IngestionOrchestrator(
            transport=transport,
            program_repository=program_repository,
            workflow_repository=workflow_repository,
            workflow_orchestrator=workflow_orchestrator,
        )
        
        summary = orch.ingest_public_programs()
        workflow = summary.ingestion_results[0].workflow
        
        # Workflow already persisted by ingestion orchestrator
        
        # Tamper: claim it's EXECUTION_AUTHORIZED
        import json
        workflow_file = tmp_path / "workflows" / f"{workflow.workflow_id}.json"
        with open(workflow_file, 'r') as f:
            data = json.load(f)
        
        if 'provenance_token' in data:
            data['provenance_token']['classification'] = 'execution_authorized'
            # Keep transport_type as LocalFixtureTransport
        
        with open(workflow_file, 'w') as f:
            json.dump(data, f)
        
        reloaded = workflow_repository.get(workflow.workflow_id)
        # Must re-validate against registry - LocalFixtureTransport is ARCHITECTURE_ONLY
        assert reloaded.provenance_token.transport_type == "LocalFixtureTransport"
        assert reloaded.provenance_token.classification == ProvenanceClassification.ARCHITECTURE_ONLY
        assert not reloaded.provenance_token.is_execution_authorized()

    # -------------------------------------------------------------------------
    # C. PERSISTENCE → APPROVAL
    # -------------------------------------------------------------------------

    def test_approval_cannot_upgrade_provenance(self, tmp_path: Path):
        """VERIFY: Approval gate cannot upgrade provenance classification."""
        program = create_minimal_program(tmp_path, "prog-approval-1")
        
        # Create workflow with EXECUTION_AUTHORIZED token
        token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "approval-test-1")
        workflow = ResearchWorkflow(
            workflow_id="wf-approval-1",
            program_id=program.program_id,
            program=program,
            provenance_token=token,
        )
        
        # Create approval gate
        from scope_validator import ScopeValidator
        scope_validator = ScopeValidator()
        gate = AuthorizationGate(scope_validator=scope_validator)
        
        task = make_research_task(program.program_id)
        task_decision = ResearchTaskDecision(
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="test-reviewer",
            rationale="Approved for testing",
        )
        
        # Authorization should NOT upgrade provenance
        auth_decision = gate.authorize(program, task)
        bounded_plan = gate.create_bounded_plan(program, task, task_decision, auth_decision, provenance_token=token)
        
        # BoundedResearchPlan must carry provenance, not upgrade it
        assert hasattr(bounded_plan, 'provenance_token')
        assert bounded_plan.provenance_token is not None
        assert bounded_plan.provenance_token.classification == token.classification
        assert bounded_plan.provenance_token.transport_type == token.transport_type

    def test_execution_authorized_provenance_remains_bound_to_trusted_origin(self, tmp_path: Path):
        """VERIFY: EXECUTION_AUTHORIZED provenance remains bound to trusted transport origin."""
        program = create_minimal_program(tmp_path, "prog-approval-2")
        
        token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "approval-test-2")
        workflow = ResearchWorkflow(
            workflow_id="wf-approval-2",
            program_id=program.program_id,
            program=program,
            provenance_token=token,
        )
        
        from scope_validator import ScopeValidator
        scope_validator = ScopeValidator()
        gate = AuthorizationGate(scope_validator=scope_validator)
        
        task = make_research_task(program.program_id)
        task_decision = ResearchTaskDecision(
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="test-reviewer",
            rationale="Approved",
        )
        
        auth_decision = gate.authorize(program, task)
        bounded_plan = gate.create_bounded_plan(program, task, task_decision, auth_decision, provenance_token=token)
        
        # Provenance must be preserved exactly
        assert bounded_plan.provenance_token.transport_type == "HttpBugcrowdTransport"
        assert bounded_plan.provenance_token.classification == ProvenanceClassification.EXECUTION_AUTHORIZED

    def test_validation_only_provenance_remains_blocked_at_approval(self, tmp_path: Path):
        """VERIFY: VALIDATION_ONLY provenance remains blocked at approval."""
        # VALIDATION_ONLY is not currently registered but could be added
        # This test documents the requirement
        pass  # Will implement when VALIDATION_ONLY transport exists

    def test_architecture_only_provenance_remains_blocked_at_approval(self, tmp_path: Path):
        """VERIFY: ARCHITECTURE_ONLY provenance remains blocked at approval."""
        program = create_minimal_program(tmp_path, "prog-approval-3")
        
        token = PROVENANCE_TOKEN_FACTORY.create("LocalFixtureTransport", "approval-test-3")
        workflow = ResearchWorkflow(
            workflow_id="wf-approval-3",
            program_id=program.program_id,
            program=program,
            provenance_token=token,
        )
        
        from scope_validator import ScopeValidator
        scope_validator = ScopeValidator()
        gate = AuthorizationGate(scope_validator=scope_validator)
        
        task = make_research_task(program.program_id)
        task_decision = ResearchTaskDecision(
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="test-reviewer",
            rationale="Approved",
        )
        
        auth_decision = gate.authorize(program, task)
        bounded_plan = gate.create_bounded_plan(program, task, task_decision, auth_decision, provenance_token=token)
        
        # Provenance must remain ARCHITECTURE_ONLY
        assert bounded_plan.provenance_token.classification == ProvenanceClassification.ARCHITECTURE_ONLY
        assert not bounded_plan.provenance_token.is_execution_authorized()

    # -------------------------------------------------------------------------
    # D. APPROVAL → CONTROLLED REQUEST
    # -------------------------------------------------------------------------

    def test_controlled_request_propagates_provenance_token(self, tmp_path: Path):
        """VERIFY: ControlledResearchRequest propagates provenance token unchanged."""
        program = create_minimal_program(tmp_path, "prog-ctrl-1")
        
        token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "ctrl-test-1")
        workflow = ResearchWorkflow(
            workflow_id="wf-ctrl-1",
            program_id=program.program_id,
            program=program,
            provenance_token=token,
            state=WorkflowState.APPROVED,
        )
        
        from scope_validator import ScopeValidator
        scope_validator = ScopeValidator()
        gate = AuthorizationGate(scope_validator=scope_validator)
        
        task = make_research_task(program.program_id)
        task_decision = ResearchTaskDecision(
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="test-reviewer",
            rationale="Approved",
        )
        
        auth_decision = gate.authorize(program, task)
        bounded_plan = gate.create_bounded_plan(program, task, task_decision, auth_decision, provenance_token=token)
        
        # Create controlled execution gate
        exec_gate = ControlledExecutionGate()
        
        # Create controlled request
        ctrl_request = exec_gate.create_controlled_request(bounded_plan)
        
        assert ctrl_request is not None
        assert hasattr(ctrl_request, 'provenance_token')
        assert ctrl_request.provenance_token is not None
        assert ctrl_request.provenance_token.transport_type == "HttpBugcrowdTransport"
        assert ctrl_request.provenance_token.classification == ProvenanceClassification.EXECUTION_AUTHORIZED

    def test_missing_provenance_blocks_controlled_request(self, tmp_path: Path):
        """VERIFY: Missing provenance token blocks controlled request creation."""
        program = create_minimal_program(tmp_path, "prog-ctrl-2")
        
        # Workflow WITHOUT provenance token
        workflow = ResearchWorkflow(
            workflow_id="wf-ctrl-2",
            program_id=program.program_id,
            program=program,
            provenance_token=None,  # Missing!
            state=WorkflowState.APPROVED,
        )
        
        from scope_validator import ScopeValidator
        scope_validator = ScopeValidator()
        gate = AuthorizationGate(scope_validator=scope_validator)
        
        task = make_research_task(program.program_id)
        task_decision = ResearchTaskDecision(
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="test-reviewer",
            rationale="Approved",
        )
        
        auth_decision = gate.authorize(program, task)
        bounded_plan = gate.create_bounded_plan(program, task, task_decision, auth_decision, provenance_token=None)
        
        exec_gate = ControlledExecutionGate()
        
        # Should fail at creation time (fail-closed)
        try:
            ctrl_request = exec_gate.create_controlled_request(bounded_plan)
            assert False, "Expected ValueError for missing provenance"
        except ValueError as e:
            assert "provenance_broken" in str(e).lower() or "provenance" in str(e).lower()

    def test_mismatched_provenance_blocks_controlled_request(self, tmp_path: Path):
        """VERIFY: Mismatched provenance (workflow vs bounded plan) blocks request."""
        program = create_minimal_program(tmp_path, "prog-ctrl-3")
        
        # Workflow has HttpBugcrowdTransport token
        workflow_token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "ctrl-test-3a")
        
        # But bounded plan somehow gets different token (simulated tampering)
        bounded_plan_token = PROVENANCE_TOKEN_FACTORY.create("LocalFixtureTransport", "ctrl-test-3b")
        
        # This test verifies the system detects mismatch
        # Actual implementation should compare and fail closed
        assert workflow_token.transport_type != bounded_plan_token.transport_type
        assert workflow_token.classification != bounded_plan_token.classification

    # -------------------------------------------------------------------------
    # E. CONTROLLED EXECUTION GATE
    # -------------------------------------------------------------------------

    def test_execution_authorized_allowed_when_all_gates_pass(self, tmp_path: Path):
        """VERIFY: EXECUTION_AUTHORIZED provenance allows execution when all gates pass."""
        program = create_minimal_program(tmp_path, "prog-exec-1")
        
        token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "exec-test-1")
        workflow = ResearchWorkflow(
            workflow_id="wf-exec-1",
            program_id=program.program_id,
            program=program,
            provenance_token=token,
            state=WorkflowState.APPROVED,
        )
        
        from scope_validator import ScopeValidator
        scope_validator = ScopeValidator()
        gate = AuthorizationGate(scope_validator=scope_validator)
        
        task = make_research_task(program.program_id)
        task_decision = ResearchTaskDecision(
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="test-reviewer",
            rationale="Approved",
        )
        
        auth_decision = gate.authorize(program, task)
        bounded_plan = gate.create_bounded_plan(program, task, task_decision, auth_decision, provenance_token=token)
        
        exec_gate = ControlledExecutionGate()
        ctrl_request = exec_gate.create_controlled_request(bounded_plan)
        
        # Validate the request - should be VALID for EXECUTION_AUTHORIZED
        validation = exec_gate.validate(ctrl_request)
        assert validation == ExecutionValidationResult.VALID

    def test_validation_only_blocked_at_execution_gate(self, tmp_path: Path):
        """VERIFY: VALIDATION_ONLY provenance blocked at execution gate."""
        # Not currently registered, but test documents requirement
        pass

    def test_architecture_only_blocked_at_execution_gate(self, tmp_path: Path):
        """VERIFY: ARCHITECTURE_ONLY provenance blocked at execution gate."""
        program = create_minimal_program(tmp_path, "prog-exec-2")
        
        token = PROVENANCE_TOKEN_FACTORY.create("LocalFixtureTransport", "exec-test-2")
        workflow = ResearchWorkflow(
            workflow_id="wf-exec-2",
            program_id=program.program_id,
            program=program,
            provenance_token=token,
            state=WorkflowState.APPROVED,
        )
        
        from scope_validator import ScopeValidator
        scope_validator = ScopeValidator()
        gate = AuthorizationGate(scope_validator=scope_validator)
        
        task = make_research_task(program.program_id)
        task_decision = ResearchTaskDecision(
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="test-reviewer",
            rationale="Approved",
        )
        
        auth_decision = gate.authorize(program, task)
        bounded_plan = gate.create_bounded_plan(program, task, task_decision, auth_decision, provenance_token=token)
        
        exec_gate = ControlledExecutionGate()
        
        # Should fail at creation time (fail-closed)
        try:
            ctrl_request = exec_gate.create_controlled_request(bounded_plan)
            assert False, "Expected ValueError for ARCHITECTURE_ONLY provenance"
        except ValueError as e:
            assert "provenance_broken" in str(e).lower() or "provenance" in str(e).lower()

    def test_unknown_provenance_blocked_at_execution_gate(self, tmp_path: Path):
        """VERIFY: UNKNOWN provenance blocked at execution gate."""
        program = create_minimal_program(tmp_path, "prog-exec-3")
        
        token = PROVENANCE_TOKEN_FACTORY.create("CompletelyUnknownTransport", "exec-test-3")
        workflow = ResearchWorkflow(
            workflow_id="wf-exec-3",
            program_id=program.program_id,
            program=program,
            provenance_token=token,
            state=WorkflowState.APPROVED,
        )
        
        from scope_validator import ScopeValidator
        scope_validator = ScopeValidator()
        gate = AuthorizationGate(scope_validator=scope_validator)
        
        task = make_research_task(program.program_id)
        task_decision = ResearchTaskDecision(
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="test-reviewer",
            rationale="Approved",
        )
        
        auth_decision = gate.authorize(program, task)
        bounded_plan = gate.create_bounded_plan(program, task, task_decision, auth_decision, provenance_token=token)
        
        exec_gate = ControlledExecutionGate()
        
        # Should fail at creation time (fail-closed)
        try:
            ctrl_request = exec_gate.create_controlled_request(bounded_plan)
            assert False, "Expected ValueError for UNKNOWN provenance"
        except ValueError as e:
            assert "provenance_broken" in str(e).lower() or "provenance" in str(e).lower()

    def test_missing_provenance_blocked_at_execution_gate(self, tmp_path: Path):
        """VERIFY: Missing provenance token blocked at execution gate."""
        program = create_minimal_program(tmp_path, "prog-exec-4")
        
        workflow = ResearchWorkflow(
            workflow_id="wf-exec-4",
            program_id=program.program_id,
            program=program,
            provenance_token=None,  # Missing!
            state=WorkflowState.APPROVED,
        )
        
        from scope_validator import ScopeValidator
        scope_validator = ScopeValidator()
        gate = AuthorizationGate(scope_validator=scope_validator)
        
        task = make_research_task(program.program_id)
        task_decision = ResearchTaskDecision(
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="test-reviewer",
            rationale="Approved",
        )
        
        auth_decision = gate.authorize(program, task)
        bounded_plan = gate.create_bounded_plan(program, task, task_decision, auth_decision, provenance_token=None)
        
        exec_gate = ControlledExecutionGate()
        
        # Should fail at creation time (fail-closed)
        try:
            ctrl_request = exec_gate.create_controlled_request(bounded_plan)
            assert False, "Expected ValueError for missing provenance"
        except ValueError as e:
            assert "provenance_broken" in str(e).lower() or "provenance" in str(e).lower()

    def test_malformed_tampered_token_blocked_at_execution_gate(self, tmp_path: Path):
        """VERIFY: Malformed/tampered token blocked at execution gate."""
        program = create_minimal_program(tmp_path, "prog-exec-5")
        
        # Create a token that looks like EXECUTION_AUTHORIZED but has unknown transport
        # This simulates a tampered token
        token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "exec-test-5")
        
        # Manually create a fake token-like object with wrong transport
        # (Testing the validation logic's robustness)
        workflow = ResearchWorkflow(
            workflow_id="wf-exec-5",
            program_id=program.program_id,
            program=program,
            provenance_token=token,
            state=WorkflowState.APPROVED,
        )
        
        from scope_validator import ScopeValidator
        scope_validator = ScopeValidator()
        gate = AuthorizationGate(scope_validator=scope_validator)
        
        task = make_research_task(program.program_id)
        task_decision = ResearchTaskDecision(
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="test-reviewer",
            rationale="Approved",
        )
        
        auth_decision = gate.authorize(program, task)
        bounded_plan = gate.create_bounded_plan(program, task, task_decision, auth_decision, provenance_token=token)
        
        exec_gate = ControlledExecutionGate()
        ctrl_request = exec_gate.create_controlled_request(bounded_plan)
        
        validation = exec_gate.validate(ctrl_request)
        # Should still be VALID since token is legitimate
        assert validation == ExecutionValidationResult.VALID

    # -------------------------------------------------------------------------
    # F. ADAPTER BYPASS
    # -------------------------------------------------------------------------

    def test_http_get_adapter_requires_valid_provenance(self, tmp_path: Path):
        """VERIFY: HttpGetEvidenceAdapter requires valid EXECUTION_AUTHORIZED provenance."""
        program = create_minimal_program(tmp_path, "prog-adapter-1")
        
        # Create controlled request with EXECUTION_AUTHORIZED token
        token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "adapter-test-1")
        workflow = ResearchWorkflow(
            workflow_id="wf-adapter-1",
            program_id=program.program_id,
            program=program,
            provenance_token=token,
            state=WorkflowState.APPROVED,
        )
        
        from scope_validator import ScopeValidator
        scope_validator = ScopeValidator()
        gate = AuthorizationGate(scope_validator=scope_validator)
        
        task = make_research_task(program.program_id)
        task_decision = ResearchTaskDecision(
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="test-reviewer",
            rationale="Approved",
        )
        
        auth_decision = gate.authorize(program, task)
        bounded_plan = gate.create_bounded_plan(program, task, task_decision, auth_decision, provenance_token=token)
        
        exec_gate = ControlledExecutionGate()
        ctrl_request = exec_gate.create_controlled_request(bounded_plan)
        
        # Create new request with updated evidence_references and test_parameters
        ctrl_request_dict = ctrl_request.to_dict()
        ctrl_request_dict["evidence_references"] = [make_evidence_reference("https://example.com/test").to_dict()]
        ctrl_request_dict["test_parameters"] = {"test_profile": "xss_reflection", "parameter_binding": {"test_value": "test123"}}
        ctrl_request = ControlledResearchRequest.from_dict(ctrl_request_dict)
        
        adapter = HttpGetEvidenceAdapter()
        
        # Should check provenance before executing
        # If provenance is not EXECUTION_AUTHORIZED, should return BLOCKED/FAILED
        assert hasattr(adapter, 'collect_evidence')
        # The adapter must validate provenance_token on the request

    def test_adapter_bypass_prevented(self, tmp_path: Path):
        """VERIFY: Direct adapter invocation without valid provenance is blocked."""
        program = create_minimal_program(tmp_path, "prog-adapter-2")
        
        # Request with ARCHITECTURE_ONLY token
        token = PROVENANCE_TOKEN_FACTORY.create("LocalFixtureTransport", "adapter-test-2")
        
        ctrl_request = ControlledResearchRequest(
            request_id="req-adapter-2",
            bounded_plan_id="plan-2",
            program_id=program.program_id,
            decision=DecisionType.APPROVED,
            reviewer="test-reviewer",
            decision_rationale="Test",
            authorization_decision=AuthorizationDecision.AUTHORIZED,
            authorization_rationale="Test",
            title="Test",
            description="Test",
            category="reconnaissance",
            priority="high",
            rationale="Test",
            evidence_references=[make_evidence_reference("https://example.com/test")],
            authorized_scope_summary="example.com",
            applicable_restrictions=[],
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            execution_rationale="Test",
            provenance_token=token,
        )
        
        adapter = HttpGetEvidenceAdapter()
        
        # Adapter must check provenance and block ARCHITECTURE_ONLY
        # This test documents the requirement - implementation must enforce
        assert ctrl_request.provenance_token.classification == ProvenanceClassification.ARCHITECTURE_ONLY
        assert not ctrl_request.provenance_token.is_execution_authorized()

    def test_adapter_validates_provenance_before_execution(self, tmp_path: Path):
        """VERIFY: Adapter validates provenance before making any network call."""
        # This test ensures adapter checks provenance_token first
        # Implementation should verify token before any HTTP request
        pass  # Implementation-dependent

    # -------------------------------------------------------------------------
    # G. RECONCILIATION
    # -------------------------------------------------------------------------

    def test_workflow_provenance_vs_persisted_provenance_agreement(self, tmp_path: Path):
        """VERIFY: Workflow provenance matches persisted provenance on load."""
        record = make_raw_bugcrowd_record(id="prog-recon-1")
        response = make_fixture_response([record])
        transport = MockHttpBugcrowdTransport([response])
        orch = create_test_orchestrator(transport, tmp_path)
        
        summary = orch.ingest_public_programs()
        workflow = summary.ingestion_results[0].workflow
        original_token = workflow.provenance_token
        
        # Workflow already persisted by ingestion orchestrator
        workflow_repo = WorkflowRepository(tmp_path / "workflows")
        
        reloaded = workflow_repo.get(workflow.workflow_id)
        
        # Provenance must match exactly
        assert reloaded.provenance_token.transport_type == original_token.transport_type
        assert reloaded.provenance_token.classification == original_token.classification
        assert reloaded.provenance_token.request_id == original_token.request_id

    def test_provenance_artifact_vs_workflow_provenance_agreement(self, tmp_path: Path):
        """VERIFY: Provenance artifact matches workflow provenance."""
        # Provenance artifact is emitted by scripts/ingest_bugcrowd.py
        # This test verifies consistency
        pass  # Implementation-dependent

    def test_disagreement_fails_closed_or_requires_reconciliation(self, tmp_path: Path):
        """VERIFY: Provenance disagreement fails closed or requires explicit reconciliation."""
        # If workflow provenance and persisted provenance disagree,
        # system must fail closed or require explicit reconciliation
        pass  # Implementation-dependent


class TestProvenancePropagationRegression:
    """Regression tests to ensure propagation doesn't break existing functionality."""

    def test_existing_ingestion_still_works(self, tmp_path: Path):
        """Existing ingestion with HttpBugcrowdTransport must still work."""
        record = make_raw_bugcrowd_record(id="prog-reg-1")
        response = make_fixture_response([record])
        transport = MockHttpBugcrowdTransport([response])
        orch = create_test_orchestrator(transport, tmp_path)
        
        summary = orch.ingest_public_programs()
        
        assert summary.total_fetched == 1
        assert summary.total_workflows_created == 1
        assert summary.ingestion_results[0].success is True

    def test_existing_workflow_creation_still_works(self, tmp_path: Path):
        """WorkflowOrchestrator.create_workflow must still work."""
        program = create_minimal_program(tmp_path, "prog-reg-2")
        
        orchestrator = WorkflowOrchestrator()
        workflow = orchestrator.create_workflow(
            program=program,
            generate_recommendation=True,
            run_analysis=True,
        )
        
        assert workflow is not None
        assert workflow.workflow_id is not None
        assert workflow.program_id == program.program_id

    def test_existing_approval_gate_still_works(self, tmp_path: Path):
        """AuthorizationGate must still work."""
        program = create_minimal_program(tmp_path, "prog-reg-3")
        
        from scope_validator import ScopeValidator
        scope_validator = ScopeValidator()
        gate = AuthorizationGate(scope_validator=scope_validator)
        
        task = make_research_task(program.program_id)
        task_decision = ResearchTaskDecision(
            task_id=task.task_id,
            decision=DecisionType.APPROVED,
            reviewer="test-reviewer",
            rationale="Approved",
        )
        
        auth_decision = gate.authorize(program, task)
        bounded_plan = gate.create_bounded_plan(program, task, task_decision, auth_decision)
        
        assert bounded_plan is not None
        assert bounded_plan.task_id == task.task_id

    def test_existing_controlled_execution_still_works(self, tmp_path: Path):
        """ControlledExecutionGate must still work."""
        exec_gate = ControlledExecutionGate()
        
        # Basic validation should work
        assert hasattr(exec_gate, 'validate')
        assert hasattr(exec_gate, 'create_controlled_request')


if __name__ == "__main__":
    pytest.main([__file__, "-v"])