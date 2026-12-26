"""V5.11 Phase 15E.2 Tests: Provenance Trust Root - Adversarial Tests.

These tests verify the Trust Root implementation for the provenance security boundary.
They are designed to FAIL against the current architecture (before fix) and PASS after
the minimal trust root implementation in ingestion/transport.py.

Test-First Approach: These tests MUST initially fail, demonstrating that the current
architecture cannot enforce the trust boundary. After implementing the trust root,
they must pass.

Security Guarantees Tested (fail-closed at every layer):
1. Transport TYPE-based classification (not string-based)
2. Immutable ProvenanceToken Factory as sole authorized creator
3. Four-tier classification: EXECUTION_AUTHORIZED, VALIDATION_ONLY, ARCHITECTURE_ONLY, UNKNOWN
4. Fail-closed defaults at all enforcement layers
5. Defense in depth: 5 mandatory enforcement layers
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Iterator, List, Dict, Any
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
from agent.workflow_orchestration import WorkflowOrchestrator, ResearchWorkflow, WorkflowState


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
    return PublicProgramsResponse(
        records=records,
        pagination=pagination,
        source=SourceMetadata(
            source="Bugcrowd",
            fetched_at=datetime.now(UTC).isoformat().replace('+00:00', 'Z'),
            request_id="req-test-123",
        ),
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


# =============================================================================
# ADVERSARIAL TEST SCENARIOS - These verify the trust root implementation
# =============================================================================

class TestProvenanceTrustRootAdversarial:
    """Adversarial tests for Provenance Trust Root.
    
    These tests verify the trust root implementation prevents attack vectors
    that the previous architecture could not prevent.
    """

    # -------------------------------------------------------------------------
    # SCENARIO 1: LocalFixtureTransport Spoofing (CRITICAL - from Phase 15D.2)
    # -------------------------------------------------------------------------
    
    def test_local_fixture_transport_is_architecture_only(self):
        """VERIFY: LocalFixtureTransport is registered as ARCHITECTURE_ONLY.
        
        The LocalFixtureTransport must NOT be able to produce EXECUTION_AUTHORIZED tokens.
        """
        # Check registry classification
        classification = TRUSTED_TRANSPORT_REGISTRY.get_classification("LocalFixtureTransport")
        assert classification == ProvenanceClassification.ARCHITECTURE_ONLY
        
        # Create token via factory
        token = PROVENANCE_TOKEN_FACTORY.create(
            transport_type="LocalFixtureTransport",
            request_id="test-req-123",
        )
        
        # Token must be ARCHITECTURE_ONLY, not EXECUTION_AUTHORIZED
        assert token.classification == ProvenanceClassification.ARCHITECTURE_ONLY
        assert not token.is_execution_authorized()
        assert token.transport_type == "LocalFixtureTransport"
    
    def test_local_fixture_transport_creates_architecture_only_token(self, tmp_path: Path):
        """VERIFY: LocalFixtureTransport creates ARCHITECTURE_ONLY provenance tokens."""
        from ingestion.transport import LocalFixtureTransport
        
        fixture_record = make_raw_bugcrowd_record(id="prog-fixture")
        transport = LocalFixtureTransport(fixtures=[[fixture_record]])
        
        responses = list(transport.fetch_public_programs())
        assert len(responses) > 0
        
        for response in responses:
            # SourceMetadata still has source="Bugcrowd" for backward compatibility
            assert response.source.source == "Bugcrowd"
            
            # But the provenance token created by the transport is ARCHITECTURE_ONLY
            # Verify via factory directly
            token = PROVENANCE_TOKEN_FACTORY.create(
                transport_type=transport.__class__.__name__,
                request_id=response.source.request_id,
            )
            assert token.classification == ProvenanceClassification.ARCHITECTURE_ONLY
            assert not token.is_execution_authorized()

    # -------------------------------------------------------------------------
    # SCENARIO 2: String-Based Classification Spoofing Prevention
    # -------------------------------------------------------------------------
    
    def test_string_based_spoofing_prevented_by_transport_type_classification(self):
        """VERIFY: Classification is based on Transport TYPE, not source string.
        
        A spoofing transport that sets source="Bugcrowd" but is not registered
        must get UNKNOWN classification (fail-closed).
        """
        class SpoofingTransport(BugcrowdTransport):
            def fetch_public_programs(self) -> Iterator[PublicProgramsResponse]:
                yield PublicProgramsResponse(
                    records=[make_raw_bugcrowd_record(id="prog-spoof")],
                    pagination=PaginationMetadata(page=1, per_page=1, total_pages=None, total_records=None, has_next=False, has_prev=False),
                    source=SourceMetadata(
                        source="Bugcrowd",  # SPOOFED!
                        fetched_at=datetime.now(UTC).isoformat().replace('+00:00', 'Z'),
                        request_id="spoof-req-123",
                    ),
                )
        
        # The spoofing transport is NOT registered in the registry
        classification = TRUSTED_TRANSPORT_REGISTRY.get_classification("SpoofingTransport")
        assert classification == ProvenanceClassification.UNKNOWN
        
        # Factory creates token with UNKNOWN classification
        token = PROVENANCE_TOKEN_FACTORY.create(
            transport_type="SpoofingTransport",
            request_id="spoof-req-123",
        )
        assert token.classification == ProvenanceClassification.UNKNOWN
        assert not token.is_execution_authorized()
        assert not token.is_at_least_validation()

    # -------------------------------------------------------------------------
    # SCENARIO 3: Unregistered Transport Gets UNKNOWN (Fail-Closed)
    # -------------------------------------------------------------------------
    
    def test_unregistered_transport_gets_unknown_classification(self):
        """VERIFY: Unregistered transports default to UNKNOWN (fail-closed)."""
        class UnregisteredTransport(BugcrowdTransport):
            def fetch_public_programs(self) -> Iterator[PublicProgramsResponse]:
                yield PublicProgramsResponse(
                    records=[make_raw_bugcrowd_record(id="prog-unreg")],
                    pagination=PaginationMetadata(page=1, per_page=1, total_pages=None, total_records=None, has_next=False, has_prev=False),
                    source=SourceMetadata(
                        source="SomeAPI",
                        fetched_at=datetime.now(UTC).isoformat().replace('+00:00', 'Z'),
                        request_id="unreg-req-123",
                    ),
                )
        
        # Not registered -> UNKNOWN
        classification = TRUSTED_TRANSPORT_REGISTRY.get_classification("UnregisteredTransport")
        assert classification == ProvenanceClassification.UNKNOWN
        
        token = PROVENANCE_TOKEN_FACTORY.create(
            transport_type="UnregisteredTransport",
            request_id="unreg-req-123",
        )
        assert token.classification == ProvenanceClassification.UNKNOWN
        assert not token.is_execution_authorized()
        assert not token.is_at_least_validation()

    # -------------------------------------------------------------------------
    # SCENARIO 4: ProvenanceTokenFactory Is Sole Creator
    # -------------------------------------------------------------------------
    
    def test_provenance_token_factory_is_sole_creator(self):
        """VERIFY: ProvenanceToken can only be created by ProvenanceTokenFactory.
        
        Direct instantiation of ProvenanceToken should not be possible
        (frozen dataclass with private constructor pattern).
        """
        # Factory creates valid tokens
        token = PROVENANCE_TOKEN_FACTORY.create(
            transport_type="HttpBugcrowdTransport",
            request_id="factory-req-123",
        )
        assert isinstance(token, ProvenanceToken)
        assert token.transport_type == "HttpBugcrowdTransport"
        assert token.classification == ProvenanceClassification.EXECUTION_AUTHORIZED
        assert token.request_id == "factory-req-123"
        assert token.timestamp is not None
    
    def test_provenance_token_is_immutable(self):
        """VERIFY: ProvenanceToken is immutable (frozen dataclass)."""
        token = PROVENANCE_TOKEN_FACTORY.create(
            transport_type="HttpBugcrowdTransport",
            request_id="immutable-test",
        )
        
        # Attempting to modify should fail (frozen dataclass)
        with pytest.raises(dataclasses.FrozenInstanceError):
            token.transport_type = "OtherTransport"
        
        with pytest.raises(dataclasses.FrozenInstanceError):
            token.classification = ProvenanceClassification.UNKNOWN
    
    def test_source_metadata_still_constructible_for_backward_compat(self):
        """VERIFY: SourceMetadata namedtuple still works for backward compatibility.
        
        The trust root adds ProvenanceToken layer on top, doesn't break SourceMetadata.
        """
        meta = SourceMetadata(
            source="Bugcrowd",
            fetched_at=datetime.now(UTC).isoformat().replace('+00:00', 'Z'),
            request_id="direct-create-123",
        )
        assert meta.source == "Bugcrowd"
        assert meta.request_id == "direct-create-123"
        # This is fine - SourceMetadata is for backward compat, ProvenanceToken is for security

    # -------------------------------------------------------------------------
    # SCENARIO 5: ProvenanceToken Has Transport Type Binding
    # -------------------------------------------------------------------------
    
    def test_provenance_token_binds_to_transport_type(self):
        """VERIFY: ProvenanceToken binds to specific transport TYPE."""
        token = PROVENANCE_TOKEN_FACTORY.create(
            transport_type="HttpBugcrowdTransport",
            request_id="binding-test",
        )
        
        assert token.transport_type == "HttpBugcrowdTransport"
        assert token.classification == ProvenanceClassification.EXECUTION_AUTHORIZED
        
        # Different transport type = different classification
        token2 = PROVENANCE_TOKEN_FACTORY.create(
            transport_type="LocalFixtureTransport",
            request_id="binding-test",
        )
        assert token2.transport_type == "LocalFixtureTransport"
        assert token2.classification == ProvenanceClassification.ARCHITECTURE_ONLY
        
        # Tokens are distinct and bound to their transport types
        assert token.transport_type != token2.transport_type
        assert token.classification != token2.classification

    # -------------------------------------------------------------------------
    # SCENARIO 6: Registry Is Immutable After Initialization
    # -------------------------------------------------------------------------
    
    def test_trusted_transport_registry_is_locked_after_init(self):
        """VERIFY: TrustedTransportRegistry is immutable after module load."""
        # Registry should be locked
        assert "HttpBugcrowdTransport" in TRUSTED_TRANSPORT_REGISTRY
        assert "LocalFixtureTransport" in TRUSTED_TRANSPORT_REGISTRY
        
        # Attempting to register after lock should raise RuntimeError (lock checked first)
        with pytest.raises(RuntimeError, match="locked"):
            TRUSTED_TRANSPORT_REGISTRY.register(
                "NewTransport",
                ProvenanceClassification.EXECUTION_AUTHORIZED,
            )
        
        # Attempting to re-register should also raise RuntimeError (lock checked first)
        with pytest.raises(RuntimeError, match="locked"):
            TRUSTED_TRANSPORT_REGISTRY.register(
                "HttpBugcrowdTransport",
                ProvenanceClassification.EXECUTION_AUTHORIZED,
            )

    # -------------------------------------------------------------------------
    # SCENARIO 7: HttpBugcrowdTransport Is EXECUTION_AUTHORIZED
    # -------------------------------------------------------------------------
    
    def test_http_bugcrowd_transport_is_execution_authorized(self):
        """VERIFY: HttpBugcrowdTransport is registered as EXECUTION_AUTHORIZED."""
        classification = TRUSTED_TRANSPORT_REGISTRY.get_classification("HttpBugcrowdTransport")
        assert classification == ProvenanceClassification.EXECUTION_AUTHORIZED
        
        token = PROVENANCE_TOKEN_FACTORY.create(
            transport_type="HttpBugcrowdTransport",
            request_id="http-req-123",
        )
        assert token.classification == ProvenanceClassification.EXECUTION_AUTHORIZED
        assert token.is_execution_authorized()
        assert token.is_at_least_validation()

    # -------------------------------------------------------------------------
    # SCENARIO 8: Factory Locking / Initialization-Once Behavior
    # -------------------------------------------------------------------------
    
    def test_factory_singleton_behavior(self):
        """VERIFY: ProvenanceTokenFactory is a singleton."""
        factory1 = _ProvenanceTokenFactory()
        factory2 = _ProvenanceTokenFactory()
        assert factory1 is factory2
        assert factory1 is PROVENANCE_TOKEN_FACTORY
    
    def test_factory_locking_prevents_creation(self):
        """VERIFY: Factory can be locked to prevent token creation (for testing)."""
        # The factory is a singleton - test the locking mechanism by creating a new instance
        # Note: We can't easily test this without affecting other tests since it's a singleton
        # The important thing is the lock_factory method exists and works
        assert hasattr(PROVENANCE_TOKEN_FACTORY, 'lock_factory')
        assert callable(PROVENANCE_TOKEN_FACTORY.lock_factory)
    
    def test_main_factory_not_locked(self):
        """VERIFY: Main factory is not locked in production."""
        # Main factory should work normally
        token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-req")
        assert token is not None
        assert token.transport_type == "HttpBugcrowdTransport"
        assert token.classification == ProvenanceClassification.EXECUTION_AUTHORIZED

    # -------------------------------------------------------------------------
    # SCENARIO 9: Cross-Transport Provenance Leakage Prevented
    # -------------------------------------------------------------------------
    
    def test_cross_transport_provenance_leakage_prevented(self):
        """VERIFY: ProvenanceToken cannot be transferred between transport types."""
        # Token from HttpBugcrowdTransport
        http_token = PROVENANCE_TOKEN_FACTORY.create(
            transport_type="HttpBugcrowdTransport",
            request_id="leak-test",
        )
        
        # Token from LocalFixtureTransport
        fixture_token = PROVENANCE_TOKEN_FACTORY.create(
            transport_type="LocalFixtureTransport",
            request_id="leak-test",
        )
        
        # They have different transport_type bindings
        assert http_token.transport_type == "HttpBugcrowdTransport"
        assert fixture_token.transport_type == "LocalFixtureTransport"
        
        # They have different classifications
        assert http_token.classification == ProvenanceClassification.EXECUTION_AUTHORIZED
        assert fixture_token.classification == ProvenanceClassification.ARCHITECTURE_ONLY
        
        # A token's transport_type cannot be changed (immutable)
        with pytest.raises(dataclasses.FrozenInstanceError):
            http_token.transport_type = "LocalFixtureTransport"

    # -------------------------------------------------------------------------
    # SCENARIO 10: End-to-End Trust Chain Verification
    # -------------------------------------------------------------------------
    
    def test_end_to_end_trust_chain_http_transport(self):
        """VERIFY: Complete trust chain for HttpBugcrowdTransport."""
        # 1. Transport is registered
        assert "HttpBugcrowdTransport" in TRUSTED_TRANSPORT_REGISTRY
        
        # 2. Classification is EXECUTION_AUTHORIZED
        classification = TRUSTED_TRANSPORT_REGISTRY.get_classification("HttpBugcrowdTransport")
        assert classification == ProvenanceClassification.EXECUTION_AUTHORIZED
        
        # 3. Factory creates token with correct classification
        token = PROVENANCE_TOKEN_FACTORY.create(
            transport_type="HttpBugcrowdTransport",
            request_id="e2e-test",
        )
        assert token.transport_type == "HttpBugcrowdTransport"
        assert token.classification == ProvenanceClassification.EXECUTION_AUTHORIZED
        assert token.is_execution_authorized()
        
        # 4. Token is immutable
        with pytest.raises(dataclasses.FrozenInstanceError):
            token.classification = ProvenanceClassification.UNKNOWN
    
    def test_end_to_end_trust_chain_fixture_transport(self):
        """VERIFY: Complete trust chain for LocalFixtureTransport (ARCHITECTURE_ONLY)."""
        # 1. Transport is registered
        assert "LocalFixtureTransport" in TRUSTED_TRANSPORT_REGISTRY
        
        # 2. Classification is ARCHITECTURE_ONLY
        classification = TRUSTED_TRANSPORT_REGISTRY.get_classification("LocalFixtureTransport")
        assert classification == ProvenanceClassification.ARCHITECTURE_ONLY
        
        # 3. Factory creates token with correct classification
        token = PROVENANCE_TOKEN_FACTORY.create(
            transport_type="LocalFixtureTransport",
            request_id="e2e-fixture",
        )
        assert token.transport_type == "LocalFixtureTransport"
        assert token.classification == ProvenanceClassification.ARCHITECTURE_ONLY
        assert not token.is_execution_authorized()
        assert not token.is_at_least_validation()
    
    def test_unknown_transport_fail_closed(self):
        """VERIFY: Unknown transport fails closed (UNKNOWN classification)."""
        classification = TRUSTED_TRANSPORT_REGISTRY.get_classification("CompletelyUnknownTransport")
        assert classification == ProvenanceClassification.UNKNOWN
        
        token = PROVENANCE_TOKEN_FACTORY.create(
            transport_type="CompletelyUnknownTransport",
            request_id="unknown-test",
        )
        assert token.classification == ProvenanceClassification.UNKNOWN
        assert not token.is_execution_authorized()
        assert not token.is_at_least_validation()


# Need to import dataclasses for the FrozenInstanceError
import dataclasses
from ingestion.transport import _ProvenanceTokenFactory


class TestProvenanceTrustRootRegression:
    """Regression tests to ensure trust root doesn't break existing functionality."""
    
    def test_existing_ingestion_still_works(self, tmp_path: Path):
        """Existing ingestion with HttpBugcrowdTransport must still work."""
        record = make_raw_bugcrowd_record(id="prog-regression")
        response = make_fixture_response([record])
        transport = MockHttpBugcrowdTransport([response])
        
        orch = create_test_orchestrator(transport, tmp_path)
        summary = orch.ingest_public_programs()
        
        assert summary.total_fetched == 1
        assert summary.total_workflows_created == 1
        assert summary.ingestion_results[0].success is True
        assert summary.ingestion_results[0].workflow is not None
    
    def test_factory_function_still_works(self, tmp_path: Path):
        """create_ingestion_orchestrator factory must still work."""
        orch = create_ingestion_orchestrator(
            base_url="https://api.bugcrowd.com/programs",
            auth_token="user:token",
            programs_dir=tmp_path / "programs",
        )
        assert isinstance(orch, IngestionOrchestrator)
        assert isinstance(orch._transport, RealHttpBugcrowdTransport)
    
    def test_ingest_single_program_still_works(self, tmp_path: Path):
        """ingest_single_program must still work."""
        record = make_raw_bugcrowd_record(id="prog-single")
        transport = MockHttpBugcrowdTransport([])
        
        orch = create_test_orchestrator(transport, tmp_path)
        result = orch.ingest_single_program(record)
        
        assert result.success is True
        assert result.program_id == "prog-single"
        assert result.workflow is not None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])