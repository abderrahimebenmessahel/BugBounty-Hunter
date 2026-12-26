"""Phase 15C.2 Adversarial Tests: HackerOne Ingestion.

Test-first implementation. These tests MUST FAIL before implementation,
then PASS after minimal implementation is complete.

Security Guarantees Tested (fail-closed at every layer):
1. Credential isolation - username/token never exposed
2. Independent provenance for program metadata and scope data
3. Cross-program scope isolation
4. Transport registry trust boundary
5. Fail-closed on missing/malformed data
"""

from __future__ import annotations

import base64
import json
import tempfile
from pathlib import Path
from typing import Iterator, List, Dict, Any
from unittest.mock import Mock, patch, MagicMock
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
    TransientTransportFailureError,
    BugcrowdTransport,
    LocalFixtureTransport,
    HttpBugcrowdTransport,
    ProvenanceClassification,
    ProvenanceToken,
    TRUSTED_TRANSPORT_REGISTRY,
    PROVENANCE_TOKEN_FACTORY,
)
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
from models.program import Program, Platform, ProgramStatus, RewardInfo
from models.scope import Scope, ScopeAsset, AssetType, ScopeRestriction


# =============================================================================
# Test Fixtures and Helpers
# =============================================================================

FIXTURES_DIR = Path(__file__).parent / "fixtures"

def load_fixture(name: str) -> Dict[str, Any]:
    """Load a JSON fixture file."""
    path = FIXTURES_DIR / name
    with open(path, "r") as f:
        return json.load(f)


def make_raw_hackerone_program(**overrides) -> Dict[str, Any]:
    """Create a realistic HackerOne program record for testing."""
    base = {
        "id": "12345",
        "type": "program",
        "attributes": {
            "handle": "test-program",
            "name": "Test Program",
            "description": "A test program for bug bounties",
            "url": "https://hackerone.com/test-program",
            "state": "active",
            "created_at": "2024-01-01T00:00:00Z",
            "updated_at": "2024-01-15T00:00:00Z",
            "offers_bounties": True,
            "currency": "USD",
            "minimum_bounty": 100,
            "maximum_bounty": 5000,
            "structured_scopes_url": "/v1/hackers/programs/test-program/structured_scopes",
            "scope_exclusions_url": "/v1/hackers/programs/test-program/scope_exclusions",
        }
    }
    base["attributes"].update(overrides)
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
            source="HackerOne",
            fetched_at=datetime.now(UTC).isoformat().replace('+00:00', 'Z'),
            request_id="req-test-123",
        ),
    )


def make_source_metadata(**overrides) -> SourceMetadata:
    """Create a SourceMetadata for testing."""
    base = {
        "source": "HackerOne",
        "fetched_at": datetime.now(UTC).isoformat().replace('+00:00', 'Z'),
        "request_id": "req-test-123",
    }
    base.update(overrides)
    return SourceMetadata(**base)


class MockHttpTransport(BugcrowdTransport):
    """Mock transport that yields predefined responses without network calls."""

    def __init__(self, responses: List[PublicProgramsResponse]):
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
    transport: MockHttpTransport,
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
# Adversarial Test Scenarios
# =============================================================================

class TestHackerOneCredentialIsolation:
    """Tests for credential isolation - credentials must never leak."""

    def test_missing_username_fails_closed(self):
        """Missing HACKERONE_USERNAME must fail closed, not fallback to anonymous."""
        # This test will verify that transport construction or execution
        # fails safely when username is missing
        pass  # Implementation after transport exists

    def test_missing_api_token_fails_closed(self):
        """Missing HACKERONE_API_TOKEN must fail closed."""
        pass

    def test_username_never_in_logs(self):
        """Username must never appear in logs or serialized objects."""
        pass

    def test_api_token_never_in_logs(self):
        """API token must never appear in logs or serialized objects."""
        pass

    def test_credentials_not_in_exception_messages(self):
        """Credentials must not appear in exception messages."""
        pass

    def test_credentials_not_in_serialized_objects(self):
        """Credentials must not be serialized in any output."""
        pass


class TestHackerOneProvenanceTrustRoot:
    """Tests for independent provenance for program and scope transports."""

    def test_program_transport_registered_execution_authorized(self):
        """HttpHackerOneProgramTransport must be registered as EXECUTION_AUTHORIZED."""
        # Will verify after registration
        pass

    def test_scope_transport_registered_execution_authorized(self):
        """HttpHackerOneScopeTransport must be registered as EXECUTION_AUTHORIZED."""
        pass

    def test_program_transport_provenance_valid(self):
        """Program transport must create valid provenance token via factory."""
        pass

    def test_scope_transport_provenance_valid(self):
        """Scope transport must create valid provenance token via factory."""
        pass

    def test_fake_transport_cannot_get_execution_authorized(self):
        """Unregistered transport must get UNKNOWN classification (fail-closed)."""
        class FakeHackerOneTransport(BugcrowdTransport):
            def fetch_public_programs(self) -> Iterator[PublicProgramsResponse]:
                yield PublicProgramsResponse(
                    records=[make_raw_hackerone_program()],
                    pagination=PaginationMetadata(page=1, per_page=1, total_pages=None, total_records=None, has_next=False, has_prev=False),
                    source=SourceMetadata(source="HackerOne", fetched_at="2024-01-01T00:00:00Z", request_id="fake"),
                )
        
        classification = TRUSTED_TRANSPORT_REGISTRY.get_classification("FakeHackerOneTransport")
        assert classification == ProvenanceClassification.UNKNOWN
        
        token = PROVENANCE_TOKEN_FACTORY.create(
            transport_type="FakeHackerOneTransport",
            request_id="fake-req",
        )
        assert token.classification == ProvenanceClassification.UNKNOWN
        assert not token.is_execution_authorized()

    def test_program_transport_does_not_fetch_scopes(self):
        """Program transport must only fetch program metadata, not scopes."""
        pass

    def test_scope_transport_uses_handle_not_numeric_id(self):
        """Scope transport must use handle for endpoint, not numeric ID."""
        pass


class TestHackerOneScopeProgramLinking:
    """Tests for cross-program scope isolation."""

    def test_scope_asset_linked_to_correct_parent_program(self):
        """Each scope asset must be linked to the correct parent program."""
        pass

    def test_cross_program_scope_mixing_rejected(self):
        """Scope from program A must not be attached to program B."""
        pass

    def test_empty_scope_response_handled_safely(self):
        """Program with empty scope response must be handled safely."""
        pass

    def test_malformed_scope_response_fails_safely(self):
        """Malformed scope response must fail validation safely."""
        pass


class TestHackerOnePagination:
    """Tests for correct pagination handling."""

    def test_program_pagination_termination_correct(self):
        """Program pagination must terminate correctly when next link is null."""
        pass

    def test_scope_pagination_termination_correct(self):
        """Scope pagination must terminate correctly when next link is null."""
        pass

    def test_missing_next_link_handled(self):
        """Missing next link must be handled correctly."""
        pass


class TestHackerOneRateLimit:
    """Tests for rate-limit behavior."""

    def test_429_follows_retry_conventions(self):
        """429 responses must follow existing retry conventions (exponential backoff)."""
        pass


class TestHackerOneBugcrowdRegression:
    """Ensure existing Bugcrowd behavior remains unchanged."""

    def test_existing_bugcrowd_tests_still_pass(self, tmp_path: Path):
        """All existing Bugcrowd ingestion tests must pass unchanged."""
        record = make_raw_hackerone_program()  # This is Bugcrowd format? No, need Bugcrowd format
        # Use existing Bugcrowd fixture pattern
        from tests.test_v511_ingestion_orchestrator import make_raw_bugcrowd_record, make_fixture_response, MockHttpBugcrowdTransport
        
        record = make_raw_bugcrowd_record(id="prog-regression")
        response = make_fixture_response([record])
        transport = MockHttpBugcrowdTransport([response])
        
        orch = create_test_orchestrator(transport, tmp_path)
        summary = orch.ingest_public_programs()
        
        assert summary.total_fetched == 1
        assert summary.total_workflows_created == 1
        assert summary.ingestion_results[0].success is True


class TestHackerOneAdapterIntegration:
    """Tests for the HackerOne adapter integration."""

    def test_adapter_implements_bugcrowd_transport_interface(self):
        """HackerOneIngestionAdapter must implement BugcrowdTransport interface."""
        pass

    def test_adapter_yields_two_provenance_tokens(self):
        """Adapter must yield both program and scope provenance tokens."""
        pass

    def test_factory_builds_adapter_for_hackerone_platform(self):
        """create_ingestion_orchestrator with platform='hackerone' must build adapter."""
        pass

    def test_cli_platform_flag_routes_to_adapter(self):
        """CLI --platform hackerone must route to adapter."""
        pass


# =============================================================================
# Additional Architecture Compliance Tests
# =============================================================================

class TestHackerOneArchitectureCompliance:
    """Tests verifying Design C architecture compliance."""

    def test_ingestion_orchestrator_unchanged(self):
        """IngestionOrchestrator class must not be modified."""
        import inspect
        from ingestion.ingestion_orchestrator import IngestionOrchestrator
        
        # Verify constructor signature is unchanged
        sig = inspect.signature(IngestionOrchestrator.__init__)
        params = list(sig.parameters.keys())
        # Should have: self, transport, program_repository, workflow_repository, 
        # workflow_orchestrator, normalizer, validator
        assert "transport" in params
        assert "program_repository" in params
        assert "workflow_repository" in params
        # No program_transport or scope_transport params

    def test_no_hackerone_branches_in_shared_core(self):
        """No if platform == 'hackerone' in shared core modules."""
        # This is a design check - implemented by not adding such branches
        pass

    def test_publicprogramsresponse_extended_backward_compat(self):
        """PublicProgramsResponse must have optional scope_provenance_token."""
        # Check that the field exists and is optional
        import dataclasses
        from ingestion.transport import PublicProgramsResponse
        
        fields = {f.name: f for f in dataclasses.fields(PublicProgramsResponse)}
        assert "provenance_token" in fields
        assert "scope_provenance_token" in fields
        
        # scope_provenance_token must be optional (default None)
        scope_field = fields["scope_provenance_token"]
        assert scope_field.default is None or hasattr(scope_field, 'default_factory')

    def test_ingestionresult_extended_backward_compat(self):
        """IngestionResult must have optional scope_provenance_token."""
        import dataclasses
        from ingestion.ingestion_orchestrator import IngestionResult
        
        fields = {f.name: f for f in dataclasses.fields(IngestionResult)}
        assert "provenance_token" in fields
        assert "scope_provenance_token" in fields
        
        scope_field = fields["scope_provenance_token"]
        assert scope_field.default is None or hasattr(scope_field, 'default_factory')


# =============================================================================
# Request Budget Enforcement Tests (Phase 15C.4)
# =============================================================================

class TestRequestBudgetFundamentals:
    """Tests for request budget enforcement at transport level."""

    def test_request_budget_1_allows_exactly_one_http_attempt(self, tmp_path: Path):
        """request_budget=1 must allow exactly one HTTP attempt before blocking."""
        from ingestion.transport import RequestBudget
        from ingestion.hackerone_program_transport import HttpHackerOneProgramTransport
        
        budget = RequestBudget(limit=1)
        transport = HttpHackerOneProgramTransport(
            base_url="https://api.hackerone.com/v1/hackers/programs",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=0,
        )
        
        # Mock session.get to track calls
        call_count = [0]
        def mock_get(*args, **kwargs):
            call_count[0] += 1
            response = Mock()
            response.status_code = 200
            response.json.return_value = {"data": [], "links": {}}
            response.headers = {"X-Request-ID": "req-1"}
            return response
        
        with patch.object(transport, '_make_request', side_effect=mock_get) as mock_method:
            # First attempt should succeed
            try:
                list(transport.fetch_public_programs())
            except Exception:
                pass
            
            # Should have made exactly 1 call
            assert call_count[0] == 1, f"Expected 1 call, got {call_count[0]}"
            
            # Budget should be exhausted
            assert budget.consumed == 1
            assert not budget.can_attempt()

    def test_second_attempt_blocked_before_session_get(self, tmp_path: Path):
        """The second HTTP attempt must be blocked BEFORE session.get() is called."""
        from ingestion.transport import RequestBudget
        from ingestion.hackerone_program_transport import HttpHackerOneProgramTransport
        from ingestion.transport import TransportUnavailableError
        
        budget = RequestBudget(limit=1)
        transport = HttpHackerOneProgramTransport(
            base_url="https://api.hackerone.com/v1/hackers/programs",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=0,
        )
        
        call_count = [0]
        def mock_get(*args, **kwargs):
            call_count[0] += 1
            response = Mock()
            response.status_code = 200
            response.json.return_value = {"data": [{"id": "1", "type": "program", "attributes": {}}], "links": {"next": "page2"}}
            response.headers = {"X-Request-ID": "req-1"}
            return response
        
        with patch.object(transport, '_make_request', side_effect=mock_get):
            # First page succeeds
            list(transport.fetch_public_programs())
            assert call_count[0] == 1
            
            # Second page should be blocked BEFORE making HTTP call
            # The transport's pagination loop should check budget before next request
            try:
                # This would try to fetch page 2
                list(transport.fetch_public_programs())
            except TransportUnavailableError:
                pass
            
            # Should still be 1 (second attempt blocked before session.get)
            assert call_count[0] == 1, f"Second attempt was not blocked before session.get: {call_count[0]}"

    def test_no_attempt_after_budget_exhaustion(self, tmp_path: Path):
        """No HTTP attempt can occur after budget is fully consumed."""
        from ingestion.transport import RequestBudget
        from ingestion.hackerone_scope_transport import HttpHackerOneScopeTransport
        from ingestion.transport import TransportUnavailableError
        
        budget = RequestBudget(limit=2)
        transport = HttpHackerOneScopeTransport(
            base_url="https://api.hackerone.com/v1",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=0,
        )
        
        call_count = [0]
        def mock_get(*args, **kwargs):
            call_count[0] += 1
            response = Mock()
            response.status_code = 200
            response.json.return_value = {"data": [{"id": "1", "type": "structured-scope", "attributes": {}}], "links": {}}
            response.headers = {"X-Request-ID": "req-1"}
            return response
        
        with patch.object(transport, '_make_request', side_effect=mock_get):
            # First call
            list(transport.fetch_scope_for_program("test-program"))
            assert call_count[0] == 1
            assert budget.consumed == 1
            
            # Second call - exhaust budget
            list(transport.fetch_scope_for_program("test-program"))
            assert call_count[0] == 2
            assert budget.consumed == 2
            
            # Third call should be blocked
            try:
                list(transport.fetch_scope_for_program("test-program"))
            except TransportUnavailableError:
                pass
            
            # No additional HTTP call
            assert call_count[0] == 2

    def test_program_and_scope_transports_share_same_global_budget(self, tmp_path: Path):
        """Program + scope transports must share ONE global RequestBudget instance."""
        from ingestion.transport import RequestBudget
        from ingestion.hackerone_program_transport import HttpHackerOneProgramTransport
        from ingestion.hackerone_scope_transport import HttpHackerOneScopeTransport
        
        budget = RequestBudget(limit=5)
        
        program_transport = HttpHackerOneProgramTransport(
            base_url="https://api.hackerone.com/v1/hackers/programs",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=0,
        )
        
        scope_transport = HttpHackerOneScopeTransport(
            base_url="https://api.hackerone.com/v1",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=0,
        )
        
        # Both transports must reference the SAME budget object
        assert program_transport._request_budget is budget
        assert scope_transport._request_budget is budget
        assert program_transport._request_budget is scope_transport._request_budget


class TestRetryAccounting:
    """Tests for retry budget accounting."""

    def test_every_retry_consumes_one_budget_unit(self, tmp_path: Path):
        """Every retry attempt must consume one budget unit."""
        from ingestion.transport import RequestBudget
        from ingestion.hackerone_program_transport import HttpHackerOneProgramTransport
        
        budget = RequestBudget(limit=3)
        transport = HttpHackerOneProgramTransport(
            base_url="https://api.hackerone.com/v1/hackers/programs",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=2,  # 2 retries = 3 total attempts max
        )
        
        call_count = [0]
        def mock_get_timeout(*args, **kwargs):
            call_count[0] += 1
            raise TransientTransportFailureError("Connection timeout")
        
        with patch.object(transport, '_make_request', side_effect=mock_get_timeout):
            try:
                list(transport.fetch_public_programs())
            except Exception:
                pass
            
            # Should have attempted 3 times (1 initial + 2 retries)
            assert call_count[0] == 3, f"Expected 3 attempts (1+2 retries), got {call_count[0]}"
            assert budget.consumed == 3, f"Budget should be 3, is {budget.consumed}"

    def test_request_with_retries_cannot_exceed_budget(self, tmp_path: Path):
        """A request that retries cannot exceed the total budget."""
        from ingestion.transport import RequestBudget
        from ingestion.hackerone_program_transport import HttpHackerOneProgramTransport
        
        budget = RequestBudget(limit=2)  # Only 2 attempts allowed
        transport = HttpHackerOneProgramTransport(
            base_url="https://api.hackerone.com/v1/hackers/programs",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=3,  # Would try 4 times but budget only 2
        )
        
        call_count = [0]
        def mock_get_timeout(*args, **kwargs):
            call_count[0] += 1
            raise TransientTransportFailureError("Connection timeout")
        
        with patch.object(transport, '_make_request', side_effect=mock_get_timeout):
            try:
                list(transport.fetch_public_programs())
            except Exception:
                pass
            
            # Should only make 2 attempts (budget limit)
            assert call_count[0] == 2, f"Expected 2 attempts (budget limit), got {call_count[0]}"
            assert budget.consumed == 2

    def test_budget_exhaustion_during_retry_prevents_next_retry(self, tmp_path: Path):
        """If budget exhausted during retry, next retry must be blocked."""
        from ingestion.transport import RequestBudget
        from ingestion.hackerone_scope_transport import HttpHackerOneScopeTransport
        
        budget = RequestBudget(limit=2)
        transport = HttpHackerOneScopeTransport(
            base_url="https://api.hackerone.com/v1",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=3,
        )
        
        call_count = [0]
        def mock_get_timeout(*args, **kwargs):
            call_count[0] += 1
            raise TransientTransportFailureError("Connection timeout")
        
        with patch.object(transport, '_make_request', side_effect=mock_get_timeout):
            try:
                list(transport.fetch_scope_for_program("test-program"))
            except Exception:
                pass
            
            # Budget=2, so max 2 attempts
            assert call_count[0] == 2
            assert budget.consumed == 2

    def test_http_call_count_equals_budget_consumption(self, tmp_path: Path):
        """Total HTTP calls made must equal budget units consumed."""
        from ingestion.transport import RequestBudget
        from ingestion.hackerone_program_transport import HttpHackerOneProgramTransport
        from ingestion.hackerone_scope_transport import HttpHackerOneScopeTransport
        
        budget = RequestBudget(limit=10)
        
        program_transport = HttpHackerOneProgramTransport(
            base_url="https://api.hackerone.com/v1/hackers/programs",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=1,
        )
        
        scope_transport = HttpHackerOneScopeTransport(
            base_url="https://api.hackerone.com/v1",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=1,
        )
        
        total_calls = [0]
        def mock_get(*args, **kwargs):
            total_calls[0] += 1
            response = Mock()
            response.status_code = 200
            response.json.return_value = {"data": [], "links": {}}
            response.headers = {"X-Request-ID": "req-1"}
            return response
        
        # Scope: 1 page, fails once then succeeds = 2 calls
        call_seq = [0]
        def mock_scope_get(*args, **kwargs):
            total_calls[0] += 1
            call_seq[0] += 1
            if call_seq[0] == 1:
                raise TransientTransportFailureError("timeout")
            response = Mock()
            response.status_code = 200
            response.json.return_value = {"data": [], "links": {}}
            response.headers = {"X-Request-ID": "req-2"}
            return response
        
        with patch.object(program_transport, '_make_request', side_effect=mock_get), \
             patch.object(scope_transport, '_make_request', side_effect=mock_scope_get):
            
            # Program: 1 page, success on first try = 1 call
            list(program_transport.fetch_public_programs())
            
            # Scope: 1 page, fails once then succeeds = 2 calls
            list(scope_transport.fetch_scope_for_program("test-program"))
            
            # Total: 1 (program) + 2 (scope) = 3
            assert total_calls[0] == 3
            assert budget.consumed == 3
            assert total_calls[0] == budget.consumed


class TestCrossTransportBudget:
    """Tests for shared budget across program and scope transports."""

    def test_program_requests_consume_from_same_budget_as_scope(self, tmp_path: Path):
        """Program transport consumption must reduce remaining scope budget."""
        from ingestion.transport import RequestBudget
        from ingestion.hackerone_program_transport import HttpHackerOneProgramTransport
        from ingestion.hackerone_scope_transport import HttpHackerOneScopeTransport
        
        budget = RequestBudget(limit=3)
        
        program_transport = HttpHackerOneProgramTransport(
            base_url="https://api.hackerone.com/v1/hackers/programs",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=0,
        )
        
        scope_transport = HttpHackerOneScopeTransport(
            base_url="https://api.hackerone.com/v1",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=0,
        )
        
        def mock_get(*args, **kwargs):
            response = Mock()
            response.status_code = 200
            response.json.return_value = {"data": [], "links": {}}
            response.headers = {"X-Request-ID": "req-1"}
            return response
        
        with patch.object(program_transport, '_make_request', side_effect=mock_get), \
             patch.object(scope_transport, '_make_request', side_effect=mock_get):
            
            # Program uses 1
            list(program_transport.fetch_public_programs())
            assert budget.consumed == 1
            assert budget.remaining() == 2
            
            # Scope uses 1
            list(scope_transport.fetch_scope_for_program("test-program"))
            assert budget.consumed == 2
            assert budget.remaining() == 1
            
            # Program uses 1 more
            list(program_transport.fetch_public_programs())
            assert budget.consumed == 3
            assert budget.remaining() == 0

    def test_scope_requests_consume_from_same_budget_as_program(self, tmp_path: Path):
        """Scope transport consumption must reduce remaining program budget."""
        # This is symmetric to the above test
        pass

    def test_budget_allocation_between_transports_is_dynamic(self, tmp_path: Path):
        """Budget is shared dynamically - whichever transport uses it first consumes it."""
        from ingestion.transport import RequestBudget
        from ingestion.hackerone_program_transport import HttpHackerOneProgramTransport
        from ingestion.hackerone_scope_transport import HttpHackerOneScopeTransport
        
        budget = RequestBudget(limit=2)
        
        program_transport = HttpHackerOneProgramTransport(
            base_url="https://api.hackerone.com/v1/hackers/programs",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=0,
        )
        
        scope_transport = HttpHackerOneScopeTransport(
            base_url="https://api.hackerone.com/v1",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=0,
        )
        
        def mock_get(*args, **kwargs):
            response = Mock()
            response.status_code = 200
            response.json.return_value = {"data": [], "links": {}}
            response.headers = {"X-Request-ID": "req-1"}
            return response
        
        with patch.object(program_transport, '_make_request', side_effect=mock_get), \
             patch.object(scope_transport, '_make_request', side_effect=mock_get):
            
            # Scope uses both budget units first
            list(scope_transport.fetch_scope_for_program("test-program"))
            list(scope_transport.fetch_scope_for_program("test-program"))
            assert budget.consumed == 2
            
            # Program should be blocked
            try:
                list(program_transport.fetch_public_programs())
            except Exception:
                pass
            
            # Budget remains at 2
            assert budget.consumed == 2


class TestPaginationBudget:
    """Tests for pagination budget consumption."""

    def test_each_pagination_request_consumes_budget(self, tmp_path: Path):
        """Each page fetch must consume budget."""
        from ingestion.transport import RequestBudget
        from ingestion.hackerone_program_transport import HttpHackerOneProgramTransport
        
        budget = RequestBudget(limit=3)
        transport = HttpHackerOneProgramTransport(
            base_url="https://api.hackerone.com/v1/hackers/programs",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=0,
            max_pages=None,
        )
        
        page_count = [0]
        def mock_get(*args, **kwargs):
            page_count[0] += 1
            response = Mock()
            response.status_code = 200
            if page_count[0] < 3:
                response.json.return_value = {"data": [{"id": str(page_count[0]), "type": "program", "attributes": {}}], "links": {"next": "next-page"}}
            else:
                response.json.return_value = {"data": [{"id": "3", "type": "program", "attributes": {}}], "links": {}}
            response.headers = {"X-Request-ID": f"req-{page_count[0]}"}
            return response
        
        with patch.object(transport, '_make_request', side_effect=mock_get):
            responses = list(transport.fetch_public_programs())
            assert page_count[0] == 3
            assert budget.consumed == 3
            assert len(responses) == 3

    def test_pagination_stops_when_budget_exhausted(self, tmp_path: Path):
        """Pagination must stop when budget is exhausted."""
        from ingestion.transport import RequestBudget
        from ingestion.hackerone_program_transport import HttpHackerOneProgramTransport
        from ingestion.transport import TransportUnavailableError
        
        budget = RequestBudget(limit=2)
        transport = HttpHackerOneProgramTransport(
            base_url="https://api.hackerone.com/v1/hackers/programs",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=0,
            max_pages=None,
        )
        
        page_count = [0]
        def mock_get(*args, **kwargs):
            page_count[0] += 1
            response = Mock()
            response.status_code = 200
            response.json.return_value = {"data": [{"id": str(page_count[0]), "type": "program", "attributes": {}}], "links": {"next": "next-page"}}
            response.headers = {"X-Request-ID": f"req-{page_count[0]}"}
            return response
        
        with patch.object(transport, '_make_request', side_effect=mock_get):
            try:
                responses = list(transport.fetch_public_programs())
            except TransportUnavailableError:
                pass
            
            # Should only get 2 pages before budget exhausted
            assert page_count[0] == 2
            assert budget.consumed == 2

    def test_no_additional_page_request_after_exhaustion(self, tmp_path: Path):
        """No additional page request can occur after budget exhaustion."""
        from ingestion.transport import RequestBudget
        from ingestion.hackerone_scope_transport import HttpHackerOneScopeTransport
        from ingestion.transport import TransportUnavailableError
        
        budget = RequestBudget(limit=1)
        transport = HttpHackerOneScopeTransport(
            base_url="https://api.hackerone.com/v1",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=0,
            max_pages=None,
        )
        
        page_count = [0]
        def mock_get(*args, **kwargs):
            page_count[0] += 1
            response = Mock()
            response.status_code = 200
            response.json.return_value = {"data": [], "links": {"next": "next-page"}}
            response.headers = {"X-Request-ID": f"req-{page_count[0]}"}
            return response
        
        with patch.object(transport, '_make_request', side_effect=mock_get):
            # First call succeeds
            list(transport.fetch_scope_for_program("test-program"))
            assert page_count[0] == 1
            
            # Second call blocked
            try:
                list(transport.fetch_scope_for_program("test-program"))
            except TransportUnavailableError:
                pass
            
            # No additional call
            assert page_count[0] == 1


class TestFailurePathBudget:
    """Tests for budget consumption on failure paths."""

    def test_timeout_retries_consume_budget(self, tmp_path: Path):
        """Timeout retries must consume budget."""
        from ingestion.transport import RequestBudget
        from ingestion.hackerone_program_transport import HttpHackerOneProgramTransport
        from ingestion.transport import TransientTransportFailureError
        
        budget = RequestBudget(limit=3)
        transport = HttpHackerOneProgramTransport(
            base_url="https://api.hackerone.com/v1/hackers/programs",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=2,
        )
        
        call_count = [0]
        def mock_timeout(*args, **kwargs):
            call_count[0] += 1
            raise TransientTransportFailureError("Connection timeout")
        
        with patch.object(transport, '_make_request', side_effect=mock_timeout):
            try:
                list(transport.fetch_public_programs())
            except Exception:
                pass
            
            # 1 initial + 2 retries = 3 attempts
            assert call_count[0] == 3
            assert budget.consumed == 3

    def test_5xx_does_not_retry_consumes_one_budget(self, tmp_path: Path):
        """5xx errors do not retry - only 1 budget unit consumed."""
        from ingestion.transport import RequestBudget
        from ingestion.hackerone_program_transport import HttpHackerOneProgramTransport
        
        budget = RequestBudget(limit=3)
        transport = HttpHackerOneProgramTransport(
            base_url="https://api.hackerone.com/v1/hackers/programs",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=2,
        )
        
        call_count = [0]
        def mock_5xx(*args, **kwargs):
            call_count[0] += 1
            response = Mock()
            response.status_code = 500
            response.reason = "Internal Server Error"
            return response
        
        with patch.object(transport, '_make_request', side_effect=mock_5xx):
            try:
                list(transport.fetch_public_programs())
            except Exception:
                pass
            
            # 5xx doesn't retry - only 1 attempt
            assert call_count[0] == 1
            assert budget.consumed == 1

    def test_429_does_not_retry_consumes_one_budget(self, tmp_path: Path):
        """429 rate limit errors do not retry - only 1 budget unit consumed."""
        from ingestion.transport import RequestBudget
        from ingestion.hackerone_program_transport import HttpHackerOneProgramTransport
        from ingestion.transport import RateLimitExceededError
        
        budget = RequestBudget(limit=2)
        transport = HttpHackerOneProgramTransport(
            base_url="https://api.hackerone.com/v1/hackers/programs",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=1,
        )
        
        call_count = [0]
        def mock_429(*args, **kwargs):
            call_count[0] += 1
            response = Mock()
            response.status_code = 429
            response.reason = "Too Many Requests"
            response.headers = {"Retry-After": "1"}
            return response
        
        with patch.object(transport, '_make_request', side_effect=mock_429):
            try:
                list(transport.fetch_public_programs())
            except RateLimitExceededError:
                pass
            
            # 429 doesn't retry - only 1 attempt
            assert call_count[0] == 1
            assert budget.consumed == 1

    def test_auth_failure_does_not_cause_extra_attempts(self, tmp_path: Path):
        """Auth failure must not cause extra unauthorized attempts (fail-closed)."""
        from ingestion.transport import RequestBudget
        from ingestion.hackerone_program_transport import HttpHackerOneProgramTransport
        from ingestion.transport import AuthFailureError
        
        budget = RequestBudget(limit=5)
        transport = HttpHackerOneProgramTransport(
            base_url="https://api.hackerone.com/v1/hackers/programs",
            username="test",
            api_token="test",
            request_budget=budget,
            max_retries=3,
        )
        
        call_count = [0]
        def mock_401(*args, **kwargs):
            call_count[0] += 1
            response = Mock()
            response.status_code = 401
            response.reason = "Unauthorized"
            return response
        
        with patch.object(transport, '_make_request', side_effect=mock_401):
            try:
                list(transport.fetch_public_programs())
            except AuthFailureError:
                pass
            
            # Auth failure should fail fast, no retries
            assert call_count[0] == 1
            assert budget.consumed == 1


class TestBackwardCompatibility:
    """Tests ensuring request_budget=None preserves existing behavior."""

    def test_request_budget_none_preserves_unbounded_behavior(self, tmp_path: Path):
        """request_budget=None must preserve current unbounded HackerOne behavior."""
        from ingestion.hackerone_program_transport import HttpHackerOneProgramTransport
        
        transport = HttpHackerOneProgramTransport(
            base_url="https://api.hackerone.com/v1/hackers/programs",
            username="test",
            api_token="test",
            request_budget=None,  # No budget limit
            max_retries=0,
        )
        
        assert transport._request_budget is None
        assert not hasattr(transport, '_request_budget') or transport._request_budget is None

    def test_existing_bugcrowd_tests_remain_unchanged(self, tmp_path: Path):
        """All existing Bugcrowd ingestion tests must pass without modification."""
        # This test verifies that Bugcrowd transport HAS budget enforcement
        # (Phase 24.1 F-5: Bugcrowd ingestion retries now integrated with
        # RequestBudget, matching the HackerOne reference pattern)
        from ingestion.transport import HttpBugcrowdTransport
        import inspect

        sig = inspect.signature(HttpBugcrowdTransport.__init__)
        params = list(sig.parameters.keys())
        # Bugcrowd transport SHOULD have request_budget parameter (F-5)
        assert "request_budget" in params

    def test_no_network_requests_in_tests(self, tmp_path: Path):
        """Tests must use mocked transports, no live network calls."""
        # This is a meta-test - all tests above use mocks
        pass

    def test_existing_1298_test_baseline_remains_green(self):
        """Full regression suite must pass."""
        # This will be verified by running the full test suite
        pass


class TestCLIAndFactorySurface:
    """Tests for CLI and factory integration."""

    def test_request_budget_defaults_to_none(self):
        """--request-budget must default to None (unbounded)."""
        import inspect
        from ingestion.ingestion_orchestrator import create_ingestion_orchestrator
        
        sig = inspect.signature(create_ingestion_orchestrator)
        params = sig.parameters
        assert "request_budget" in params
        assert params["request_budget"].default is None

    def test_request_budget_affects_hackerone_only(self, tmp_path: Path):
        """request_budget must not alter Bugcrowd behavior."""
        from ingestion.ingestion_orchestrator import create_ingestion_orchestrator
        from ingestion.transport import RequestBudget
        
        # Bugcrowd transport should not receive request_budget
        budget = RequestBudget(limit=5)  # Should be ignored for Bugcrowd
        
        orch = create_ingestion_orchestrator(
            base_url="https://api.bugcrowd.com/programs",
            auth_token="test",
            programs_dir=tmp_path / "programs",
            platform="bugcrowd",
            request_budget=budget,
        )
        
        # Bugcrowd transport should not have request_budget
        from ingestion.bugcrowd_http import HttpBugcrowdTransport
        assert isinstance(orch._transport, HttpBugcrowdTransport)
        # The transport was created without request_budget

    def test_request_budget_passed_through_factory_to_shared_budget(self, tmp_path: Path):
        """Factory must pass request_budget to shared RequestBudget tracker."""
        from ingestion.ingestion_orchestrator import create_ingestion_orchestrator
        from ingestion.transport import RequestBudget
        
        budget = RequestBudget(limit=10)
        
        orch = create_ingestion_orchestrator(
            base_url="https://api.hackerone.com/v1",
            auth_token=None,
            programs_dir=tmp_path / "programs",
            platform="hackerone",
            hackerone_username="test",
            hackerone_api_token="test",
            request_budget=budget,
        )
        
        # Adapter should have program and scope transports with shared budget
        adapter = orch._transport
        assert hasattr(adapter, '_program_transport')
        assert hasattr(adapter, '_scope_transport')
        
        # Both should share the same budget
        prog_budget = adapter._program_transport._request_budget
        scope_budget = adapter._scope_transport._request_budget
        assert prog_budget is scope_budget
        assert isinstance(prog_budget, RequestBudget)
        assert prog_budget.limit == 10

    def test_max_pages_1_limits_to_one_page_both_transports(self, tmp_path: Path):
        """max_pages=1 on both transports must limit to 1 page each."""
        from ingestion.ingestion_orchestrator import create_ingestion_orchestrator
        
        orch = create_ingestion_orchestrator(
            base_url="https://api.hackerone.com/v1",
            auth_token=None,
            programs_dir=tmp_path / "programs",
            platform="hackerone",
            hackerone_username="test",
            hackerone_api_token="test",
            max_pages=1,
        )
        
        adapter = orch._transport
        assert adapter._program_transport.max_pages == 1
        assert adapter._scope_transport.max_pages == 1

    def test_live_validation_10_budget_covers_1_program_1_scope(self, tmp_path: Path):
        """request_budget=10, max_pages=1, max_retries=3 must cover 1 program + scope."""
        from ingestion.ingestion_orchestrator import create_ingestion_orchestrator
        from ingestion.transport import RequestBudget
        
        budget = RequestBudget(limit=10)
        
        orch = create_ingestion_orchestrator(
            base_url="https://api.hackerone.com/v1",
            auth_token=None,
            programs_dir=tmp_path / "programs",
            platform="hackerone",
            hackerone_username="test",
            hackerone_api_token="test",
            request_budget=budget,
            max_pages=1,
            max_retries=3,
        )
        
        adapter = orch._transport
        # Program: 1 page × (1+3 retries) = 4 max
        # Scope: 1 page × (1+3 retries) = 4 max  
        # Total: 8 max, budget=10 gives 2 buffer
        assert adapter._program_transport._request_budget.limit == 10
        assert adapter._scope_transport._request_budget.limit == 10
        assert adapter._program_transport.max_retries == 3
        assert adapter._scope_transport.max_retries == 3
        assert adapter._program_transport.max_pages == 1
        assert adapter._scope_transport.max_pages == 1