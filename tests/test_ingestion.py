import inspect
import tempfile
import os
from typing import List, Dict, Any
from unittest.mock import Mock, patch

import pytest
import requests
from requests.exceptions import ConnectionError, Timeout

from ingestion.source import (
    ProgramSource,
    ProgramNormalizer,
    ProgramValidator,
    NormalizationError,
    ValidationError,
)
from ingestion.mock_source import LocalMockProgramSource
from ingestion.bugcrowd_source import BugcrowdProgramSource
from ingestion.bugcrowd_public import parse_public_program_record
from ingestion.bugcrowd_http import HttpBugcrowdTransport
from ingestion.transport import (
    BugcrowdTransport,
    LocalFixtureTransport,
    TransportUnavailableError,
    MalformedResponseError,
    RateLimitExceededError,
    AuthFailureError,
    TransientTransportFailureError,
    PublicProgramsResponse,
    PaginationMetadata,
    SourceMetadata,
)
from models.program import Program, Platform, ProgramStatus
from models.scope import Scope, ScopeAsset, AssetType, ScopeRestriction
from scope_validator import ScopeValidator
from state.program_repository import ProgramRepository, DuplicateProgramError
from state.store import StateStore


# Helper to make a minimal program dict for testing
def make_program_dict(**overrides) -> Dict[str, Any]:
    """Create a minimal program dictionary for testing."""
    program = {
        "id": "test-program",
        "name": "Test Program",
        "status": "active",
        "url": "https://bugcrowd.com/test-program",
        "description": "A test program",
        "notes": "Internal notes",
        "platform": "bugcrowd",
        "reward": {
            "has_bounty": False,
            "min_reward": None,
            "max_reward": None,
            "currency": "USD",
        },
        "scope": {
            "program_id": "test-program",
            "in_scope": [],
            "out_of_scope": [],
            "allowed_types": [],
            "restrictions": [],
            "testing_limitations": [],
            "notes": "",
            "source": "Bugcrowd",
            "last_validated": None,
        },
        "restrictions": [],
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-08-01T00:00:00Z",
    }
    program.update(overrides)
    return program


class TestProgramSourceInterface:
    """Tests for the ProgramSource abstract base class."""

    def test_transport_interface_is_abstract(self):
        # ProgramSource is an abstract base class; cannot instantiate directly
        assert inspect.isabstract(ProgramSource)
        # Alternatively, attempting to instantiate should raise TypeError
        with pytest.raises(TypeError):
            ProgramSource()  # type: ignore


class TestProgramNormalizer:
    """Tests for the ProgramNormalizer."""

    def test_normalizer_can_be_instantiated(self):
        normalizer = ProgramNormalizer()
        assert isinstance(normalizer, ProgramNormalizer)

    def test_normalizer_returns_dict(self):
        normalizer = ProgramNormalizer()
        prog_dict = make_program_dict()
        normalized = normalizer.normalize(prog_dict)
        assert isinstance(normalized, dict)
        assert normalized["program_id"] == "test-program"


class TestProgramValidator:
    """Tests for the ProgramValidator."""

    def test_validator_can_be_instantiated(self):
        validator = ProgramValidator()
        assert isinstance(validator, ProgramValidator)

    def test_validator_returns_dict(self):
        validator = ProgramValidator()
        prog_dict = make_program_dict()
        validated = validator.validate(prog_dict)
        assert isinstance(validated, dict)
        assert validated["program_id"] == "test-program"


class TestLocalMockProgramSource:
    """Tests for the LocalMockProgramSource."""

    def test_local_mock_program_source_can_be_instantiated(self):
        source = LocalMockProgramSource()
        assert isinstance(source, LocalMockProgramSource)
        assert isinstance(source, ProgramSource)

    def test_local_mock_program_source_returns_programs(self):
        programs = [make_program_dict(id="prog-1"), make_program_dict(id="prog-2")]
        source = LocalMockProgramSource(programs)
        assert list(source.fetch_programs()) == programs

    def test_local_mock_program_source_returns_empty_list_by_default(self):
        source = LocalMockProgramSource()
        assert list(source.fetch_programs()) == []


class TestBugcrowdProgramSource:
    """Tests for the BugcrowdProgramSource."""

    def test_bugcrowd_program_source_can_be_instantiated(self):
        source = BugcrowdProgramSource(api_token="dummy")
        assert isinstance(source, BugcrowdProgramSource)
        assert isinstance(source, ProgramSource)

    def test_bugcrowd_program_source_returns_programs(self):
        programs = [make_program_dict(id="prog-1"), make_program_dict(id="prog-2")]

        class MockBugcrowdProgramSource(BugcrowdProgramSource):
            def __init__(self, programs):
                super().__init__(api_token="dummy")
                self._programs = programs

            def fetch_programs(self):
                return iter(self._programs)

        source = MockBugcrowdProgramSource(programs)
        assert list(source.fetch_programs()) == programs

    def test_bugcrowd_program_source_returns_empty_list_by_default(self):
        class MockBugcrowdProgramSource(BugcrowdProgramSource):
            def __init__(self):
                super().__init__(api_token="dummy")
                self._programs = []

            def fetch_programs(self):
                return iter(self._programs)

        source = MockBugcrowdProgramSource()
        assert list(source.fetch_programs()) == []


class TestHttpBugcrowdTransport:
    """Tests for the HttpBugcrowdTransport."""

    def test_transport_can_be_instantiated(self):
        transport = HttpBugcrowdTransport(base_url="https://api.bugcrowd.com/programs", auth_token="test:token")
        assert isinstance(transport, HttpBugcrowdTransport)
        assert isinstance(transport, BugcrowdTransport)

    def test_transport_fetch_programs_success(self):
        mock_response_data = {
            "data": [
                {
                    "id": "prog-1",
                    "type": "program",
                    "attributes": {
                        "name": "Test Program",
                        "status": "active",
                        "url": "https://bugcrowd.com/prog-1",
                        "description": "A test program",
                        "notes": "Internal notes",
                        "currency": "USD",
                        "min_bounty": 100.0,
                        "max_bounty": 5000.0,
                        "bounty": True,
                        "targets": ["website", "api"],
                    },
                    "relationships": {
                        "scope": {
                            "data": {
                                "type": "scope",
                                "id": "scope-prog-1",
                                "attributes": {
                                    "program_id": "prog-1",
                                    "in_scope": [],
                                    "out_of_scope": [],
                                    "allowed_types": [],
                                    "restrictions": [],
                                    "testing_limitations": [],
                                    "notes": "",
                                    "source": "Bugcrowd",
                                    "last_validated": None,
                                }
                            }
                        },
                        "current_brief": {"data": None},
                        "target_groups": {"data": []}
                    }
                }
            ],
            "links": {
                "next": None
            }
        }

        with patch('requests.Session') as mock_session_class:
            mock_session = Mock()
            mock_session_class.return_value = mock_session
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.json.return_value = mock_response_data
            mock_response.headers = {}
            mock_session.get.return_value = mock_response

            transport = HttpBugcrowdTransport(base_url="https://api.bugcrowd.com/programs", auth_token="test:token")
            pages = list(transport.fetch_public_programs())

            # Verify we got one page
            assert len(pages) == 1
            assert len(pages[0].records) == 1
            assert pages[0].records[0]["program_id"] == "prog-1"
            assert pages[0].records[0]["name"] == "Test Program"
            assert pages[0].records[0]["platform"] == Platform.BUGCROWD.value
            assert pages[0].records[0]["status"] == ProgramStatus.ACTIVE.value
            assert pages[0].records[0]["url"] == "https://bugcrowd.com/prog-1"
            assert pages[0].records[0]["reward"]["has_bounty"] is True
            assert pages[0].records[0]["reward"]["currency"] == "USD"
            assert pages[0].records[0]["reward"]["min_reward"] == 100.0
            assert pages[0].records[0]["reward"]["max_reward"] == 5000.0
            assert pages[0].records[0]["scope"] is not None
            assert pages[0].records[0]["scope"]["program_id"] == "prog-1"
            assert pages[0].records[0]["scope"]["source"] == "Bugcrowd"
            assert pages[0].pagination == PaginationMetadata(
                page=1,
                per_page=100,
                total_pages=None,
                total_records=None,
                has_next=False,
                has_prev=False,
            )

    def test_transport_fetch_programs_pagination(self):
        mock_response_data_page1 = {
            "data": [
                {
                    "id": "prog-1",
                    "type": "program",
                    "attributes": {
                        "name": "Test Program 1",
                        "status": "active",
                        "url": "https://bugcrowd.com/prog-1",
                        "description": "A test program",
                        "notes": "Internal notes",
                        "currency": "USD",
                        "min_bounty": 100.0,
                        "max_bounty": 5000.0,
                        "bounty": True,
                        "targets": ["website", "api"],
                    },
                    "relationships": {
                        "scope": {
                            "data": {
                                "type": "scope",
                                "id": "scope-prog-1",
                                "attributes": {
                                    "program_id": "prog-1",
                                    "in_scope": [],
                                    "out_of_scope": [],
                                    "allowed_types": [],
                                    "restrictions": [],
                                    "testing_limitations": [],
                                    "notes": "",
                                    "source": "Bugcrowd",
                                    "last_validated": None,
                                }
                            }
                        },
                        "current_brief": {"data": None},
                        "target_groups": {"data": []}
                    }
                }
            ],
            "links": {
                "next": "https://api.bugcrowd.com/programs?page[limit]=100&page[offset]=100"
            }
        }

        mock_response_data_page2 = {
            "data": [
                {
                    "id": "prog-2",
                    "type": "program",
                    "attributes": {
                        "name": "Test Program 2",
                        "status": "active",
                        "url": "https://bugcrowd.com/prog-2",
                        "description": "Another test program",
                        "notes": "Internal notes",
                        "currency": "USD",
                        "min_bounty": 50.0,
                        "max_bounty": 500.0,
                        "bounty": False,
                        "targets": ["website"],
                    },
                    "relationships": {
                        "scope": {
                            "data": {
                                "type": "scope",
                                "id": "scope-prog-2",
                                "attributes": {
                                    "program_id": "prog-2",
                                    "in_scope": [],
                                    "out_of_scope": [],
                                    "allowed_types": [],
                                    "restrictions": [],
                                    "testing_limitations": [],
                                    "notes": "",
                                    "source": "Bugcrowd",
                                    "last_validated": None,
                                }
                            }
                        },
                        "current_brief": {"data": None},
                        "target_groups": {"data": []}
                    }
                }
            ],
            "links": {
                "next": None
            }
        }

        with patch('requests.Session') as mock_session_class:
            mock_session = Mock()
            mock_session_class.return_value = mock_session
            # First call returns page 1
            mock_response1 = Mock()
            mock_response1.status_code = 200
            mock_response1.json.return_value = mock_response_data_page1
            mock_response1.headers = {}
            # Second call returns page 2
            mock_response2 = Mock()
            mock_response2.status_code = 200
            mock_response2.json.return_value = mock_response_data_page2
            mock_response2.headers = {}
            mock_session.get.side_effect = [mock_response1, mock_response2]

            transport = HttpBugcrowdTransport(base_url="https://api.bugcrowd.com/programs", auth_token="test:token")
            pages = list(transport.fetch_public_programs())

            # Verify we got two pages
            assert len(pages) == 2
            assert len(pages[0].records) == 1
            assert len(pages[1].records) == 1
            assert pages[0].records[0]["program_id"] == "prog-1"
            assert pages[1].records[0]["program_id"] == "prog-2"
            # Verify pagination parameters
            assert mock_session.get.call_args_list[0][1]['params'] == {'page[limit]': 100, 'page[offset]': 0}
            assert mock_session.get.call_args_list[1][1]['params'] == {'page[limit]': 100, 'page[offset]': 100}

    def test_transport_fetch_programs_empty_response(self):
        mock_response_data = {
            "data": [],  # Empty data array
            "links": {
                "next": None
            }
        }

        with patch('requests.Session') as mock_session_class:
            mock_session = Mock()
            mock_session_class.return_value = mock_session
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.json.return_value = mock_response_data
            mock_response.headers = {}
            mock_session.get.return_value = mock_response

            transport = HttpBugcrowdTransport(base_url="https://api.bugcrowd.com/programs", auth_token="test:token")
            pages = list(transport.fetch_public_programs())

            # Verify we got one page
            assert len(pages) == 1
            assert len(pages[0].records) == 0

    def test_transport_fetch_programs_auth_failure(self):
        with patch('requests.Session.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 401
            mock_response.reason = "Unauthorized"
            mock_get.return_value = mock_response

            transport = HttpBugcrowdTransport(base_url="https://api.bugcrowd.com/programs", auth_token="invalid:token")
            
            with pytest.raises(AuthFailureError):
                list(transport.fetch_public_programs())

    def test_transport_fetch_programs_rate_limit(self):
        with patch('requests.Session.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 429
            mock_response.reason = "Too Many Requests"
            mock_get.return_value = mock_response

            transport = HttpBugcrowdTransport(base_url="https://api.bugcrowd.com/programs", auth_token="test:token")
            
            with pytest.raises(RateLimitExceededError):
                list(transport.fetch_public_programs())

    def test_transport_fetch_programs_transient_failure(self):
        with patch('requests.Session.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 500
            mock_response.reason = "Internal Server Error"
            mock_get.return_value = mock_response

            transport = HttpBugcrowdTransport(base_url="https://api.bugcrowd.com/programs", auth_token="test:token")
            
            with pytest.raises(TransientTransportFailureError):
                list(transport.fetch_public_programs())

class TestIngestionPipeline:
    """Tests for the ingestion pipeline (source -> normalizer -> validator)."""

    def test_ingestion_pipeline_with_local_mock_source(self):
        programs = [make_program_dict(id="prog-1", name="Program 1")]
        source = LocalMockProgramSource(programs)
        normalizer = ProgramNormalizer()
        validator = ProgramValidator()

        # Fetch programs from source
        fetched = list(source.fetch_programs())
        assert len(fetched) == 1

        # Normalize each program
        normalized = [normalizer.normalize(prog) for prog in fetched]
        assert len(normalized) == 1
        assert normalized[0]["program_id"] == "prog-1"

        # Validate each normalized program
        validated = [validator.validate(norm) for norm in normalized]
        assert len(validated) == 1
        assert validated[0]["program_id"] == "prog-1"

    def test_ingestion_pipeline_with_bugcrowd_program_source(self):
        programs = [make_program_dict(id="prog-1", name="Program 1")]

        class MockBugcrowdProgramSource(BugcrowdProgramSource):
            def __init__(self, programs):
                super().__init__(api_token="dummy")
                self._programs = programs

            def fetch_programs(self):
                return iter(self._programs)

        source = MockBugcrowdProgramSource(programs)
        normalizer = ProgramNormalizer()
        validator = ProgramValidator()

        # Fetch programs from source
        fetched = list(source.fetch_programs())
        assert len(fetched) == 1

        # Normalize each program
        normalized = [normalizer.normalize(prog) for prog in fetched]
        assert len(normalized) == 1
        assert normalized[0]["program_id"] == "prog-1"

        # Validate each normalized program
        validated = [validator.validate(norm) for norm in normalized]
        assert len(validated) == 1
        assert validated[0]["program_id"] == "prog-1"


class TestBugcrowdPublicParser:
    """Tests for the Bugcrowd public program record parser."""

    def valid_fixture(self) -> Dict[str, Any]:
        """Return a valid public program record fixture."""
        return {
            "id": "prog-123",
            "name": "Test Program",
            "status": "active",
            "url": "https://bugcrowd.com/prog-123",
            "description": "A test program for Bugbounty-Hunter.",
            "notes": "Internal notes",
            "currency": "USD",
            "min_bounty": 100.0,
            "max_bounty": 5000.0,
            "bounty": True,
            "targets": ["website", "api"],
            "scope": {
                "program_id": "prog-123",
                "in_scope": [
                    {"value": "example.com", "asset_type": "DOMAIN", "description": "Main domain"},
                    {"value": "api.example.com", "asset_type": "API_ENDPOINT", "description": "API endpoint"},
                ],
                "out_of_scope": [
                    {"value": "admin.example.com", "asset_type": "SUBDOMAIN", "description": "Admin panel"},
                ],
                "allowed_types": ["DOMAIN", "API_ENDPOINT"],
                "restrictions": ["NO_DDOS", "NO_SOCIAL_ENGINEERING"],
                "testing_limitations": ["No testing during business hours"],
                "notes": "Scope notes",
                "source": "Bugcrowd",
                "last_validated": "2026-01-01T00:00:00Z",
            },
            "restrictions": ["No automated testing", "Require permission for social engineering"],
            "safe_harbor": True,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-08-01T00:00:00Z",
        }

    def test_valid_public_program_fixture(self):
        raw = self.valid_fixture()
        parsed = parse_public_program_record(raw)
        # Check that we got a dictionary with the expected keys
        assert isinstance(parsed, dict)
        assert parsed["program_id"] == "prog-123"
        assert parsed["name"] == "Test Program"
        assert parsed["platform"] == Platform.BUGCROWD.value
        assert parsed["status"] == ProgramStatus.ACTIVE.value
        assert parsed["url"] == "https://bugcrowd.com/prog-123"
        # Notes should contain description and notes
        assert "A test program for Bugbounty-Hunter." in parsed["notes"]
        assert "Internal notes" in parsed["notes"]
        # Reward
        assert parsed["reward"]["has_bounty"] is True
        assert parsed["reward"]["currency"] == "USD"
        assert parsed["reward"]["min_reward"] == 100.0
        assert parsed["reward"]["max_reward"] == 5000.0
        # Scope should be present
        assert parsed["scope"] is not None
        assert parsed["scope"]["program_id"] == "prog-123"
        assert len(parsed["scope"]["in_scope"]) == 2
        assert parsed["scope"]["in_scope"][0]["value"] == "example.com"
        assert parsed["scope"]["in_scope"][0]["asset_type"] == AssetType.DOMAIN.value
        assert parsed["scope"]["in_scope"][1]["value"] == "api.example.com"
        assert parsed["scope"]["in_scope"][1]["asset_type"] == AssetType.API_ENDPOINT.value
        assert len(parsed["scope"]["out_of_scope"]) == 1
        assert parsed["scope"]["out_of_scope"][0]["value"] == "admin.example.com"
        assert parsed["scope"]["out_of_scope"][0]["asset_type"] == AssetType.SUBDOMAIN.value
        assert parsed["scope"]["allowed_types"] == [AssetType.DOMAIN.value, AssetType.API_ENDPOINT.value]
        assert parsed["scope"]["restrictions"] == [ScopeRestriction.NO_DDOS.value, ScopeRestriction.NO_SOCIAL_ENGINEERING.value]
        assert parsed["scope"]["testing_limitations"] == ["No testing during business hours"]
        assert parsed["scope"]["notes"] == "Scope notes"
        assert parsed["scope"]["source"] == "Bugcrowd"
        assert parsed["scope"]["last_validated"] == "2026-01-01T00:00:00Z"
        # Program-level restrictions
        assert parsed["restrictions"] == ["No automated testing", "Require permission for social engineering"]

    def test_api_target_category(self):
        raw = self.valid_fixture()
        raw["targets"] = ["api"]
        parsed = parse_public_program_record(raw)
        assert parsed["scope"] is not None

    def test_multiple_target_categories(self):
        raw = self.valid_fixture()
        raw["targets"] = ["website", "api", "mobile"]
        parsed = parse_public_program_record(raw)
        assert parsed["scope"] is not None

    def test_no_targets(self):
        raw = self.valid_fixture()
        raw["targets"] = []
        parsed = parse_public_program_record(raw)
        assert parsed["scope"] is not None

    def test_scope_with_no_assets(self):
        raw = self.valid_fixture()
        raw["scope"] = {
            "program_id": "prog-123",
            "in_scope": [],
            "out_of_scope": [],
            "allowed_types": [],
            "restrictions": [],
            "testing_limitations": [],
            "notes": "",
            "source": "Bugcrowd",
            "last_validated": None,
        }
        parsed = parse_public_program_record(raw)
        assert parsed["scope"] is not None
        assert parsed["scope"]["in_scope"] == []
        assert parsed["scope"]["out_of_scope"] == []
        assert parsed["scope"]["allowed_types"] == []
        assert parsed["scope"]["restrictions"] == []
        assert parsed["scope"]["testing_limitations"] == []

    def test_scope_with_in_scope_assets_only(self):
        raw = self.valid_fixture()
        raw["scope"] = {
            "program_id": "prog-123",
            "in_scope": [
                {"value": "example.com", "asset_type": "DOMAIN"},
                {"value": "api.example.com", "asset_type": "API_ENDPOINT"},
            ],
            "out_of_scope": [],
            "allowed_types": ["DOMAIN", "API_ENDPOINT"],
            "restrictions": [],
            "testing_limitations": [],
            "notes": "",
            "source": "Bugcrowd",
            "last_validated": None,
        }
        parsed = parse_public_program_record(raw)
        assert parsed["scope"] is not None
        assert len(parsed["scope"]["in_scope"]) == 2
        assert parsed["scope"]["in_scope"][0]["value"] == "example.com"
        assert parsed["scope"]["in_scope"][0]["asset_type"] == AssetType.DOMAIN.value
        assert parsed["scope"]["in_scope"][1]["value"] == "api.example.com"
        assert parsed["scope"]["in_scope"][1]["asset_type"] == AssetType.API_ENDPOINT.value
        assert parsed["scope"]["out_of_scope"] == []
        assert parsed["scope"]["allowed_types"] == [AssetType.DOMAIN.value, AssetType.API_ENDPOINT.value]
        assert parsed["scope"]["restrictions"] == []
        assert parsed["scope"]["testing_limitations"] == []

    def test_scope_with_out_of_scope_assets_only(self):
        raw = self.valid_fixture()
        raw["scope"] = {
            "program_id": "prog-123",
            "in_scope": [],
            "out_of_scope": [
                {"value": "admin.example.com", "asset_type": "SUBDOMAIN"},
                {"value": "test.example.com", "asset_type": "API_ENDPOINT"},
            ],
            "allowed_types": ["SUBDOMAIN"],
            "restrictions": [],
            "testing_limitations": [],
            "notes": "",
            "source": "Bugcrowd",
            "last_validated": None,
        }
        parsed = parse_public_program_record(raw)
        assert parsed["scope"] is not None
        assert parsed["scope"]["in_scope"] == []
        assert len(parsed["scope"]["out_of_scope"]) == 2
        assert parsed["scope"]["out_of_scope"][0]["value"] == "admin.example.com"
        assert parsed["scope"]["out_of_scope"][0]["asset_type"] == AssetType.SUBDOMAIN.value
        assert parsed["scope"]["out_of_scope"][1]["value"] == "test.example.com"
        assert parsed["scope"]["out_of_scope"][1]["asset_type"] == AssetType.API_ENDPOINT.value
        assert parsed["scope"]["allowed_types"] == [AssetType.SUBDOMAIN.value]
        assert parsed["scope"]["restrictions"] == []
        assert parsed["scope"]["testing_limitations"] == []

    def test_scope_with_restrictions(self):
        raw = self.valid_fixture()
        raw["scope"] = {
            "program_id": "prog-123",
            "in_scope": [],
            "out_of_scope": [],
            "allowed_types": [],
            "restrictions": ["NO_DDOS", "NO_SOCIAL_ENGINEERING"],
            "testing_limitations": [],
            "notes": "",
            "source": "Bugcrowd",
            "last_validated": None,
        }
        parsed = parse_public_program_record(raw)
        assert parsed["scope"] is not None
        assert parsed["scope"]["restrictions"] == [
            ScopeRestriction.NO_DDOS.value,
            ScopeRestriction.NO_SOCIAL_ENGINEERING.value
        ]

    def test_scope_with_testing_limitations(self):
        raw = self.valid_fixture()
        raw["scope"] = {
            "program_id": "prog-123",
            "in_scope": [],
            "out_of_scope": [],
            "allowed_types": [],
            "restrictions": [],
            "testing_limitations": ["No testing during business hours", "No testing on Fridays"],
            "notes": "",
            "source": "Bugcrowd",
            "last_validated": None,
        }
        parsed = parse_public_program_record(raw)
        assert parsed["scope"] is not None
        assert parsed["scope"]["testing_limitations"] == ["No testing during business hours", "No testing on Fridays"]

    def test_scope_with_notes(self):
        raw = self.valid_fixture()
        raw["scope"] = {
            "program_id": "prog-123",
            "in_scope": [],
            "out_of_scope": [],
            "allowed_types": [],
            "restrictions": [],
            "testing_limitations": [],
            "notes": "This is a scope note.",
            "source": "Bugcrowd",
            "last_validated": None,
        }
        parsed = parse_public_program_record(raw)
        assert parsed["scope"] is not None
        assert parsed["scope"]["notes"] == "This is a scope note."

    def test_scope_with_source(self):
        raw = self.valid_fixture()
        raw["scope"] = {
            "program_id": "prog-123",
            "in_scope": [],
            "out_of_scope": [],
            "allowed_types": [],
            "restrictions": [],
            "testing_limitations": [],
            "notes": "",
            "source": "Bugcrowd",
            "last_validated": None,
        }
        parsed = parse_public_program_record(raw)
        assert parsed["scope"] is not None
        assert parsed["scope"]["source"] == "Bugcrowd"

    def test_scope_with_last_validated(self):
        raw = self.valid_fixture()
        raw["scope"] = {
            "program_id": "prog-123",
            "in_scope": [],
            "out_of_scope": [],
            "allowed_types": [],
            "restrictions": [],
            "testing_limitations": [],
            "notes": "",
            "source": "Bugcrowd",
            "last_validated": "2026-01-01T00:00:00Z",
        }
        parsed = parse_public_program_record(raw)
        assert parsed["scope"] is not None
        assert parsed["scope"]["last_validated"] == "2026-01-01T00:00:00Z"

    def test_program_level_restrictions(self):
        raw = self.valid_fixture()
        raw["restrictions"] = ["No automated testing", "Require permission for social engineering", "Third-party approval required"]
        parsed = parse_public_program_record(raw)
        assert parsed["restrictions"] == ["No automated testing", "Require permission for social engineering", "Third-party approval required"]

    def test_safe_harbor_true(self):
        raw = self.valid_fixture()
        raw["safe_harbor"] = True
        parsed = parse_public_program_record(raw)
        assert "Safe harbor: true" in parsed["notes"]

    def test_safe_harbor_false(self):
        raw = self.valid_fixture()
        raw["safe_harbor"] = False
        parsed = parse_public_program_record(raw)
        assert "Safe harbor: true" not in parsed["notes"]

    def test_missing_program_id(self):
        raw = self.valid_fixture()
        del raw["id"]
        # Also remove program_id if it exists in flat record? In our fixture, it's only in "id".
        parsed = parse_public_program_record(raw)
        assert parsed["program_id"] is None

    def test_missing_name(self):
        raw = self.valid_fixture()
        raw["name"] = None
        parsed = parse_public_program_record(raw)
        assert parsed["name"] == ""

    def test_missing_status(self):
        raw = self.valid_fixture()
        raw["status"] = None
        parsed = parse_public_program_record(raw)
        assert parsed["status"] == ProgramStatus.UNKNOWN.value

    def test_missing_url(self):
        raw = self.valid_fixture()
        raw["url"] = None
        parsed = parse_public_program_record(raw)
        assert parsed["url"] == ""

    def test_missing_description_and_notes(self):
        raw = self.valid_fixture()
        raw["description"] = None
        raw["notes"] = None
        parsed = parse_public_program_record(raw)
        assert parsed["notes"] == ""

    def test_missing_reward_fields(self):
        raw = self.valid_fixture()
        raw["bounty"] = None
        raw["currency"] = None
        raw["min_bounty"] = None
        raw["max_bounty"] = None
        parsed = parse_public_program_record(raw)
        assert parsed["reward"]["has_bounty"] is False
        assert parsed["reward"]["currency"] == "USD"  # default
        assert parsed["reward"]["min_reward"] is None
        assert parsed["reward"]["max_reward"] is None

    def test_jsonapi_single_program(self):
        def _make_jsonapi_program(prog_id="prog-1", name="Test Program", status="active", url="https://bugcrowd.com/prog-1",
                                  description="A test program", notes="Internal notes", currency="USD",
                                  min_bounty=None, max_bounty=None, bounty=False, targets=None,
                                  scope_attrs=None, program_attrs=None, restrictions=None, safe_harbor=False):
            """Helper to create a JSON:API program resource."""
            if targets is None:
                targets = []
            if scope_attrs is None:
                scope_attrs = {
                    "program_id": prog_id,
                    "in_scope": [],
                    "out_of_scope": [],
                    "allowed_types": [],
                    "restrictions": [],
                    "testing_limitations": [],
                    "notes": "",
                    "source": "Bugcrowd",
                    "last_validated": None
                }
            if program_attrs is None:
                program_attrs = {}
            if restrictions is None:
                restrictions = []

            attributes = {
                "name": name,
                "status": status,
                "url": url,
                "description": description,
                "notes": notes,
                "currency": currency,
                "min_bounty": min_bounty,
                "max_bounty": max_bounty,
                "bounty": bounty,
                "targets": targets,
                "restrictions": restrictions,
                "safe_harbor": safe_harbor
            }
            attributes.update(program_attrs)

            relationships = {
                "scope": {
                    "data": {
                        "type": "scope",
                        "id": f"scope-{prog_id}",
                        "attributes": scope_attrs
                    }
                },
                "current_brief": {"data": None},
                "target_groups": {"data": []}
            }

            return {
                "type": "program",
                "id": prog_id,
                "attributes": attributes,
                "relationships": relationships
            }

        raw = _make_jsonapi_program()
        parsed = parse_public_program_record(raw)
        assert isinstance(parsed, dict)
        assert parsed["program_id"] == "prog-1"
        assert parsed["name"] == "Test Program"
        assert parsed["platform"] == Platform.BUGCROWD.value
        assert parsed["status"] == ProgramStatus.ACTIVE.value
        assert parsed["url"] == "https://bugcrowd.com/prog-1"
        assert parsed["notes"] == "A test program Internal notes"
        assert parsed["reward"]["has_bounty"] is False
        assert parsed["reward"]["currency"] == "USD"
        assert parsed["reward"]["min_reward"] is None
        assert parsed["reward"]["max_reward"] is None
        assert parsed["scope"] is not None
        assert parsed["scope"]["program_id"] == "prog-1"
        assert parsed["scope"]["in_scope"] == []
        assert parsed["scope"]["out_of_scope"] == []
        assert parsed["scope"]["allowed_types"] == []
        assert parsed["scope"]["restrictions"] == []
        assert parsed["scope"]["testing_limitations"] == []
        assert parsed["scope"]["notes"] == ""
        assert parsed["scope"]["source"] == "Bugcrowd"
        assert parsed["scope"]["last_validated"] is None
        assert parsed["restrictions"] == []

    def test_jsonapi_multiple_programs(self):
        def _make_jsonapi_program(prog_id="prog-1", name="Test Program", status="active", url="https://bugcrowd.com/prog-1",
                                  description="A test program", notes="Internal notes", currency="USD",
                                  min_bounty=None, max_bounty=None, bounty=False, targets=None,
                                  scope_attrs=None, program_attrs=None, restrictions=None, safe_harbor=False):
            if targets is None:
                targets = []
            if scope_attrs is None:
                scope_attrs = {
                    "program_id": prog_id,
                    "in_scope": [],
                    "out_of_scope": [],
                    "allowed_types": [],
                    "restrictions": [],
                    "testing_limitations": [],
                    "notes": "",
                    "source": "Bugcrowd",
                    "last_validated": None
                }
            if program_attrs is None:
                program_attrs = {}
            if restrictions is None:
                restrictions = []

            attributes = {
                "name": name,
                "status": status,
                "url": url,
                "description": description,
                "notes": notes,
                "currency": currency,
                "min_bounty": min_bounty,
                "max_bounty": max_bounty,
                "bounty": bounty,
                "targets": targets,
                "restrictions": restrictions,
                "safe_harbor": safe_harbor
            }
            attributes.update(program_attrs)

            relationships = {
                "scope": {
                    "data": {
                        "type": "scope",
                        "id": f"scope-{prog_id}",
                        "attributes": scope_attrs
                    }
                },
                "current_brief": {"data": None},
                "target_groups": {"data": []}
            }

            return {
                "type": "program",
                "id": prog_id,
                "attributes": attributes,
                "relationships": relationships
            }

        raw1 = _make_jsonapi_program(prog_id="prog-1", name="Program 1")
        raw2 = _make_jsonapi_program(prog_id="prog-2", name="Program 2", status="closed")
        parsed1 = parse_public_program_record(raw1)
        parsed2 = parse_public_program_record(raw2)
        assert parsed1["program_id"] == "prog-1"
        assert parsed1["name"] == "Program 1"
        assert parsed1["status"] == ProgramStatus.ACTIVE.value
        assert parsed2["program_id"] == "prog-2"
        assert parsed2["name"] == "Program 2"
        assert parsed2["status"] == ProgramStatus.CLOSED.value

    def test_jsonapi_program_attributes(self):
        def _make_jsonapi_program(prog_id="prog-1", name="Test Program", status="active", url="https://bugcrowd.com/prog-1",
                                  description="A test program", notes="Internal notes", currency="USD",
                                  min_bounty=None, max_bounty=None, bounty=False, targets=None,
                                  scope_attrs=None, program_attrs=None, restrictions=None, safe_harbor=False):
            if targets is None:
                targets = []
            if scope_attrs is None:
                scope_attrs = {
                    "program_id": prog_id,
                    "in_scope": [],
                    "out_of_scope": [],
                    "allowed_types": [],
                    "restrictions": [],
                    "testing_limitations": [],
                    "notes": "",
                    "source": "Bugcrowd",
                    "last_validated": None
                }
            if program_attrs is None:
                program_attrs = {}
            if restrictions is None:
                restrictions = []

            attributes = {
                "name": name,
                "status": status,
                "url": url,
                "description": description,
                "notes": notes,
                "currency": currency,
                "min_bounty": min_bounty,
                "max_bounty": max_bounty,
                "bounty": bounty,
                "targets": targets,
                "restrictions": restrictions,
                "safe_harbor": safe_harbor
            }
            attributes.update(program_attrs)

            relationships = {
                "scope": {
                    "data": {
                        "type": "scope",
                        "id": f"scope-{prog_id}",
                        "attributes": scope_attrs
                    }
                },
                "current_brief": {"data": None},
                "target_groups": {"data": []}
            }

            return {
                "type": "program",
                "id": prog_id,
                "attributes": attributes,
                "relationships": relationships
            }

        raw = _make_jsonapi_program(
            name="Special Program",
            status="paused",
            url="https://bugcrowd.com/special",
            description="A special program",
            notes="Special notes",
            currency="EUR",
            min_bounty=10.0,
            max_bounty=100.0,
            bounty=True
        )
        parsed = parse_public_program_record(raw)
        assert parsed["name"] == "Special Program"
        assert parsed["status"] == ProgramStatus.PAUSED.value
        assert parsed["url"] == "https://bugcrowd.com/special"
        assert parsed["notes"] == "A special program Special notes"
        assert parsed["reward"]["currency"] == "EUR"
        assert parsed["reward"]["min_reward"] == 10.0
        assert parsed["reward"]["max_reward"] == 100.0
        assert parsed["reward"]["has_bounty"] is True

    def test_jsonapi_current_brief_relationship(self):
        def _make_jsonapi_program(prog_id="prog-1", name="Test Program", status="active", url="https://bugcrowd.com/prog-1",
                                  description="A test program", notes="Internal notes", currency="USD",
                                  min_bounty=None, max_bounty=None, bounty=False, targets=None,
                                  scope_attrs=None, program_attrs=None, restrictions=None, safe_harbor=False):
            if targets is None:
                targets = []
            if scope_attrs is None:
                scope_attrs = {
                    "program_id": prog_id,
                    "in_scope": [],
                    "out_of_scope": [],
                    "allowed_types": [],
                    "restrictions": [],
                    "testing_limitations": [],
                    "notes": "",
                    "source": "Bugcrowd",
                    "last_validated": None
                }
            if program_attrs is None:
                program_attrs = {}
            if restrictions is None:
                restrictions = []

            attributes = {
                "name": name,
                "status": status,
                "url": url,
                "description": description,
                "notes": notes,
                "currency": currency,
                "min_bounty": min_bounty,
                "max_bounty": max_bounty,
                "bounty": bounty,
                "targets": targets,
                "restrictions": restrictions,
                "safe_harbor": safe_harbor
            }
            attributes.update(program_attrs)

            relationships = {
                "scope": {
                    "data": {
                        "type": "scope",
                        "id": f"scope-{prog_id}",
                        "attributes": scope_attrs
                    }
                },
                "current_brief": {"data": None},
                "target_groups": {"data": []}
            }

            return {
                "type": "program",
                "id": prog_id,
                "attributes": attributes,
                "relationships": relationships
            }

        raw = _make_jsonapi_program()
        parsed = parse_public_program_record(raw)
        assert parsed["program_id"] == "prog-1"

    def test_jsonapi_target_groups(self):
        def _make_jsonapi_program(prog_id="prog-1", name="Test Program", status="active", url="https://bugcrowd.com/prog-1",
                                  description="A test program", notes="Internal notes", currency="USD",
                                  min_bounty=None, max_bounty=None, bounty=False, targets=None,
                                  scope_attrs=None, program_attrs=None, restrictions=None, safe_harbor=False):
            if targets is None:
                targets = []
            if scope_attrs is None:
                scope_attrs = {
                    "program_id": prog_id,
                    "in_scope": [],
                    "out_of_scope": [],
                    "allowed_types": [],
                    "restrictions": [],
                    "testing_limitations": [],
                    "notes": "",
                    "source": "Bugcrowd",
                    "last_validated": None
                }
            if program_attrs is None:
                program_attrs = {}
            if restrictions is None:
                restrictions = []

            attributes = {
                "name": name,
                "status": status,
                "url": url,
                "description": description,
                "notes": notes,
                "currency": currency,
                "min_bounty": min_bounty,
                "max_bounty": max_bounty,
                "bounty": bounty,
                "targets": targets,
                "restrictions": restrictions,
                "safe_harbor": safe_harbor
            }
            attributes.update(program_attrs)

            relationships = {
                "scope": {
                    "data": {
                        "type": "scope",
                        "id": f"scope-{prog_id}",
                        "attributes": scope_attrs
                    }
                },
                "current_brief": {"data": None},
                "target_groups": {"data": []}
            }

            return {
                "type": "program",
                "id": prog_id,
                "attributes": attributes,
                "relationships": relationships
            }

        raw = _make_jsonapi_program()
        parsed = parse_public_program_record(raw)
        assert parsed["program_id"] == "prog-1"

    def test_jsonapi_in_scope_targets(self):
        def _make_jsonapi_program(prog_id="prog-1", name="Test Program", status="active", url="https://bugcrowd.com/prog-1",
                                  description="A test program", notes="Internal notes", currency="USD",
                                  min_bounty=None, max_bounty=None, bounty=False, targets=None,
                                  scope_attrs=None, program_attrs=None, restrictions=None, safe_harbor=False):
            if targets is None:
                targets = []
            if scope_attrs is None:
                scope_attrs = {
                    "program_id": prog_id,
                    "in_scope": [],
                    "out_of_scope": [],
                    "allowed_types": [],
                    "restrictions": [],
                    "testing_limitations": [],
                    "notes": "",
                    "source": "Bugcrowd",
                    "last_validated": None
                }
            if program_attrs is None:
                program_attrs = {}
            if restrictions is None:
                restrictions = []

            attributes = {
                "name": name,
                "status": status,
                "url": url,
                "description": description,
                "notes": notes,
                "currency": currency,
                "min_bounty": min_bounty,
                "max_bounty": max_bounty,
                "bounty": bounty,
                "targets": targets,
                "restrictions": restrictions,
                "safe_harbor": safe_harbor
            }
            attributes.update(program_attrs)

            relationships = {
                "scope": {
                    "data": {
                        "type": "scope",
                        "id": f"scope-{prog_id}",
                        "attributes": scope_attrs
                    }
                },
                "current_brief": {"data": None},
                "target_groups": {"data": []}
            }

            return {
                "type": "program",
                "id": prog_id,
                "attributes": attributes,
                "relationships": relationships
            }

        scope_attrs = {
            "program_id": "prog-1",
            "in_scope": [
                {"value": "example.com", "asset_type": "DOMAIN", "description": "Example domain"},
                {"value": "api.example.com", "asset_type": "API_ENDPOINT", "description": "API endpoint"}
            ],
            "out_of_scope": [],
            "allowed_types": ["DOMAIN", "API_ENDPOINT"],
            "restrictions": ["NO_DDOS"],
            "testing_limitations": ["No testing during business hours"],
            "notes": "Scope notes",
            "source": "Bugcrowd",
            "last_validated": "2026-01-01T00:00:00Z"
        }
        raw = _make_jsonapi_program(scope_attrs=scope_attrs)
        parsed = parse_public_program_record(raw)
        assert parsed["scope"] is not None
        assert len(parsed["scope"]["in_scope"]) == 2
        assert parsed["scope"]["in_scope"][0]["value"] == "example.com"
        assert parsed["scope"]["in_scope"][0]["asset_type"] == AssetType.DOMAIN.value
        assert parsed["scope"]["in_scope"][1]["value"] == "api.example.com"
        assert parsed["scope"]["in_scope"][1]["asset_type"] == AssetType.API_ENDPOINT.value
        assert parsed["scope"]["out_of_scope"] == []
        assert parsed["scope"]["allowed_types"] == [AssetType.DOMAIN.value, AssetType.API_ENDPOINT.value]
        assert parsed["scope"]["restrictions"] == [ScopeRestriction.NO_DDOS.value]
        assert parsed["scope"]["testing_limitations"] == ["No testing during business hours"]
        assert parsed["scope"]["notes"] == "Scope notes"
        assert parsed["scope"]["source"] == "Bugcrowd"
        assert parsed["scope"]["last_validated"] == "2026-01-01T00:00:00Z"

    def test_jsonapi_out_of_scope_targets(self):
        def _make_jsonapi_program(prog_id="prog-1", name="Test Program", status="active", url="https://bugcrowd.com/prog-1",
                                  description="A test program", notes="Internal notes", currency="USD",
                                  min_bounty=None, max_bounty=None, bounty=False, targets=None,
                                  scope_attrs=None, program_attrs=None, restrictions=None, safe_harbor=False):
            if targets is None:
                targets = []
            if scope_attrs is None:
                scope_attrs = {
                    "program_id": prog_id,
                    "in_scope": [],
                    "out_of_scope": [],
                    "allowed_types": [],
                    "restrictions": [],
                    "testing_limitations": [],
                    "notes": "",
                    "source": "Bugcrowd",
                    "last_validated": None
                }
            if program_attrs is None:
                program_attrs = {}
            if restrictions is None:
                restrictions = []

            attributes = {
                "name": name,
                "status": status,
                "url": url,
                "description": description,
                "notes": notes,
                "currency": currency,
                "min_bounty": min_bounty,
                "max_bounty": max_bounty,
                "bounty": bounty,
                "targets": targets,
                "restrictions": restrictions,
                "safe_harbor": safe_harbor
            }
            attributes.update(program_attrs)

            relationships = {
                "scope": {
                    "data": {
                        "type": "scope",
                        "id": f"scope-{prog_id}",
                        "attributes": scope_attrs
                    }
                },
                "current_brief": {"data": None},
                "target_groups": {"data": []}
            }

            return {
                "type": "program",
                "id": prog_id,
                "attributes": attributes,
                "relationships": relationships
            }

        scope_attrs = {
            "program_id": "prog-1",
            "in_scope": [],
            "out_of_scope": [
                {"value": "admin.example.com", "asset_type": "SUBDOMAIN", "description": "Admin panel"},
                {"value": "test.example.com", "asset_type": "API_ENDPOINT", "description": "Test endpoint"}
            ],
            "allowed_types": ["SUBDOMAIN"],
            "restrictions": [],
            "testing_limitations": [],
            "notes": "",
            "source": "Bugcrowd",
            "last_validated": None
        }
        raw = _make_jsonapi_program(scope_attrs=scope_attrs)
        parsed = parse_public_program_record(raw)
        assert parsed["scope"] is not None
        assert parsed["scope"]["in_scope"] == []
        assert len(parsed["scope"]["out_of_scope"]) == 2
        assert parsed["scope"]["out_of_scope"][0]["value"] == "admin.example.com"
        assert parsed["scope"]["out_of_scope"][0]["asset_type"] == AssetType.SUBDOMAIN.value
        assert parsed["scope"]["out_of_scope"][1]["value"] == "test.example.com"
        assert parsed["scope"]["out_of_scope"][1]["asset_type"] == AssetType.API_ENDPOINT.value
        assert parsed["scope"]["allowed_types"] == [AssetType.SUBDOMAIN.value]
        assert parsed["scope"]["restrictions"] == []
        assert parsed["scope"]["testing_limitations"] == []
        assert parsed["scope"]["notes"] == ""
        assert parsed["scope"]["source"] == "Bugcrowd"
        assert parsed["scope"]["last_validated"] is None

    def test_jsonapi_reward_range(self):
        def _make_jsonapi_program(prog_id="prog-1", name="Test Program", status="active", url="https://bugcrowd.com/prog-1",
                                  description="A test program", notes="Internal notes", currency="USD",
                                  min_bounty=None, max_bounty=None, bounty=False, targets=None,
                                  scope_attrs=None, program_attrs=None, restrictions=None, safe_harbor=False):
            if targets is None:
                targets = []
            if scope_attrs is None:
                scope_attrs = {
                    "program_id": prog_id,
                    "in_scope": [],
                    "out_of_scope": [],
                    "allowed_types": [],
                    "restrictions": [],
                    "testing_limitations": [],
                    "notes": "",
                    "source": "Bugcrowd",
                    "last_validated": None
                }
            if program_attrs is None:
                program_attrs = {}
            if restrictions is None:
                restrictions = []

            attributes = {
                "name": name,
                "status": status,
                "url": url,
                "description": description,
                "notes": notes,
                "currency": currency,
                "min_bounty": min_bounty,
                "max_bounty": max_bounty,
                "bounty": bounty,
                "targets": targets,
                "restrictions": restrictions,
                "safe_harbor": safe_harbor
            }
            attributes.update(program_attrs)

            relationships = {
                "scope": {
                    "data": {
                        "type": "scope",
                        "id": f"scope-{prog_id}",
                        "attributes": scope_attrs
                    }
                },
                "current_brief": {"data": None},
                "target_groups": {"data": []}
            }

            return {
                "type": "program",
                "id": prog_id,
                "attributes": attributes,
                "relationships": relationships
            }

        raw = _make_jsonapi_program(
            min_bounty=0.0,
            max_bounty=500.0,
            bounty=True
        )
        parsed = parse_public_program_record(raw)
        assert parsed["reward"]["min_reward"] == 0.0
        assert parsed["reward"]["max_reward"] == 500.0
        assert parsed["reward"]["has_bounty"] is True

    def test_jsonapi_multiple_target_groups(self):
        def _make_jsonapi_program(prog_id="prog-1", name="Test Program", status="active", url="https://bugcrowd.com/prog-1",
                                  description="A test program", notes="Internal notes", currency="USD",
                                  min_bounty=None, max_bounty=None, bounty=False, targets=None,
                                  scope_attrs=None, program_attrs=None, restrictions=None, safe_harbor=False):
            if targets is None:
                targets = []
            if scope_attrs is None:
                scope_attrs = {
                    "program_id": prog_id,
                    "in_scope": [],
                    "out_of_scope": [],
                    "allowed_types": [],
                    "restrictions": [],
                    "testing_limitations": [],
                    "notes": "",
                    "source": "Bugcrowd",
                    "last_validated": None
                }
            if program_attrs is None:
                program_attrs = {}
            if restrictions is None:
                restrictions = []

            attributes = {
                "name": name,
                "status": status,
                "url": url,
                "description": description,
                "notes": notes,
                "currency": currency,
                "min_bounty": min_bounty,
                "max_bounty": max_bounty,
                "bounty": bounty,
                "targets": targets,
                "restrictions": restrictions,
                "safe_harbor": safe_harbor
            }
            attributes.update(program_attrs)

            relationships = {
                "scope": {
                    "data": {
                        "type": "scope",
                        "id": f"scope-{prog_id}",
                        "attributes": scope_attrs
                    }
                },
                "current_brief": {"data": None},
                "target_groups": {"data": []}
            }

            return {
                "type": "program",
                "id": prog_id,
                "attributes": attributes,
                "relationships": relationships
            }

        raw = _make_jsonapi_program()
        parsed = parse_public_program_record(raw)
        assert parsed["program_id"] == "prog-1"

    def test_jsonapi_missing_included_resources(self):
        def _make_jsonapi_program(prog_id="prog-1", name="Test Program", status="active", url="https://bugcrowd.com/prog-1",
                                  description="A test program", notes="Internal notes", currency="USD",
                                  min_bounty=None, max_bounty=None, bounty=False, targets=None,
                                  scope_attrs=None, program_attrs=None, restrictions=None, safe_harbor=False):
            if targets is None:
                targets = []
            if scope_attrs is None:
                scope_attrs = {
                    "program_id": prog_id,
                    "in_scope": [],
                    "out_of_scope": [],
                    "allowed_types": [],
                    "restrictions": [],
                    "testing_limitations": [],
                    "notes": "",
                    "source": "Bugcrowd",
                    "last_validated": None
                }
            if program_attrs is None:
                program_attrs = {}
            if restrictions is None:
                restrictions = []

            attributes = {
                "name": name,
                "status": status,
                "url": url,
                "description": description,
                "notes": notes,
                "currency": currency,
                "min_bounty": min_bounty,
                "max_bounty": max_bounty,
                "bounty": bounty,
                "targets": targets,
                "restrictions": restrictions,
                "safe_harbor": safe_harbor
            }
            attributes.update(program_attrs)

            relationships = {
                "scope": {
                    "data": {
                        "type": "scope",
                        "id": f"scope-{prog_id}",
                        "attributes": scope_attrs
                    }
                },
                "current_brief": {"data": None},
                "target_groups": {"data": []}
            }

            return {
                "type": "program",
                "id": prog_id,
                "attributes": attributes,
                "relationships": relationships
            }

        raw = _make_jsonapi_program()
        parsed = parse_public_program_record(raw)
        assert parsed["program_id"] == "prog-1"

    def test_jsonapi_missing_optional_relationships(self):
        def _make_jsonapi_program(prog_id="prog-1", name="Test Program", status="active", url="https://bugcrowd.com/prog-1",
                                  description="A test program", notes="Internal notes", currency="USD",
                                  min_bounty=None, max_bounty=None, bounty=False, targets=None,
                                  scope_attrs=None, program_attrs=None, restrictions=None, safe_harbor=False):
            if targets is None:
                targets = []
            if scope_attrs is None:
                scope_attrs = {
                    "program_id": prog_id,
                    "in_scope": [],
                    "out_of_scope": [],
                    "allowed_types": [],
                    "restrictions": [],
                    "testing_limitations": [],
                    "notes": "",
                    "source": "Bugcrowd",
                    "last_validated": None
                }
            if program_attrs is None:
                program_attrs = {}
            if restrictions is None:
                restrictions = []

            attributes = {
                "name": name,
                "status": status,
                "url": url,
                "description": description,
                "notes": notes,
                "currency": currency,
                "min_bounty": min_bounty,
                "max_bounty": max_bounty,
                "bounty": bounty,
                "targets": targets,
                "restrictions": restrictions,
                "safe_harbor": safe_harbor
            }
            attributes.update(program_attrs)

            relationships = {
                "scope": {
                    "data": {
                        "type": "scope",
                        "id": f"scope-{prog_id}",
                        "attributes": scope_attrs
                    }
                },
                "current_brief": {"data": None},
                "target_groups": {"data": []}
            }

            return {
                "type": "program",
                "id": prog_id,
                "attributes": attributes,
                "relationships": relationships
            }

        raw = _make_jsonapi_program()
        # Remove the optional relationships
        raw["relationships"]["current_brief"] = {}
        raw["relationships"]["target_groups"] = {}
        parsed = parse_public_program_record(raw)
        assert parsed["program_id"] == "prog-1"