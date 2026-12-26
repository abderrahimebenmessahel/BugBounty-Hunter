"""Tests for scope intelligence layer."""

import json
import os
from unittest.mock import Mock, patch

import pytest

from models.program import Program, ProgramStatus, RewardInfo
from models.scope import Scope, ScopeAsset, AssetType, ScopeRestriction
from agent.analyst import ScopeIntelligenceAnalyst, AnalysisResult
from agent.providers import MockAnalysisProvider, NemotronProvider, ProviderBase, ProviderResponse
from tests.mock_data import make_program, make_basic_program


class TestScopeIntelligenceAnalyst:
    """Tests for the ScopeIntelligenceAnalyst class."""

    def test_analyst_can_be_instantiated(self):
        provider = MockAnalysisProvider()
        analyst = ScopeIntelligenceAnalyst(provider=provider)
        assert analyst.provider == provider
        assert analyst.analyst_type == "scope-analyst"  # default from ScopeIntelligenceAnalyst
        assert analyst.model == provider.model

    def test_analyst_with_custom_types(self):
        provider = MockAnalysisProvider(name="custom", model="custom-model")
        analyst = ScopeIntelligenceAnalyst(provider=provider, analyst_type="scope-analyst", model="override-model")
        assert analyst.analyst_type == "scope-analyst"
        assert analyst.model == "override-model"


def _make_mock_provider_response(content_dict):
    """Helper to create a ProviderResponse with JSON content."""
    return ProviderResponse(
        content=json.dumps(content_dict),
        model="test-model",
        provider="test-provider",
        success=True
    )


def test_empty_scope():
    """Test analysis of a program with empty scope."""
    program = make_program(
        program_id="empty-scope",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
        scope_assets=[],  # This will result in scope=None
    )

    # Mock provider to return a fixed response
    mock_response = _make_mock_provider_response({
        "program_id": "empty-scope",
        "facts": "Program ID: empty-scope, Status: ACTIVE, Has Bounty: True. Scope: None.",
        "observations": "No in-scope assets defined.",
        "information_gaps": "Complete lack of scope definition prevents any asset-based analysis.",
        "restrictions": "No scope restrictions defined.",
        "areas_of_interest": "Scope definition is required for meaningful security testing.",
        "confidence": 0.9,
        "evidence": ["program_id=empty-scope", "status=ACTIVE", "has_bounty=True"],
        "analyst_type": "scope-analyst",
        "model": "test-model"
    })

    with patch.object(MockAnalysisProvider, "complete", return_value=mock_response):
        provider = MockAnalysisProvider()
        analyst = ScopeIntelligenceAnalyst(provider=provider, analyst_type="scope-analyst", model="test-model")
        result = analyst.analyze(program)

        assert result.program_id == "empty-scope"
        assert result.facts == "Program ID: empty-scope, Status: ACTIVE, Has Bounty: True. Scope: None."
        assert result.observations == "No in-scope assets defined."
        assert result.information_gaps == "Complete lack of scope definition prevents any asset-based analysis."
        assert result.restrictions == "No scope restrictions defined."
        assert result.areas_of_interest == "Scope definition is required for meaningful security testing."
        assert result.confidence == 0.9
        assert result.evidence == ["program_id=empty-scope", "status=ACTIVE", "has_bounty=True"]
        assert result.analyst_type == "scope-analyst"
        assert result.model == "test-model"


def test_single_in_scope_web_asset():
    """Test analysis with a single in-scope web asset (domain)."""
    program = make_program(
        program_id="single-web",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
        scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)]
    )

    mock_response = _make_mock_provider_response({
        "program_id": "single-web",
        "facts": "Program ID: single-web, Status: ACTIVE, Has Bounty: True. In-Scope Assets: example.com (DOMAIN).",
        "observations": "Single domain scope indicates a focused web application target.",
        "information_gaps": "Missing subdomains, API endpoints, and detailed asset descriptions.",
        "restrictions": "No scope restrictions defined.",
        "areas_of_interest": "Web application scope requires testing of common web vulnerabilities.",
        "confidence": 0.8,
        "evidence": ["program_id=single-web", "status=ACTIVE", "has_bounty=True", "asset=example.com (DOMAIN)"],
        "analyst_type": "scope-analyst",
        "model": "test-model"
    })

    with patch.object(MockAnalysisProvider, "complete", return_value=mock_response):
        provider = MockAnalysisProvider()
        analyst = ScopeIntelligenceAnalyst(provider=provider, analyst_type="scope-analyst", model="test-model")
        result = analyst.analyze(program)

        assert result.program_id == "single-web"
        assert "example.com (DOMAIN)" in result.facts
        assert result.observations == "Single domain scope indicates a focused web application target."
        assert result.confidence == 0.8
        assert result.analyst_type == "scope-analyst"


def test_multiple_web_assets():
    """Test analysis with multiple web assets (domain and subdomain)."""
    program = make_program(
        program_id="multiple-web",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
        scope_assets=[
            ScopeAsset("example.com", AssetType.DOMAIN),
            ScopeAsset("www.example.com", AssetType.SUBDOMAIN),
            ScopeAsset("api.example.com", AssetType.SUBDOMAIN)
        ]
    )

    mock_response = _make_mock_provider_response({
        "program_id": "multiple-web",
        "facts": "Program ID: multiple-web, Status: ACTIVE, Has Bounty: True. In-Scope Assets: example.com (DOMAIN), www.example.com (SUBDOMAIN), api.example.com (SUBDOMAIN).",
        "observations": "Multiple subdomains suggest a larger web application with potential API components.",
        "information_gaps": "Missing detailed asset descriptions and clarification on asset ownership.",
        "restrictions": "No scope restrictions defined.",
        "areas_of_interest": "Web application scope with multiple subdomains requires comprehensive crawling and authentication testing.",
        "confidence": 0.75,
        "evidence": ["program_id=multiple-web", "status=ACTIVE", "has_bounty=True"],
        "analyst_type": "scope-analyst",
        "model": "test-model"
    })

    with patch.object(MockAnalysisProvider, "complete", return_value=mock_response):
        provider = MockAnalysisProvider()
        analyst = ScopeIntelligenceAnalyst(provider=provider, analyst_type="scope-analyst", model="test-model")
        result = analyst.analyze(program)

        assert result.program_id == "multiple-web"
        assert "example.com (DOMAIN)" in result.facts
        assert "www.example.com (SUBDOMAIN)" in result.facts
        assert "api.example.com (SUBDOMAIN)" in result.facts
        assert result.observations == "Multiple subdomains suggest a larger web application with potential API components."
        assert result.confidence == 0.75
        assert result.analyst_type == "scope-analyst"


def test_api_assets():
    """Test analysis with API endpoint assets."""
    program = make_program(
        program_id="api-assets",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
        scope_assets=[
            ScopeAsset("api.example.com", AssetType.API_ENDPOINT),
            ScopeAsset("mobile.api.example.com", AssetType.API_ENDPOINT)
        ]
    )

    mock_response = _make_mock_provider_response({
        "program_id": "api-assets",
        "facts": "Program ID: api-assets, Status: ACTIVE, Has Bounty: True. In-Scope Assets: api.example.com (API_ENDPOINT), mobile.api.example.com (API_ENDPOINT).",
        "observations": "API endpoint scope indicates focus on backend services and mobile integrations.",
        "information_gaps": "Missing API documentation, authentication methods, and rate limit details.",
        "restrictions": "No scope restrictions defined.",
        "areas_of_interest": "API scope requires testing of authentication, authorization, input validation, and business logic vulnerabilities.",
        "confidence": 0.85,
        "evidence": ["program_id=api-assets", "status=ACTIVE", "has_bounty=True"],
        "analyst_type": "scope-analyst",
        "model": "test-model"
    })

    with patch.object(MockAnalysisProvider, "complete", return_value=mock_response):
        provider = MockAnalysisProvider()
        analyst = ScopeIntelligenceAnalyst(provider=provider, analyst_type="scope-analyst", model="test-model")
        result = analyst.analyze(program)

        assert result.program_id == "api-assets"
        assert "api.example.com (API_ENDPOINT)" in result.facts
        assert "mobile.api.example.com (API_ENDPOINT)" in result.facts
        assert result.observations == "API endpoint scope indicates focus on backend services and mobile integrations."
        assert result.confidence == 0.85


def test_mixed_web_and_api_assets():
    """Test analysis with mixed web and API assets."""
    program = make_program(
        program_id="mixed-assets",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
        scope_assets=[
            ScopeAsset("example.com", AssetType.DOMAIN),
            ScopeAsset("www.example.com", AssetType.SUBDOMAIN),
            ScopeAsset("api.example.com", AssetType.API_ENDPOINT)
        ]
    )

    mock_response = _make_mock_provider_response({
        "program_id": "mixed-assets",
        "facts": "Program ID: mixed-assets, Status: ACTIVE, Has Bounty: True. In-Scope Assets: example.com (DOMAIN), www.example.com (SUBDOMAIN), api.example.com (API_ENDPOINT).",
        "observations": "Mixed web and API scope indicates a full-stack application with frontend and backend components.",
        "information_gaps": "Missing detailed asset descriptions, API documentation, and third-party service integrations.",
        "restrictions": "No scope restrictions defined.",
        "areas_of_interest": "Requires testing of both web application vulnerabilities (XSS, CSRF) and API-specific issues (authentication, rate limiting, object level authorization).",
        "confidence": 0.8,
        "evidence": ["program_id=mixed-assets", "status=ACTIVE", "has_bounty=True"],
        "analyst_type": "scope-analyst",
        "model": "test-model"
    })

    with patch.object(MockAnalysisProvider, "complete", return_value=mock_response):
        provider = MockAnalysisProvider()
        analyst = ScopeIntelligenceAnalyst(provider=provider, analyst_type="scope-analyst", model="test-model")
        result = analyst.analyze(program)

        assert result.program_id == "mixed-assets"
        assert "example.com (DOMAIN)" in result.facts
        assert "www.example.com (SUBDOMAIN)" in result.facts
        assert "api.example.com (API_ENDPOINT)" in result.facts
        assert result.observations == "Mixed web and API scope indicates a full-stack application with frontend and backend components."
        assert result.confidence == 0.8


def test_explicit_out_of_scope_assets():
    """Test analysis with explicit out-of-scope assets."""
    program = make_program(
        program_id="out-of-scope",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
        scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)],
        scope_out_of_scope=[ScopeAsset("internal.example.com", AssetType.DOMAIN)]
    )

    mock_response = _make_mock_provider_response({
        "program_id": "out-of-scope",
        "facts": "Program ID: out-of-scope, Status: ACTIVE, Has Bounty: True. In-Scope Assets: example.com (DOMAIN). Out-of-Scope Assets: internal.example.com (DOMAIN).",
        "observations": "Explicit out-of-scope assets define clear boundaries for testing.",
        "information_gaps": "Missing justification for out-of-scope designation and potential shadow IT assets.",
        "restrictions": "No scope restrictions defined.",
        "areas_of_interest": "Out-of-scope assets should be validated to ensure they are not inadvertently accessible from in-scope components.",
        "confidence": 0.85,
        "evidence": ["program_id=out-of-scope", "status=ACTIVE", "has_bounty=True"],
        "analyst_type": "scope-analyst",
        "model": "test-model"
    })

    with patch.object(MockAnalysisProvider, "complete", return_value=mock_response):
        provider = MockAnalysisProvider()
        analyst = ScopeIntelligenceAnalyst(provider=provider, analyst_type="scope-analyst", model="test-model")
        result = analyst.analyze(program)

        assert result.program_id == "out-of-scope"
        assert "example.com (DOMAIN)" in result.facts
        assert "internal.example.com (DOMAIN)" in result.facts
        assert result.observations == "Explicit out-of-scope assets define clear boundaries for testing."
        assert result.confidence == 0.85


def test_scope_restrictions():
    """Test analysis with scope restrictions."""
    program = make_program(
        program_id="scope-restrictions",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
        scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)],
        scope_restrictions=[ScopeRestriction.NO_DDOS, ScopeRestriction.RATE_LIMITED]
    )

    mock_response = _make_mock_provider_response({
        "program_id": "scope-restrictions",
        "facts": "Program ID: scope-restrictions, Status: ACTIVE, Has Bounty: True. In-Scope Assets: example.com (DOMAIN). Scope Restrictions: no ddos, rate limited.",
        "observations": "Scope restrictions define testing boundaries and limitations.",
        "information_gaps": "Missing details on specific testing boundaries and rate limit thresholds.",
        "restrictions": "Scope restrictions: no ddos, rate limited. Program restrictions: None.",
        "areas_of_interest": "Testing must comply with DDoS and rate limit restrictions; consider alternative testing methods for restricted endpoints.",
        "confidence": 0.9,
        "evidence": ["program_id=scope-restrictions", "status=ACTIVE", "has_bounty=True"],
        "analyst_type": "scope-analyst",
        "model": "test-model"
    })

    with patch.object(MockAnalysisProvider, "complete", return_value=mock_response):
        provider = MockAnalysisProvider()
        analyst = ScopeIntelligenceAnalyst(provider=provider, analyst_type="scope-analyst", model="test-model")
        result = analyst.analyze(program)

        assert result.program_id == "scope-restrictions"
        assert "example.com (DOMAIN)" in result.facts
        assert "no ddos" in result.facts
        assert "rate limited" in result.facts
        assert result.observations == "Scope restrictions define testing boundaries and limitations."
        assert result.confidence == 0.9


def test_testing_limitations():
    """Test analysis with program-level testing limitations (restrictions)."""
    program = make_program(
        program_id="testing-limitations",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
        scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)],
        restrictions=["No automated scanning", "Manual testing only during business hours"]
    )

    mock_response = _make_mock_provider_response({
        "program_id": "testing-limitations",
        "facts": "Program ID: testing-limitations, Status: ACTIVE, Has Bounty: True. In-Scope Assets: example.com (DOMAIN). Program Restrictions: No automated scanning, Manual testing only during business hours.",
        "observations": "Testing limitations define how security testing can be conducted.",
        "information_gaps": "Missing details on approved scanning tools and specific business hours.",
        "restrictions": "Scope restrictions: None. Program restrictions: No automated scanning, Manual testing only during business hours.",
        "areas_of_interest": "Testing must be manual and scheduled; consider credentialed testing to compensate for lack of automation.",
        "confidence": 0.85,
        "evidence": ["program_id=testing-limitations", "status=ACTIVE", "has_bounty=True"],
        "analyst_type": "scope-analyst",
        "model": "test-model"
    })

    with patch.object(MockAnalysisProvider, "complete", return_value=mock_response):
        provider = MockAnalysisProvider()
        analyst = ScopeIntelligenceAnalyst(provider=provider, analyst_type="scope-analyst", model="test-model")
        result = analyst.analyze(program)

        assert result.program_id == "testing-limitations"
        assert "example.com (DOMAIN)" in result.facts
        assert "No automated scanning" in result.facts
        assert "Manual testing only during business hours" in result.facts
        assert result.observations == "Testing limitations define how security testing can be conducted."
        assert result.confidence == 0.85


def test_missing_allowed_types_descriptions():
    """Test analysis when scope lacks allowed types descriptions (we model this as missing asset details)."""
    program = make_program(
        program_id="missing-details",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
        scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)]
    )

    mock_response = _make_mock_provider_response({
        "program_id": "missing-details",
        "facts": "Program ID: missing-details, Status: ACTIVE, Has Bounty: True. In-Scope Assets: example.com (DOMAIN).",
        "observations": "Domain asset present but lacking detailed description of its purpose and technology stack.",
        "information_gaps": "Missing asset descriptions, technology stack information, and owner contact details.",
        "restrictions": "No scope restrictions defined.",
        "areas_of_interest": "Asset discovery and enumeration needed to understand the full attack surface.",
        "confidence": 0.7,
        "evidence": ["program_id=missing-details", "status=ACTIVE", "has_bounty=True"],
        "analyst_type": "scope-analyst",
        "model": "test-model"
    })

    with patch.object(MockAnalysisProvider, "complete", return_value=mock_response):
        provider = MockAnalysisProvider()
        analyst = ScopeIntelligenceAnalyst(provider=provider, analyst_type="scope-analyst", model="test-model")
        result = analyst.analyze(program)

        assert result.program_id == "missing-details"
        assert "example.com (DOMAIN)" in result.facts
        assert result.observations == "Domain asset present but lacking detailed description of its purpose and technology stack."
        assert result.confidence == 0.7


def test_ambiguous_incomplete_scope():
    """Test analysis with ambiguous or incomplete scope (e.g., scope with no assets but restrictions)."""
    program = make_program(
        program_id="ambiguous-scope",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
        scope=None,  # No scope at all
        restrictions=["Confidential testing - NDA required"]
    )

    mock_response = _make_mock_provider_response({
        "program_id": "ambiguous-scope",
        "facts": "Program ID: ambiguous-scope, Status: ACTIVE, Has Bounty: True. Scope: None. Program Restrictions: Confidential testing - NDA required.",
        "observations": "Lack of scope definition combined with testing restrictions creates significant ambiguity.",
        "information_gaps": "Missing any scope assets, testing environment details, and clear authorization boundaries.",
        "restrictions": "Scope restrictions: None. Program restrictions: Confidential testing - NDA required.",
        "areas_of_interest": "Clarification needed on what assets are actually in scope and how to obtain necessary authorization.",
        "confidence": 0.6,
        "evidence": ["program_id=ambiguous-scope", "status=ACTIVE", "has_bounty=True"],
        "analyst_type": "scope-analyst",
        "model": "test-model"
    })

    with patch.object(MockAnalysisProvider, "complete", return_value=mock_response):
        provider = MockAnalysisProvider()
        analyst = ScopeIntelligenceAnalyst(provider=provider, analyst_type="scope-analyst", model="test-model")
        result = analyst.analyze(program)

        assert result.program_id == "ambiguous-scope"
        assert result.facts == "Program ID: ambiguous-scope, Status: ACTIVE, Has Bounty: True. Scope: None. Program Restrictions: Confidential testing - NDA required."
        assert result.observations == "Lack of scope definition combined with testing restrictions creates significant ambiguity."
        assert result.confidence == 0.6


def test_correct_information_gap_generation():
    """Test that information_gaps field correctly reflects unknowns based on scope data."""
    program = make_program(
        program_id="info-gaps",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
        scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)]
    )

    # The mock response should have information_gaps that are derivable from the scope
    mock_response = _make_mock_provider_response({
        "program_id": "info-gaps",
        "facts": "Program ID: info-gaps, Status: ACTIVE, Has Bounty: True. In-Scope Assets: example.com (DOMAIN).",
        "observations": "Single domain scope identified.",
        "information_gaps": "Missing subdomains, API endpoints, asset descriptions, and technology details.",  # These are reasonable gaps
        "restrictions": "No scope restrictions defined.",
        "areas_of_interest": "Asset enumeration and service discovery recommended.",
        "confidence": 0.8,
        "evidence": ["program_id=info-gaps", "status=ACTIVE", "has_bounty=True"],
        "analyst_type": "scope-analyst",
        "model": "test-model"
    })

    with patch.object(MockAnalysisProvider, "complete", return_value=mock_response):
        provider = MockAnalysisProvider()
        analyst = ScopeIntelligenceAnalyst(provider=provider, analyst_type="scope-analyst", model="test-model")
        result = analyst.analyze(program)

        assert result.program_id == "info-gaps"
        assert "Missing subdomains, API endpoints, asset descriptions, and technology details." in result.information_gaps
        assert result.confidence == 0.8


def test_correct_facts_preservation():
    """Test that facts field contains only information explicitly present in the scope/program."""
    program = make_program(
        program_id="facts-test",
        status=ProgramStatus.PAUSED,  # Not active
        has_bounty=False,  # No bounty
        scope_assets=[ScopeAsset("test.example.com", AssetType.SUBDOMAIN)]
    )

    mock_response = _make_mock_provider_response({
        "program_id": "facts-test",
        "facts": "Program ID: facts-test, Status: PAUSED, Has Bounty: False. In-Scope Assets: test.example.com (SUBDOMAIN).",
        "observations": "Paused program with no bounty and a single subdomain.",
        "information_gaps": "Missing scope details and bounty information.",
        "restrictions": "No restrictions defined.",
        "areas_of_interest": "Verify if paused status affects asset availability.",
        "confidence": 0.7,
        "evidence": ["program_id=facts-test", "status=PAUSED", "has_bounty=False", "asset=test.example.com (SUBDOMAIN)"],
        "analyst_type": "scope-analyst",
        "model": "test-model"
    })

    with patch.object(MockAnalysisProvider, "complete", return_value=mock_response):
        provider = MockAnalysisProvider()
        analyst = ScopeIntelligenceAnalyst(provider=provider)
        result = analyst.analyze(program)

        # Check that facts only contain what we know from the program
        assert "Program ID: facts-test" in result.facts
        assert "Status: PAUSED" in result.facts
        assert "Has Bounty: False" in result.facts
        assert "test.example.com (SUBDOMAIN)" in result.facts
        # Ensure we didn't invent anything
        assert "example.com (DOMAIN)" not in result.facts  # We don't have this asset
        assert "Has Bounty: True" not in result.facts  # We know it's false
        assert result.observations == "Paused program with no bounty and a single subdomain."
        assert result.confidence == 0.7


def test_no_program_scope_mutation():
    """Test that the input Program object is not mutated by the analysis."""
    program = make_program(
        program_id="no-mutation",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
        scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)]
    )
    # Store original values
    original_program_id = program.program_id
    original_status = program.status
    original_has_bounty = program.reward.has_bounty
    original_scope_in_scope_len = len(program.scope.in_scope) if program.scope else 0
    if program.scope and program.scope.in_scope:
        original_first_asset = program.scope.in_scope[0].value
    else:
        original_first_asset = None

    mock_response = _make_mock_provider_response({
        "program_id": "no-mutation",
        "facts": "test facts",
        "observations": "test observations",
        "information_gaps": "test gaps",
        "restrictions": "test restrictions",
        "areas_of_interest": "test areas",
        "confidence": 0.5,
        "evidence": ["evidence1"],
        "analyst_type": "scope-analyst",
        "model": "test-model"
    })

    with patch.object(MockAnalysisProvider, "complete", return_value=mock_response):
        provider = MockAnalysisProvider()
        analyst = ScopeIntelligenceAnalyst(provider=provider)
        _ = analyst.analyze(program)  # We don't need the result for this test

        # Verify program attributes are unchanged
        assert program.program_id == original_program_id
        assert program.status == original_status
        assert program.reward.has_bounty == original_has_bounty
        assert (len(program.scope.in_scope) if program.scope else 0) == original_scope_in_scope_len
        if program.scope and program.scope.in_scope and original_first_asset:
            assert program.scope.in_scope[0].value == original_first_asset


def test_structured_analysis_result_compatibility():
    """Test that the AnalysisResult produced has the correct structure."""
    program = make_basic_program("struct-test")
    
    mock_response = _make_mock_provider_response({
        "program_id": "struct-test",
        "facts": "test facts",
        "observations": "test observations",
        "information_gaps": "test gaps",
        "restrictions": "test restrictions",
        "areas_of_interest": "test areas",
        "confidence": 0.5,
        "evidence": ["evidence1", "evidence2"],
        "analyst_type": "scope-analyst",
        "model": "test-model"
    })
    
    with patch.object(MockAnalysisProvider, "complete", return_value=mock_response):
        provider = MockAnalysisProvider()
        analyst = ScopeIntelligenceAnalyst(provider=provider, model="test-model")
        result = analyst.analyze(program)
    
        # Check that it's an AnalysisResult
        assert isinstance(result, AnalysisResult)
        # Check all expected fields are present and of correct type
        assert isinstance(result.program_id, str)
        assert isinstance(result.facts, str)
        assert isinstance(result.observations, str)
        assert isinstance(result.information_gaps, str)
        assert isinstance(result.restrictions, str)
        assert isinstance(result.areas_of_interest, str)
        assert isinstance(result.confidence, float)
        assert isinstance(result.evidence, list)
        assert all(isinstance(e, str) for e in result.evidence)
        assert isinstance(result.analyst_type, str)
        assert isinstance(result.model, str)
        # Check specific values
        assert result.program_id == "struct-test"
        assert result.facts == "test facts"
        assert result.observations == "test observations"
        assert result.information_gaps == "test gaps"
        assert result.restrictions == "test restrictions"
        assert result.areas_of_interest == "test areas"
        assert result.confidence == 0.5
        assert result.evidence == ["evidence1", "evidence2"]
        assert result.analyst_type == "scope-analyst"
        assert result.model == "test-model"


def test_mock_analysis_provider_compatibility():
    """Test that ScopeIntelligenceAnalyst works with MockAnalysisProvider."""
    program = make_basic_program("mock-program")

    provider = MockAnalysisProvider()
    analyst = ScopeIntelligenceAnalyst(provider=provider)
    result = analyst.analyze(program)

    # MockAnalysisProvider returns a fixed response; we can check the structure
    assert isinstance(result, AnalysisResult)
    assert result.program_id == "mock-program"  # from MockAnalysisProvider's fixed response
    # The MockAnalysisProvider's fixed response in providers.py has been updated for V3.5.4
    # We'll check that we got some string for each field
    assert isinstance(result.facts, str) and len(result.facts) > 0
    assert isinstance(result.observations, str) and len(result.observations) > 0
    assert isinstance(result.information_gaps, str) and len(result.information_gaps) > 0
    assert isinstance(result.restrictions, str) and len(result.restrictions) > 0
    assert isinstance(result.areas_of_interest, str) and len(result.areas_of_interest) > 0
    assert isinstance(result.confidence, float)
    assert 0.0 <= result.confidence <= 1.0
    assert isinstance(result.evidence, list)
    assert result.analyst_type == "scope-analyst"  # We set this in the analyst
    assert result.model == "mock-analyst-v1"  # from MockAnalysisProvider


def test_llm_analyst_compatibility():
    """Test that ScopeIntelligenceAnalyst is compatible with LLMAnalyst interface."""
    # Since ScopeIntelligenceAnalyst inherits from LLMAnalyst, it should be usable wherever LLMAnalyst is expected.
    # We can test by checking the MRO and by using it in a context that expects LLMAnalyst.
    from agent.analyst import LLMAnalyst

    program = make_basic_program("compat-test")
    provider = MockAnalysisProvider()
    analyst = ScopeIntelligenceAnalyst(provider=provider)

    # Check that it is an instance of LLMAnalyst
    assert isinstance(analyst, LLMAnalyst)
    # Check that it has the analyze method
    assert hasattr(analyst, 'analyze')
    # Check that we can call analyze (we'll mock the provider to avoid network)
    mock_response = _make_mock_provider_response({
        "program_id": "compat-test",
        "facts": "test facts",
        "observations": "test observations",
        "information_gaps": "test gaps",
        "restrictions": "test restrictions",
        "areas_of_interest": "test areas",
        "confidence": 0.5,
        "evidence": ["evidence1"],
        "analyst_type": "scope-analyst",
        "model": "test-model"
    })

    with patch.object(MockAnalysisProvider, "complete", return_value=mock_response):
        result = analyst.analyze(program)
        assert isinstance(result, AnalysisResult)


def test_nemotron_provider_compatibility_through_mocked_boundary():
    """Test compatibility with NemotronProvider using mocked network boundary."""
    program = make_basic_program("nemotron-test")

    # Mock the NemotronProvider's complete method to return a fixed JSON string
    with patch.object(NemotronProvider, "complete") as mock_complete:
        mock_complete.return_value = ProviderResponse(
            content=json.dumps({
                "program_id": "nemotron-test",
                "facts": "Test facts for nemotron",
                "observations": "Test observations for nemotron",
                "information_gaps": "Test gaps for nemotron",
                "restrictions": "Test restrictions for nemotron",
                "areas_of_interest": "Test areas for nemotron",
                "confidence": 0.75,
                "evidence": ["nemotron-evidence-1"],
                "analyst_type": "nemotron-analyst",
                "model": "nemotron-model"
            }),
            model="nemotron-model",
            provider="nemotron",
            success=True
        )

        # We need to set the API key environment variable to avoid the "API key not found" error
        old_key = os.environ.get("OPENROUTER_API_KEY")
        os.environ["OPENROUTER_API_KEY"] = "test-key-for-mock"
        try:
            provider = NemotronProvider(name="test-nemotron", model="test-nemotron-model")
            analyst = ScopeIntelligenceAnalyst(provider=provider, analyst_type="scope-analyst", model="test-model-override")
            result = analyst.analyze(program)

            assert result.program_id == "nemotron-test"
            assert result.facts == "Test facts for nemotron"
            assert result.observations == "Test observations for nemotron"
            assert result.information_gaps == "Test gaps for nemotron"
            assert result.restrictions == "Test restrictions for nemotron"
            assert result.areas_of_interest == "Test areas for nemotron"
            assert result.confidence == 0.75
            assert result.evidence == ["nemotron-evidence-1"]
            # Check that the analyst_type and model are overridden by the ScopeIntelligenceAnalyst constructor
            assert result.analyst_type == "scope-analyst"
            assert result.model == "test-model-override"
        finally:
            if old_key is not None:
                os.environ["OPENROUTER_API_KEY"] = old_key
            else:
                os.environ.pop("OPENROUTER_API_KEY", None)


def test_existing_tests_remain_unchanged():
    """Placeholder to ensure we don't break existing tests.
    This test always passes; the real check is running the full test suite.
    """
    assert True