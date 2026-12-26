"""Phase 9B Comprehensive Tests for SQLi Error-Based Profile.

This test suite verifies the SQLi error-based vulnerability profile implementation
and its integration with the multi-profile architecture. All tests use deterministic
fixtures and zero-network execution.
"""

from __future__ import annotations

import pytest
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from agent.vulnerability_profile import VulnerabilityProfileRegistry
from agent.vulnerability_hypothesis import VulnerabilityHypothesis, VulnerabilityCategory
from agent.evidence_intelligence import EvidenceInsight, create_evidence_insight
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.controlled_execution import ControlledOperationCategory
from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus, SecurityTestCaseValidator
from agent.parameter_artifact import ParameterLocation
from agent.sqli_error_based_profile import (
    analyze_sqli_error,
    format_sqli_error_evidence,
    parse_sqli_error_evidence,
    SQLErrorObservation,
)
from tests.test_helpers import (
    create_test_program,
    create_test_hypothesis,
    create_test_evidence_result,
    create_test_evidence_insight,
    SQLI_ERROR_BASED_CONFIG,
    ProfileTestHarness,
)

# Fix the enum typo in the test file too
POTENTIAL_SQLI_INDICATOR = VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR
from tests.test_doubles.deterministic_execution_adapter import DeterministicExecutionAdapter, SCENARIOS


# ============================================================================
# Test Fixtures
# ============================================================================

@dataclass(frozen=True)
class SQLiTestScenario:
    """Pre-defined SQLi test scenarios matching the analyzer expectations."""
    name: str
    body: str
    marker: str
    expected_detected: bool
    expected_family: str
    expected_category: str
    min_confidence: float


SQLI_SCENARIOS = {
    "NO_INDICATOR": SQLiTestScenario(
        name="NO_INDICATOR",
        body="<html><body>Welcome to our site</body></html>",
        marker="bbh_test_marker_clean123",
        expected_detected=False,
        expected_family="unknown",
        expected_category="unknown",
        min_confidence=1.0,
    ),
    "WEAK_MYSQL_SYNTAX": SQLiTestScenario(
        name="WEAK_MYSQL_SYNTAX",
        body="<html><body>Error: syntax error near 'test' at line 1</body></html>",
        marker="bbh_test_marker_weak123",
        expected_detected=True,
        expected_family="mysql",
        expected_category="syntax_error",
        min_confidence=0.5,
    ),
    "STRONG_MYSQL_CANONICAL": SQLiTestScenario(
        name="STRONG_MYSQL_CANONICAL",
        body="<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near 'test' at line 1</body></html>",
        marker="bbh_test_marker_strong456",
        expected_detected=True,
        expected_family="mysql",
        expected_category="syntax_error",
        min_confidence=0.8,
    ),
    "STRONG_POSTGRESQL": SQLiTestScenario(
        name="STRONG_POSTGRESQL",
        body="PG::Error: something went wrong",
        marker="bbh_test_marker_pg789",
        expected_detected=True,
        expected_family="postgresql",
        expected_category="unknown",
        min_confidence=0.2,
    ),
    "STRONG_ORACLE": SQLiTestScenario(
        name="STRONG_ORACLE",
        body="<html><body>ORA-00933: SQL command not properly ended</body></html>",
        marker="bbh_test_marker_oracle123",
        expected_detected=True,
        expected_family="oracle",
        expected_category="syntax_error",
        min_confidence=0.75,
    ),
    "STRONG_SQLITE": SQLiTestScenario(
        name="STRONG_SQLITE",
        body="<html><body>SQL logic error near \"test\": syntax error</body></html>",
        marker="bbh_test_marker_sqlite456",
        expected_detected=True,
        expected_family="sqlite",
        expected_category="syntax_error",
        min_confidence=0.7,
    ),
    "MALFORMED_EVIDENCE": SQLiTestScenario(
        name="MALFORMED_EVIDENCE",
        body="",  # Empty body
        marker="bbh_test_marker_malformed",
        expected_detected=False,
        expected_family="unknown",
        expected_category="unknown",
        min_confidence=1.0,
    ),
}


@pytest.fixture
def sqli_profile():
    """Get the registered SQLi error-based profile."""
    profile = VulnerabilityProfileRegistry.get("sqli_error_based")
    assert profile is not None, "SQLi profile must be registered"
    return profile


@pytest.fixture
def xss_profile():
    """Get the registered XSS reflection profile."""
    profile = VulnerabilityProfileRegistry.get("xss_reflection")
    assert profile is not None, "XSS profile must be registered"
    return profile


@pytest.fixture
def test_program():
    """Create a test program."""
    return create_test_program(program_id="test-program-sqli")


@pytest.fixture
def sqli_hypothesis(test_program):
    """Create a test SQLi hypothesis."""
    return create_test_hypothesis(
        hypothesis_id="test-hypothesis-sqli",
        program_id=test_program.program_id,
        category=POTENTIAL_SQLI_INDICATOR,
        confidence=0.7,
    )


@pytest.fixture
def test_evidence_result():
    """Create a test evidence result."""
    return create_test_evidence_result(
        result_id="test-result-sqli",
        program_id="test-program-sqli",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
    )


@pytest.fixture
def deterministic_adapter():
    """Create a deterministic execution adapter for zero-network testing."""
    return DeterministicExecutionAdapter(scenario="A_STRONG_XSS")


# ============================================================================
# 1. SQLi Profile Registration and Resolution
# ============================================================================

def test_sqli_profile_registration_and_resolution(sqli_profile):
    """Test that SQLi profile is registered and resolvable from registry."""
    assert sqli_profile.profile_id == "sqli_error_based"
    assert sqli_profile.display_name == "SQLi Error-Based Detection"
    assert VulnerabilityProfileRegistry.is_registered("sqli_error_based")


def test_unknown_profile_fail_closed():
    """Test that unknown/unsupported profiles fail closed."""
    # Unknown profile should return None from registry
    assert VulnerabilityProfileRegistry.get("unknown_profile_xyz") is None
    assert not VulnerabilityProfileRegistry.is_registered("unknown_profile_xyz")
    
    # Unregistered profile should raise when used in validation
    # (validated indirectly through SecurityTestCaseValidator)


# ============================================================================
# 2. SQLi Evidence Analysis Semantics
# ============================================================================

@pytest.mark.parametrize("scenario_key", [
    "NO_INDICATOR",
    "WEAK_MYSQL_SYNTAX",
    "STRONG_MYSQL_CANONICAL",
    "STRONG_POSTGRESQL",
    "STRONG_ORACLE",
    "STRONG_SQLITE",
    "MALFORMED_EVIDENCE",
])
def test_sqli_evidence_analysis(scenario_key):
    """Test SQLi evidence analyzer against all scenarios."""
    scenario = SQLI_SCENARIOS[scenario_key]
    result = analyze_sqli_error(scenario.body, scenario.marker)
    
    assert result.indicator_detected == scenario.expected_detected, \
        f"{scenario.name}: indicator_detected mismatch"
    assert result.indicator_family == scenario.expected_family, \
        f"{scenario.name}: family mismatch"
    assert result.matched_signature_category == scenario.expected_category, \
        f"{scenario.name}: category mismatch"
    assert result.confidence >= scenario.min_confidence, \
        f"{scenario.name}: confidence too low ({result.confidence} < {scenario.min_confidence})"
    assert result.marker == scenario.marker


def test_sqli_no_indicator_clean_response():
    """Test clean response returns no indicator with high confidence."""
    result = analyze_sqli_error(
        "<html><body>Welcome to our site. No errors here.</body></html>",
        "bbh_test_marker_clean"
    )
    assert result.indicator_detected is False
    assert result.indicator_family == "unknown"
    assert result.matched_signature_category == "unknown"
    assert result.confidence == 1.0
    assert result.matched_text == ""
    assert result.context_evidence == ""


def test_sqli_weak_bounded_indicator():
    """Test weak bounded SQL error indicator detection."""
    result = analyze_sqli_error(
        "<html><body>Warning: syntax error near 'test' at line 1</body></html>",
        "bbh_test_marker_weak"
    )
    assert result.indicator_detected is True
    assert result.indicator_family == "mysql"
    assert result.matched_signature_category == "syntax_error"
    # Weak indicator should have moderate confidence
    assert 0.4 <= result.confidence <= 0.75


def test_sqli_strong_bounded_indicator():
    """Test strong bounded SQL error indicator detection."""
    result = analyze_sqli_error(
        "<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version</body></html>",
        "bbh_test_marker_strong"
    )
    assert result.indicator_detected is True
    assert result.indicator_family == "mysql"
    assert result.matched_signature_category == "syntax_error"
    # Strong indicator should have high confidence
    assert result.confidence >= 0.8


def test_sqli_malformed_evidence_handling():
    """Test handling of malformed/empty evidence."""
    # Empty body
    result = analyze_sqli_error("", "bbh_test_marker")
    assert result.indicator_detected is False
    assert result.confidence == 1.0
    
    # None body (should not crash)
    result = analyze_sqli_error(None, "bbh_test_marker")
    assert result.indicator_detected is False
    assert result.confidence == 1.0


# ============================================================================
# 3. EvidenceInsight Metadata Preservation
# ============================================================================

def test_sqli_metadata_preserved_in_evidence_insight(sqli_profile, test_evidence_result, sqli_hypothesis):
    """Test SQLi metadata is preserved through EvidenceInsight.extracted_metadata."""
    # Create an EvidenceResult with SQLi evidence
    sqli_evidence = format_sqli_error_evidence(
        SQLErrorObservation(
            indicator_detected=True,
            indicator_family="mysql",
            matched_signature_category="syntax_error",
            marker="bbh_test_marker_meta",
            confidence=0.85,
            matched_text="You have an error in your SQL syntax",
            context_evidence="<body>You have an error in your SQL syntax near 'test'</body>",
        )
    )
    
    evidence_result = EvidenceResult(
        result_id=test_evidence_result.result_id,
        controlled_request_id=test_evidence_result.controlled_request_id,
        bounded_plan_id=test_evidence_result.bounded_plan_id,
        program_id=test_evidence_result.program_id,
        operation_category=test_evidence_result.operation_category,
        execution_rationale=test_evidence_result.execution_rationale,
        status=EvidenceResultStatus.COMPLETED,
        status_rationale="test",
        evidence_collected=[
            "GET https://example.com/search?id=bbh_test_marker_meta -> 200",
            "Content-Length: 512",
            "Content-Type: text/html",
            "Body preview: <html>...You have an error in your SQL syntax near 'test'...</html>",
            sqli_evidence,
        ],
        decision=test_evidence_result.decision,
        reviewer=test_evidence_result.reviewer,
        decision_rationale=test_evidence_result.decision_rationale,
        authorization_decision=test_evidence_result.authorization_decision,
        authorization_rationale=test_evidence_result.authorization_rationale,
        title=test_evidence_result.title,
        description=test_evidence_result.description,
        category=test_evidence_result.category,
        priority=test_evidence_result.priority,
        rationale=test_evidence_result.rationale,
        evidence_references=test_evidence_result.evidence_references,
        authorized_scope_summary=test_evidence_result.authorized_scope_summary,
        applicable_restrictions=test_evidence_result.applicable_restrictions,
    )
    
    # Create EvidenceInsight from result
    insight = create_evidence_insight(evidence_result)
    
    # Verify SQLi metadata is in extracted_metadata
    assert insight.extracted_metadata is not None
    metadata = insight.extracted_metadata
    
    assert metadata.get("indicator_detected") is True
    assert metadata.get("family") == "mysql"
    assert metadata.get("category") == "syntax_error"
    assert metadata.get("marker") == "bbh_test_marker_meta"
    assert metadata.get("confidence") == 0.85
    assert "snippet" in metadata
    
    # Verify observation_type is set correctly
    assert insight.observation_type == "sqli_error_based"
    assert insight.test_profile == "sqli_error_based"


def test_sqli_works_without_xss_reflection_fields(sqli_profile, test_evidence_result):
    """Test SQLi evidence insight does not require XSS reflection fields."""
    sqli_evidence = format_sqli_error_evidence(
        SQLErrorObservation(
            indicator_detected=True,
            indicator_family="postgresql",
            matched_signature_category="syntax_error",
            marker="bbh_test_marker_no_xss",
            confidence=0.75,
            matched_text="syntax error at or near",
            context_evidence="<body>ERROR: syntax error at or near \"test\"</body>",
        )
    )
    
    evidence_result = EvidenceResult(
        result_id=test_evidence_result.result_id,
        controlled_request_id=test_evidence_result.controlled_request_id,
        bounded_plan_id=test_evidence_result.bounded_plan_id,
        program_id=test_evidence_result.program_id,
        operation_category=test_evidence_result.operation_category,
        execution_rationale=test_evidence_result.execution_rationale,
        status=EvidenceResultStatus.COMPLETED,
        status_rationale="test",
        evidence_collected=[
            "GET https://example.com/search?q=bbh_test_marker_no_xss -> 200",
            "Content-Length: 512",
            "Content-Type: text/html",
            "Body preview: <html>...ERROR: syntax error at or near \"test\"...</html>",
            sqli_evidence,
        ],
        decision=test_evidence_result.decision,
        reviewer=test_evidence_result.reviewer,
        decision_rationale=test_evidence_result.decision_rationale,
        authorization_decision=test_evidence_result.authorization_decision,
        authorization_rationale=test_evidence_result.authorization_rationale,
        title=test_evidence_result.title,
        description=test_evidence_result.description,
        category=test_evidence_result.category,
        priority=test_evidence_result.priority,
        rationale=test_evidence_result.rationale,
        evidence_references=test_evidence_result.evidence_references,
        authorized_scope_summary=test_evidence_result.authorized_scope_summary,
        applicable_restrictions=test_evidence_result.applicable_restrictions,
    )
    
    insight = create_evidence_insight(evidence_result)
    
    # SQLi insight should have its own fields populated
    assert insight.observation_type == "sqli_error_based"
    assert insight.test_profile == "sqli_error_based"
    
    # XSS-specific fields may have default values but should not be required for SQLi
    # The key assertion is that SQLi-specific fields are populated
    assert insight.extracted_metadata.get("indicator_detected") is True
    assert insight.extracted_metadata.get("family") == "postgresql"


# ============================================================================
# 4. Evidence Formatting and Parsing Round-Trip
# ============================================================================

def test_sqli_evidence_format_parse_round_trip():
    """Test SQLi evidence formatting and parsing round-trip."""
    obs = SQLErrorObservation(
        indicator_detected=True,
        indicator_family="mysql",
        matched_signature_category="syntax_error",
        marker="bbh_test_marker_rt",
        confidence=0.82,
        matched_text="You have an error in your SQL syntax",
        context_evidence="<body>You have an error in your SQL syntax near 'test'</body>",
    )
    
    formatted = format_sqli_error_evidence(obs)
    parsed = parse_sqli_error_evidence(formatted)
    
    assert parsed is not None
    assert parsed["indicator_detected"] is True
    assert parsed["family"] == "mysql"
    assert parsed["category"] == "syntax_error"
    assert parsed["marker"] == "bbh_test_marker_rt"
    assert parsed["confidence"] == 0.82


def test_sqli_evidence_parse_no_indicator():
    """Test parsing of no-indicator evidence."""
    obs = SQLErrorObservation(
        indicator_detected=False,
        indicator_family="unknown",
        matched_signature_category="unknown",
        marker="bbh_test_marker_none",
        confidence=1.0,
        matched_text="",
        context_evidence="",
    )
    
    formatted = format_sqli_error_evidence(obs)
    parsed = parse_sqli_error_evidence(formatted)
    
    assert parsed is not None
    assert parsed["indicator_detected"] is False
    assert parsed["family"] == "unknown"
    assert parsed["category"] == "unknown"


# ============================================================================
# 5. SecurityTestCase Validation
# ============================================================================

def test_sqli_security_test_case_validation_valid(sqli_profile, test_program, sqli_hypothesis):
    """Test valid SQLi SecurityTestCase passes validation."""
    from agent.security_test_case import _generate_test_case_id
    from agent.research_planning import EvidenceReference, EvidenceType
    
    test_case = SecurityTestCase(
        test_case_id=_generate_test_case_id(
            hypothesis_id=sqli_hypothesis.hypothesis_id,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        ),
        program_id=test_program.program_id,
        hypothesis_id=sqli_hypothesis.hypothesis_id,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_objective="Test SQLi error-based detection on id parameter",
        test_parameters={
            "check_type": "http_get_evidence",
            "target_url": "https://example.com/search?id=1",
            "parameter_binding": {
                "discovered_parameter_id": "param-123",
                "parameter_name": "id",
                "location": "query",
                "source_url": "https://example.com/search?id=1",
                "test_value": "bbh_test_marker_valid",
            },
            "test_profile": "sqli_error_based",
            "expected_patterns": ["bbh_test_marker_valid"],
            "expected_evidence": [
                "indicator_detected",
                "indicator_family:mysql",
                "matched_category:syntax_error",
            ],
        },
        authorized_scope_summary="https://example.com",
        applicable_restrictions=[],
evidence_references=[
                EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="url",
                    source_value="https://example.com/search?id=1",
                    program_id=test_program.program_id,
                ),
            ],
        validation_status=TestCaseValidationStatus.PENDING,
    )
    
    validator = SecurityTestCaseValidator()
    status = validator.validate(test_case, sqli_hypothesis)
    assert status == TestCaseValidationStatus.VALID


def test_sqli_security_test_case_validation_invalid_missing_profile(sqli_hypothesis):
    """Test SQLi test case without test_profile is rejected."""
    from agent.security_test_case import _generate_test_case_id
    from agent.research_planning import EvidenceReference, EvidenceType
    
    test_case = SecurityTestCase(
        test_case_id=_generate_test_case_id(
            hypothesis_id=sqli_hypothesis.hypothesis_id,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        ),
        program_id=sqli_hypothesis.program_id,
        hypothesis_id=sqli_hypothesis.hypothesis_id,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={
            "check_type": "http_get_evidence",
            "target_url": "https://example.com/search?id=1",
            "parameter_binding": {
                "discovered_parameter_id": "param-123",
                "parameter_name": "id",
                "location": "query",
                "source_url": "https://example.com/search?id=1",
                "test_value": "bbh_test_marker_valid",
            },
            # Missing test_profile
            "expected_patterns": ["bbh_test_marker_valid"],
        },
        authorized_scope_summary="https://example.com",
        applicable_restrictions=[],
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="https://example.com/search?id=1",
                program_id=sqli_hypothesis.program_id,
            ),
        ],
    )
    
    validator = SecurityTestCaseValidator()
    status = validator.validate(test_case, sqli_hypothesis)
    # Should fail because profile validation is required when parameter_binding exists
    assert status == TestCaseValidationStatus.INVALID_MISSING_PARAMETERS


def test_sqli_security_test_case_validation_wrong_hypothesis_category(sqli_hypothesis):
    """Test SQLi test case with wrong hypothesis category is rejected."""
    from agent.security_test_case import _generate_test_case_id
    from agent.research_planning import EvidenceReference, EvidenceType
    
    # XSS hypothesis instead of SQLi - use the same program_id as sqli_hypothesis
    xss_hypothesis = create_test_hypothesis(
        hypothesis_id="test-hypothesis-xss",
        program_id=sqli_hypothesis.program_id,
        category=VulnerabilityCategory.POTENTIAL_XSS_INDICATOR,
    )
    
    test_case = SecurityTestCase(
        test_case_id=_generate_test_case_id(
            hypothesis_id=xss_hypothesis.hypothesis_id,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        ),
        program_id=sqli_hypothesis.program_id,
        hypothesis_id=xss_hypothesis.hypothesis_id,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={
            "check_type": "http_get_evidence",
            "target_url": "https://example.com/search?id=1",
            "parameter_binding": {
                "discovered_parameter_id": "param-123",
                "parameter_name": "id",
                "location": "query",
                "source_url": "https://example.com/search?id=1",
                "test_value": "bbh_test_marker_valid",
            },
            "test_profile": "sqli_error_based",
            "expected_patterns": ["bbh_test_marker_valid"],
            "expected_evidence": [
                "indicator_detected",
                "indicator_family:mysql",
                "matched_category:syntax_error",
            ],
        },
        authorized_scope_summary="https://example.com",
        applicable_restrictions=[],
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="https://example.com/search?id=1",
                program_id=sqli_hypothesis.program_id,
            ),
        ],
    )
    
    validator = SecurityTestCaseValidator()
    status = validator.validate(test_case, xss_hypothesis)
    assert status == TestCaseValidationStatus.INVALID_MISSING_PARAMETERS


def test_sqli_security_test_case_validation_unsupported_location(sqli_hypothesis):
    """Test SQLi test case with unsupported parameter location is rejected."""
    from agent.security_test_case import _generate_test_case_id
    from agent.research_planning import EvidenceReference, EvidenceType
    
    test_case = SecurityTestCase(
        test_case_id=_generate_test_case_id(
            hypothesis_id=sqli_hypothesis.hypothesis_id,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        ),
        program_id=sqli_hypothesis.program_id,
        hypothesis_id=sqli_hypothesis.hypothesis_id,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={
            "check_type": "http_get_evidence",
            "target_url": "https://example.com/search",
            "parameter_binding": {
                "discovered_parameter_id": "param-123",
                "parameter_name": "custom_header",
                "location": "header_reference",  # Not supported for SQLi
                "source_url": "https://example.com/search",
                "test_value": "bbh_test_marker_valid",
            },
            "test_profile": "sqli_error_based",
            "expected_patterns": ["bbh_test_marker_valid"],
            "expected_evidence": [
                "indicator_detected",
                "indicator_family:mysql",
                "matched_category:syntax_error",
            ],
        },
        authorized_scope_summary="https://example.com",
        applicable_restrictions=[],
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="https://example.com/search",
                program_id=sqli_hypothesis.program_id,
            ),
        ],
    )
    
    validator = SecurityTestCaseValidator()
    status = validator.validate(test_case, sqli_hypothesis)
    assert status == TestCaseValidationStatus.INVALID_MISSING_PARAMETERS


def test_sqli_security_test_case_validation_non_deterministic_marker(sqli_hypothesis):
    """Test SQLi test case with non-deterministic marker is rejected."""
    from agent.security_test_case import _generate_test_case_id
    from agent.research_planning import EvidenceReference, EvidenceType
    
    test_case = SecurityTestCase(
        test_case_id=_generate_test_case_id(
            hypothesis_id=sqli_hypothesis.hypothesis_id,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        ),
        program_id=sqli_hypothesis.program_id,
        hypothesis_id=sqli_hypothesis.hypothesis_id,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={
            "check_type": "http_get_evidence",
            "target_url": "https://example.com/search?id=1",
            "parameter_binding": {
                "discovered_parameter_id": "param-123",
                "parameter_name": "id",
                "location": "query",
                "source_url": "https://example.com/search?id=1",
                "test_value": "' OR 1=1 --",  # Not a bbh_test_marker_ prefix!
            },
            "test_profile": "sqli_error_based",
            "expected_patterns": ["' OR 1=1 --"],
            "expected_evidence": [
                "indicator_detected",
                "indicator_family:mysql",
                "matched_category:syntax_error",
            ],
        },
        authorized_scope_summary="https://example.com",
        applicable_restrictions=[],
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="https://example.com/search?id=1",
                program_id=sqli_hypothesis.program_id,
            ),
        ],
    )
    
    validator = SecurityTestCaseValidator()
    status = validator.validate(test_case, sqli_hypothesis)
    assert status == TestCaseValidationStatus.INVALID_MISSING_PARAMETERS


# ============================================================================
# 6. Profile Contract Completeness
# ============================================================================

def test_sqli_profile_contract_completeness(sqli_profile):
    """Test SQLi profile implements all required VulnerabilityProfile callables."""
    harness = ProfileTestHarness(sqli_profile)
    assert harness.run_all_tests() is True


# ============================================================================
# 7. Coexistence with XSS Profile
# ============================================================================

def test_both_profiles_coexist(sqli_profile, xss_profile):
    """Test both XSS and SQLi profiles coexist in registry."""
    assert VulnerabilityProfileRegistry.is_registered("xss_reflection")
    assert VulnerabilityProfileRegistry.is_registered("sqli_error_based")
    
    # Both should have different profile_ids
    assert sqli_profile.profile_id != xss_profile.profile_id
    
    # Both should support HTTP_GET_EVIDENCE_CHECK
    assert ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK in sqli_profile.supported_operation_categories
    assert ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK in xss_profile.supported_operation_categories
    
    # But different hypothesis categories (using correct enum name)
    assert POTENTIAL_SQLI_INDICATOR in sqli_profile.supported_hypothesis_categories
    assert VulnerabilityCategory.POTENTIAL_XSS_INDICATOR in xss_profile.supported_hypothesis_categories


if __name__ == "__main__":
    pytest.main([__file__, "-v"])