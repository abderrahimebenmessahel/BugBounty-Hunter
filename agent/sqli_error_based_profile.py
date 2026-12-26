"""SQLi Error-Based Profile Registration for BugBounty-Hunter V6.5 Phase 9B.

This module registers a minimal SQL Injection Error-Based Detection profile behind
the VulnerabilityProfile contract. The profile detects database error signatures
in HTTP response bodies using deterministic, bounded signature matching.

Scope for Phase 9B:
- Profile: sqli_error_based
- Detection: Error-based SQLi indicators only
- Output classification: POTENTIAL_SQLI_INDICATOR only
- Operation: HTTP_GET_EVIDENCE_CHECK only
- No CONFIRMED SQLi findings
- No autonomous payload generation
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, FrozenSet

from agent.controlled_execution import ControlledOperationCategory
from agent.vulnerability_hypothesis import VulnerabilityCategory
from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
from agent.evidence_intelligence import EvidenceInsight
from agent.vulnerability_profile import (
    VulnerabilityProfile,
    VulnerabilityProfileRegistry,
    EvidenceAnalyzer,
    FormatObservation,
    ParseObservation,
    ValidateTestCase,
    BuildExpectedEvidence,
    BuildExpectedPatterns,
    ExtractAIContext,
    FilterRelevantInsights,
    CheckParameterRelevance,
    AssessEvidenceSupport,
    AssessEvidenceContradiction,
)


# ============================================================================
# Bounded SQL Error Signature Definitions (Conservative, Deterministic)
# ============================================================================

#: Categories whose phrase is ordinary application language.  A match in one of
#: these is not, by itself, evidence of a database error: "Access denied" is
#: what an application says when *its own* authorization check fails, and a
#: 200 response carrying it is a measured false positive if it is promoted.
_GENERIC_CATEGORIES = frozenset({"permission_error"})

#: What counts as SQL-specific corroboration for a generic phrase: a driver,
#: engine or SQLSTATE token that an application would not emit for its own
#: authorization failure.
_SQL_CORROBORATION = re.compile(
    r"(?i)(SQLSTATE|ORA-\d{4,}|PG::|psycopg|SQLite3::|mysql_[a-z_]+\(|"
    r"pg_query|unterminated quoted string|syntax error at or near|"
    r"SQLServer|SqlException|JDBC|ODBC|MariaDB|MySQL)")

#: Every family has a list of (category, regex_pattern) tuples.
#: Categories: syntax_error, function_error, type_mismatch, permission_error,
#: unknown.
_SQL_ERROR_SIGNATURES: Dict[str, List[tuple[str, re.Pattern]]] = {
    "mysql": [
        ("syntax_error", re.compile(r"You have an error in your SQL syntax", re.IGNORECASE)),
        ("syntax_error", re.compile(r"syntax error.*near", re.IGNORECASE)),
        ("function_error", re.compile(r"mysql_fetch_(array|row|assoc|object)", re.IGNORECASE)),
        ("function_error", re.compile(r"mysql_num_rows", re.IGNORECASE)),
        ("function_error", re.compile(r"mysql_result", re.IGNORECASE)),
        ("function_error", re.compile(r"mysql_query", re.IGNORECASE)),
        ("type_mismatch", re.compile(r"Unknown column", re.IGNORECASE)),
        ("type_mismatch", re.compile(r"Column.*doesn't exist", re.IGNORECASE)),
        ("permission_error", re.compile(r"Access denied", re.IGNORECASE)),
        ("permission_error", re.compile(r"Table.*doesn't exist", re.IGNORECASE)),
    ],
    "postgresql": [
        ("syntax_error", re.compile(r"syntax error at or near", re.IGNORECASE)),
        ("syntax_error", re.compile(r"unterminated quoted string", re.IGNORECASE)),
        ("syntax_error", re.compile(r"unexpected end of sql command", re.IGNORECASE)),
        ("type_mismatch", re.compile(r"column.*does not exist", re.IGNORECASE)),
        ("type_mismatch", re.compile(r"relation.*does not exist", re.IGNORECASE)),
        ("type_mismatch", re.compile(r"data type.*has no default operator", re.IGNORECASE)),
        ("permission_error", re.compile(r"permission denied", re.IGNORECASE)),
        ("function_error", re.compile(r"function.*does not exist", re.IGNORECASE)),
        ("unknown", re.compile(r"^ERROR:", re.IGNORECASE)),
        ("unknown", re.compile(r"^PG::Error", re.IGNORECASE)),
    ],
    "sqlite": [
        ("syntax_error", re.compile(r"SQL logic error", re.IGNORECASE)),
        ("syntax_error", re.compile(r"near.*syntax error", re.IGNORECASE)),
        ("syntax_error", re.compile(r"unrecognized token", re.IGNORECASE)),
        ("type_mismatch", re.compile(r"no such column", re.IGNORECASE)),
        ("type_mismatch", re.compile(r"no such table", re.IGNORECASE)),
        ("function_error", re.compile(r"misuse of aggregate", re.IGNORECASE)),
        ("function_error", re.compile(r"aggregate.*not allowed", re.IGNORECASE)),
        ("unknown", re.compile(r"sqlite3\.(OperationalError|ProgrammingError|IntegrityError)", re.IGNORECASE)),
    ],
    "oracle": [
        ("syntax_error", re.compile(r"ORA-009(0[0-9]|1[0-9]|2[0-3]|3[0-3]|3[67]|42|5[0-9]|6[0-9]|7[0-9]|8[0-9]|9[0-9])", re.IGNORECASE)),
        ("syntax_error", re.compile(r"ORA-00923", re.IGNORECASE)),
        ("syntax_error", re.compile(r"ORA-00933", re.IGNORECASE)),
        ("syntax_error", re.compile(r"ORA-00936", re.IGNORECASE)),
        ("syntax_error", re.compile(r"ORA-017(56|7[0-9]|8[0-9]|9[0-9])", re.IGNORECASE)),
        ("type_mismatch", re.compile(r"ORA-014(0[0-9]|[1-9][0-9])", re.IGNORECASE)),
        ("permission_error", re.compile(r"ORA-01031", re.IGNORECASE)),
        ("unknown", re.compile(r"ORA-\d{5}", re.IGNORECASE)),
    ],
}

# All supported families for iteration
_SQLI_FAMILIES = ["mysql", "postgresql", "sqlite", "oracle"]


# ============================================================================
# SQLi-Specific Helper Functions
# ============================================================================

@dataclass(frozen=True)
class SQLErrorObservation:
    """Immutable observation of SQL error indicator in HTTP response.
    
    Pure static analysis - no code execution, no database interaction.
    """
    indicator_detected: bool
    indicator_family: str  # mysql, postgresql, sqlite, oracle, unknown
    matched_signature_category: str  # syntax_error, function_error, type_mismatch, permission_error, unknown
    marker: str
    confidence: float  # 0.0 to 1.0
    matched_text: str  # The actual matched text (truncated)
    context_evidence: str  # Surrounding text for provenance
    baseline_comparison_result: str = "no_baseline"  # matches_baseline, differs_from_baseline, no_baseline


def analyze_sqli_error(
    body: str,
    marker: str,
    max_context_chars: int = 200,
) -> SQLErrorObservation:
    """Analyze response body for SQL error signatures.
    
    Args:
        body: HTTP response body text (can be truncated preview, max 2KB from adapter)
        marker: The deterministic test marker to search for
        max_context_chars: Characters of context to capture around match
        
    Returns:
        SQLErrorObservation with deterministic classification
    """
    if not body:
        return SQLErrorObservation(
            indicator_detected=False,
            indicator_family="unknown",
            matched_signature_category="unknown",
            marker=marker,
            confidence=1.0,
            matched_text="",
            context_evidence="",
        )
    
    best_match = None
    best_confidence = 0.0
    #: A generic phrase that matched, kept so the fact stays visible even when
    #: it is not promoted to an indicator.
    uncorroborated = None

    # Search for each signature in each family
    for family, signatures in _SQL_ERROR_SIGNATURES.items():
        for category, pattern in signatures:
            match = pattern.search(body)
            if match:
                if category in _GENERIC_CATEGORIES and \
                        not _SQL_CORROBORATION.search(body):
                    # "Access denied" and its siblings are language an ordinary
                    # application uses for its own authorization failures, so a
                    # bare match is NOT SQL evidence: it needs a corroborating
                    # SQL-specific token in the same body.  The match is
                    # recorded, never promoted.
                    if uncorroborated is None:
                        start = max(0, match.start() - max_context_chars)
                        end = min(len(body), match.end() + max_context_chars)
                        uncorroborated = SQLErrorObservation(
                            indicator_detected=False,
                            indicator_family=family,
                            matched_signature_category=category,
                            marker=marker,
                            confidence=0.0,
                            matched_text=match.group(0)[:200],
                            context_evidence=(
                                "a generic %r phrase matched but no "
                                "SQL-specific corroboration (SQLSTATE, driver "
                                "or engine text) appears in the body: %s"
                                % (category, body[start:end][:400])))
                    continue
                # Calculate confidence based on specificity
                confidence = _calculate_signature_confidence(category, family, match, body)
                
                if confidence > best_confidence:
                    # Extract context around match
                    match_start = max(0, match.start() - max_context_chars)
                    match_end = min(len(body), match.end() + max_context_chars)
                    context = body[match_start:match_end]
                    matched_text = match.group(0)
                    
                    best_match = SQLErrorObservation(
                        indicator_detected=True,
                        indicator_family=family,
                        matched_signature_category=category,
                        marker=marker,
                        confidence=confidence,
                        matched_text=matched_text[:200],  # truncate for storage
                        context_evidence=context[:500],   # truncate for storage
                    )
                    best_confidence = confidence
    
    if best_match:
        return best_match
    if uncorroborated is not None:
        return uncorroborated
    
    # No indicator found
    return SQLErrorObservation(
        indicator_detected=False,
        indicator_family="unknown",
        matched_signature_category="unknown",
        marker=marker,
        confidence=1.0,
        matched_text="",
        context_evidence="",
    )


def _calculate_signature_confidence(
    category: str,
    family: str,
    match: re.Match,
    body: str
) -> float:
    """Calculate confidence score for a SQL error signature match."""
    base_confidence = {
        "syntax_error": 0.85,       # Very specific to SQL
        "function_error": 0.75,     # DB function names are distinctive
        "type_mismatch": 0.70,      # Column/table errors can be generic
        "permission_error": 0.60,   # Permission errors less specific
        "unknown": 0.40,            # Generic ORA-/ERROR: patterns
    }.get(category, 0.40)
    
    # Boost for well-known family-specific patterns
    if family == "oracle" and category == "syntax_error":
        base_confidence += 0.10  # ORA- codes are highly specific
    elif family == "mysql" and "You have an error in your SQL syntax" in match.group(0):
        base_confidence += 0.10  # Canonical MySQL error
    
    # Reduce if body is very short (less context)
    if len(body) < 100:
        base_confidence -= 0.15
    
    return max(0.1, min(1.0, base_confidence))


def format_sqli_error_evidence(obs: SQLErrorObservation) -> str:
    """Format SQL error observation for evidence_collected.
    
    Format: SQLErrorObservation: indicator_detected=<true|false> family=<family> 
    category=<category> marker=<marker> confidence=<0.00-1.00> snippet=<...>
    """
    if not obs.indicator_detected:
        return (
            f"SQLErrorObservation: indicator_detected=false "
            f"family=unknown category=unknown "
            f"marker={obs.marker} confidence=1.00 snippet=marker_not_found"
        )
    
    return (
        f"SQLErrorObservation: indicator_detected=true "
        f"family={obs.indicator_family} "
        f"category={obs.matched_signature_category} "
        f"marker={obs.marker} "
        f"confidence={obs.confidence:.2f} "
        f"snippet={obs.context_evidence[:300]}"
    )


def parse_sqli_error_evidence(evidence: str) -> Optional[Dict[str, Any]]:
    """Parse structured SQL error evidence from evidence string.
    
    Expected format: 
    SQLErrorObservation: indicator_detected=<true|false> family=<family> 
    category=<category> marker=<marker> confidence=<0.00-1.00> snippet=<...>
    
    Returns dict with parsed fields or None if not a SQL error observation.
    """
    if "SQLErrorObservation:" not in evidence:
        return None
    
    # Parse key=value pairs
    pattern = r'(\w+)=([^\s]+)'
    matches = re.findall(pattern, evidence)
    
    if not matches:
        return None
    
    data = {k: v for k, v in matches}
    
    # Convert boolean
    if "indicator_detected" in data:
        data["indicator_detected"] = data["indicator_detected"].lower() == "true"
    
    # Convert confidence
    if "confidence" in data:
        try:
            data["confidence"] = float(data["confidence"])
        except ValueError:
            pass
    
    return data


# ============================================================================
# Profile-Specific Validation & Construction Functions
# ============================================================================

def _sqli_validate_test_case(
    test_case: SecurityTestCase,
    hypothesis: VulnerabilityHypothesis,
) -> TestCaseValidationStatus:
    """Validate sqli_error_based test profile parameters."""
    params = test_case.test_parameters
    
    # 1. Check test_profile is present and correct
    test_profile = params.get("test_profile")
    if test_profile != "sqli_error_based":
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # 2. Hypothesis category must be POTENTIAL_SQLI_INDICATOR
    if hypothesis.category.value != "potential_sqli_indicator":
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # 3. Must have parameter_binding (required for this profile)
    parameter_binding = params.get("parameter_binding")
    if not parameter_binding:
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # 4. Parameter location must be supported (QUERY, FORM, PATH, JSON_BODY_REFERENCE)
    location = parameter_binding.get("location")
    supported_locations = {"query", "form", "path", "json_body_reference"}
    if location not in supported_locations:
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # 5. Test value must be deterministic marker
    test_value = parameter_binding.get("test_value", "")
    if not test_value.startswith("bbh_test_marker_"):
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # 6. expected_evidence must contain SQL error detection expectations
    expected_evidence = params.get("expected_evidence", [])
    if not isinstance(expected_evidence, list):
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # Must include indicator_detected expectation
    if "indicator_detected" not in expected_evidence:
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # Must include valid indicator_family expectation
    has_family = any(e.startswith("indicator_family:") for e in expected_evidence)
    if not has_family:
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # Validate family value if present
    for e in expected_evidence:
        if e.startswith("indicator_family:"):
            family_val = e.split(":", 1)[1]
            if family_val not in _SQLI_FAMILIES + ["unknown"]:
                return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # Must include valid category expectation
    has_category = any(e.startswith("matched_category:") for e in expected_evidence)
    if not has_category:
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # Validate category value if present
    valid_categories = {"syntax_error", "function_error", "type_mismatch", "permission_error", "unknown"}
    for e in expected_evidence:
        if e.startswith("matched_category:"):
            cat_val = e.split(":", 1)[1]
            if cat_val not in valid_categories:
                return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    return TestCaseValidationStatus.VALID


def _sqli_build_expected_evidence(marker: str) -> List[str]:
    """Build expected evidence list for SQLi error-based profile."""
    return [
        "indicator_detected",
        "indicator_family:mysql",
        "matched_category:syntax_error"
    ]


def _sqli_build_expected_patterns(marker: str) -> List[str]:
    """Build expected patterns list for SQLi error-based profile."""
    return [marker]


def _sqli_extract_ai_context(insight: EvidenceInsight) -> Optional[Dict[str, Any]]:
    """Extract AI reasoning context from SQLi error-based insight."""
    if insight.observation_type != "sqli_error_based":
        return None
    
    metadata = insight.extracted_metadata or {}
    
    return {
        "parameter_id": insight.parameter_id,
        "parameter_name": insight.parameter_name,
        "parameter_location": insight.parameter_location,
        "source_url": insight.source_url,
        "indicator_detected": metadata.get("indicator_detected", False),
        "indicator_family": metadata.get("indicator_family", "unknown"),
        "matched_signature_category": metadata.get("matched_signature_category", "unknown"),
        "confidence": metadata.get("confidence", insight.observation_confidence),
        "baseline_comparison_result": metadata.get("baseline_comparison_result", "no_baseline"),
        "uncertainty": metadata.get("uncertainty", ""),
        "contradiction_reason": metadata.get("contradiction_reason", ""),
        "test_case_id": insight.test_case_id,
        "evidence_result_id": insight.evidence_result_id,
        "hypothesis_id": insight.hypothesis_id,
        "assessment_status": insight.assessment_status,
    }


def _sqli_filter_relevant_insights(insights: List[EvidenceInsight]) -> List[EvidenceInsight]:
    """Filter insights relevant to SQLi error-based profile."""
    return [ei for ei in insights if ei.observation_type == "sqli_error_based"]


def _sqli_check_parameter_relevance(
    hypothesis: VulnerabilityHypothesis,
    parameter_binding: Dict[str, Any],
) -> bool:
    """Check if parameter is relevant to SQLi hypothesis."""
    category = hypothesis.category.value
    param_name = parameter_binding.get("parameter_name", "").lower()
    location = parameter_binding.get("location", "")
    
    # Conservative relevance rules based on actual VulnerabilityCategory enum
    if category == "potential_sqli_indicator":
        # SQLi: QUERY/FORM/PATH/JSON params that influence queries
        if location not in ["query", "form", "path", "json_body_reference"]:
            return False
        sqli_names = {"id", "query", "search", "filter", "where", "select", "order", "limit", "offset", "page", "sort", "by", "group", "having"}
        return any(name in param_name for name in sqli_names)
    
    # For other categories, be conservative and skip parameter tests
    return False


def _sqli_assess_evidence_support(
    insight: EvidenceInsight,
    hypothesis: VulnerabilityHypothesis,
) -> bool:
    """Assess if evidence insight supports SQLi hypothesis."""
    if hypothesis.category.value != "potential_sqli_indicator":
        return False
    
    metadata = insight.extracted_metadata or {}
    indicator_detected = metadata.get("indicator_detected", False)
    confidence = metadata.get("confidence", 0.0)
    baseline_comparison = metadata.get("baseline_comparison_result", "no_baseline")
    
    # Support if strong indicator detected with high confidence
    if indicator_detected and confidence >= 0.7:
        # Additional check: if baseline differs, stronger support
        if baseline_comparison == "differs_from_baseline":
            return True
        # Even without baseline, high-confidence detection is supporting
        return True
    
    # Weak support for medium confidence
    if indicator_detected and confidence >= 0.5:
        if baseline_comparison == "differs_from_baseline":
            return True
    
    return False


def _sqli_assess_evidence_contradiction(
    insight: EvidenceInsight,
    hypothesis: VulnerabilityHypothesis,
) -> bool:
    """Assess if evidence insight contradicts SQLi hypothesis."""
    if hypothesis.category.value != "potential_sqli_indicator":
        return False
    
    metadata = insight.extracted_metadata or {}
    indicator_detected = metadata.get("indicator_detected", False)
    confidence = metadata.get("confidence", 0.0)
    baseline_comparison = metadata.get("baseline_comparison_result", "no_baseline")
    
    # Contradict if baseline has same indicator but test doesn't (or vice versa)
    if baseline_comparison == "matches_baseline":
        # Baseline and test both have indicator or both don't - no contradiction
        return False
    elif baseline_comparison == "differs_from_baseline":
        # If baseline had indicator and test doesn't, or vice versa - contradiction
        return True
    
    # Contradict if no indicator found with high confidence (clean response)
    if not indicator_detected and confidence >= 0.9:
        return True
    
    return False


# ============================================================================
# SQLi Error-Based Profile Definition
# ============================================================================

SQLI_ERROR_BASED_PROFILE = VulnerabilityProfile(
    profile_id="sqli_error_based",
    display_name="SQLi Error-Based Detection",
    supported_operation_categories=frozenset([
        ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
    ]),
    supported_hypothesis_categories=frozenset([
        VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR,
    ]),
    
    # Evidence analysis
    evidence_analyzer=analyze_sqli_error,
    format_observation=format_sqli_error_evidence,
    parse_observation=parse_sqli_error_evidence,
    
    # Validation
    validate_test_case=_sqli_validate_test_case,
    build_expected_evidence=_sqli_build_expected_evidence,
    build_expected_patterns=_sqli_build_expected_patterns,
    
    # AI reasoning context
    extract_ai_context=_sqli_extract_ai_context,
    filter_relevant_insights=_sqli_filter_relevant_insights,
    
    # Parameter relevance
    check_parameter_relevance=_sqli_check_parameter_relevance,
    
    # V6.5 Phase 9A: Profile-specific evidence assessment
    assess_evidence_support=_sqli_assess_evidence_support,
    assess_evidence_contradiction=_sqli_assess_evidence_contradiction,
)

# Auto-register on import
VulnerabilityProfileRegistry.register(SQLI_ERROR_BASED_PROFILE)