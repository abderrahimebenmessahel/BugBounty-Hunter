"""XSS Reflection Profile Registration for BugBounty-Hunter V6.5 Phase 8.

This module registers the existing XSS Reflection Detection profile behind
the VulnerabilityProfile contract. All existing XSS behavior is preserved
exactly as before - this is purely a relocation behind the abstraction.

Do NOT modify XSS semantics. The goal is relocation behind an abstraction,
not behavior modification.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, FrozenSet

from agent.controlled_execution import ControlledOperationCategory
from agent.vulnerability_hypothesis import VulnerabilityCategory
from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus, SecurityTestCaseValidator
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

# Import existing XSS implementation (preserved unchanged)
from agent.xss_reflection_analyzer import (
    ReflectionObservation,
    analyze_reflection,
    format_reflection_evidence,
)
from agent.evidence_intelligence import _parse_reflection_evidence


# ============================================================================
# XSS-Specific Helper Functions (extracted from existing code, unchanged)
# ============================================================================

def _xss_validate_test_case(
    test_case: SecurityTestCase,
    hypothesis: VulnerabilityHypothesis,
) -> TestCaseValidationStatus:
    """Validate xss_reflection test profile parameters.
    
    This is the EXISTING _validate_xss_reflection_profile logic from
    SecurityTestCaseValidator, preserved exactly.
    """
    params = test_case.test_parameters
    
    # 1. Check test_profile is present and correct
    test_profile = params.get("test_profile")
    if test_profile != "xss_reflection":
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # 2. Hypothesis category must be POTENTIAL_XSS_INDICATOR
    if hypothesis.category.value != "potential_xss_indicator":
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # 3. Must have parameter_binding (required for this profile)
    parameter_binding = params.get("parameter_binding")
    if not parameter_binding:
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # 4. Parameter location must be QUERY
    if parameter_binding.get("location") != "query":
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # 5. Test value must be deterministic marker
    test_value = parameter_binding.get("test_value", "")
    if not test_value.startswith("bbh_test_marker_"):
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # 6. expected_evidence must contain reflection detection expectations
    expected_evidence = params.get("expected_evidence", [])
    if not isinstance(expected_evidence, list):
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # Must include reflection_detected expectation
    if "reflection_detected" not in expected_evidence:
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # Must include valid reflection_context expectation
    has_context = any(e.startswith("reflection_context:") for e in expected_evidence)
    if not has_context:
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # Validate context value if present
    for e in expected_evidence:
        if e.startswith("reflection_context:"):
            context_val = e.split(":", 1)[1]
            valid_contexts = {"html_text", "html_attribute", "script_context", "unknown", "no_reflection"}
            if context_val not in valid_contexts:
                return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # Must include valid encoding expectation
    has_encoding = any(e.startswith("encoding:") for e in expected_evidence)
    if not has_encoding:
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    # Validate encoding value if present
    for e in expected_evidence:
        if e.startswith("encoding:"):
            encoding_val = e.split(":", 1)[1]
            valid_encodings = {"none", "html_entity", "url", "javascript", "unknown"}
            if encoding_val not in valid_encodings:
                return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    
    return TestCaseValidationStatus.VALID


def _xss_build_expected_evidence(marker: str) -> List[str]:
    """Build expected evidence list for XSS reflection profile.
    
    This is the EXISTING logic from proposal_to_security_test_case,
    preserved exactly.
    """
    return [
        "reflection_detected",
        "reflection_context:html_attribute",
        "encoding:none"
    ]


def _xss_build_expected_patterns(marker: str) -> List[str]:
    """Build expected patterns list for XSS reflection profile.
    
    This is the EXISTING logic from proposal_to_security_test_case,
    preserved exactly.
    """
    return [marker]


def _xss_extract_ai_context(insight: EvidenceInsight) -> Optional[Dict[str, Any]]:
    """Extract AI reasoning context from XSS reflection insight.
    
    This is the EXISTING logic from EvidenceReasoningAnalyst._build_context,
    preserved exactly.
    """
    if insight.observation_type != "xss_reflection":
        return None
    
    return {
        "parameter_id": insight.parameter_id,
        "parameter_name": insight.parameter_name,
        "parameter_location": insight.parameter_location,
        "reflection_status": insight.reflection_status,
        "reflection_context": insight.reflection_context,
        "reflection_encoding": insight.reflection_encoding,
        "marker": insight.marker,
        "observation_confidence": insight.observation_confidence,
        "source_url": insight.source_url,
        "test_case_id": insight.test_case_id,
        "evidence_result_id": insight.evidence_result_id,
        "hypothesis_id": insight.hypothesis_id,
        "assessment_status": insight.assessment_status,
    }


def _xss_filter_relevant_insights(insights: List[EvidenceInsight]) -> List[EvidenceInsight]:
    """Filter insights relevant to XSS reflection profile.
    
    This is the EXISTING logic from EvidenceReasoningAnalyst._build_context,
    preserved exactly.
    """
    return [ei for ei in insights if ei.observation_type == "xss_reflection"]


def _xss_check_parameter_relevance(
    hypothesis: VulnerabilityHypothesis,
    parameter_binding: Dict[str, Any],
) -> bool:
    """Check if parameter is relevant to XSS hypothesis.
    
    This is the EXISTING logic from SecurityTestCaseValidator._check_parameter_relevance,
    preserved exactly.
    """
    category = hypothesis.category.value
    param_name = parameter_binding.get("parameter_name", "").lower()
    location = parameter_binding.get("location", "")
    
    # Conservative relevance rules based on actual VulnerabilityCategory enum
    if category == "potential_xss_indicator":
        # XSS: QUERY/FORM/JSON params with reflective names
        if location not in ["query", "form", "json_body_reference"]:
            return False
        xss_names = {"q", "query", "search", "term", "text", "input", "message", "comment", "content", "name", "value", "data", "payload", "keyword", "filter"}
        return any(name in param_name for name in xss_names)
    
    # For other categories, be conservative and skip parameter tests
    # (LOCAL_VALIDATION, PROVENANCE_CHECK, etc. don't use parameter binding)
    return False


def _xss_assess_evidence_support(
    insight: EvidenceInsight,
    hypothesis: VulnerabilityHypothesis,
) -> bool:
    """Assess if evidence insight supports XSS hypothesis.
    
    This is the EXISTING logic from VulnerabilityAssessmentEngine._evidence_supports_hypothesis
    for POTENTIAL_XSS_INDICATOR, preserved exactly but using EvidenceInsight fields.
    """
    if hypothesis.category.value != "potential_xss_indicator":
        return False
    
    # Use extracted_metadata first (profile-neutral), fall back to XSS fields for backward compat
    metadata = insight.extracted_metadata or {}
    reflected = metadata.get("reflected", insight.reflection_status == "reflected")
    encoding = metadata.get("encoding", insight.reflection_encoding or "unknown")
    context = metadata.get("context", insight.reflection_context or "unknown")
    
    # Support if reflected with no encoding in dangerous contexts
    if reflected and encoding == "none":
        if context in ["html_text", "attribute", "script", "html_attribute", "script_context"]:
            return True
        elif context == "html_text":
            return True  # Even html_text with no encoding is a finding
    # Support if reflected with partial encoding (could be bypassable)
    if reflected and encoding in ["html_entity", "partial", "url", "javascript"]:
        if context in ["html_text", "attribute", "html_attribute"]:
            return True
    
    return False


def _xss_assess_evidence_contradiction(
    insight: EvidenceInsight,
    hypothesis: VulnerabilityHypothesis,
) -> bool:
    """Assess if evidence insight contradicts XSS hypothesis.
    
    This is the EXISTING logic from VulnerabilityAssessmentEngine._evidence_contradicts_hypothesis
    for POTENTIAL_XSS_INDICATOR, preserved exactly but using EvidenceInsight fields.
    """
    if hypothesis.category.value != "potential_xss_indicator":
        return False
    
    # Use extracted_metadata first (profile-neutral), fall back to XSS fields for backward compat
    metadata = insight.extracted_metadata or {}
    reflected = metadata.get("reflected", insight.reflection_status == "reflected")
    encoding = metadata.get("encoding", insight.reflection_encoding or "unknown")
    context = metadata.get("context", insight.reflection_context or "unknown")
    
    # Contradict if no reflection found at all
    if not reflected:
        return True
    # Contradict if properly encoded in all contexts (safe)
    if reflected and encoding in ["html_entity", "javascript_escaped"] and context in ["script_context", "script"]:
        # Properly encoded in script context = safe
        return True
    if reflected and encoding == "html_entity" and context in ["html_text", "html_attribute"]:
        # Properly HTML-encoded in text/attribute context = safe
        return True
    if reflected and encoding in ["html_entity", "attribute_escaped"] and context == "html_attribute":
        # Properly attribute-encoded = safe
        return True
    
    return False


# ============================================================================
# XSS Reflection Profile Definition
# ============================================================================

XSS_REFLECTION_PROFILE = VulnerabilityProfile(
    profile_id="xss_reflection",
    display_name="XSS Reflection Detection",
    supported_operation_categories=frozenset([
        ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
    ]),
    supported_hypothesis_categories=frozenset([
        VulnerabilityCategory.POTENTIAL_XSS_INDICATOR,
        VulnerabilityCategory.CROSS_SITE_SCRIPTING,
    ]),
    
    # Evidence analysis (using existing implementation unchanged)
    evidence_analyzer=analyze_reflection,
    format_observation=format_reflection_evidence,
    parse_observation=_parse_reflection_evidence,
    
    # Validation (using existing implementation unchanged)
    validate_test_case=_xss_validate_test_case,
    build_expected_evidence=_xss_build_expected_evidence,
    build_expected_patterns=_xss_build_expected_patterns,
    
    # AI reasoning context (using existing implementation unchanged)
    extract_ai_context=_xss_extract_ai_context,
    filter_relevant_insights=_xss_filter_relevant_insights,
    
    # Parameter relevance (using existing implementation unchanged)
    check_parameter_relevance=_xss_check_parameter_relevance,
    
    # V6.5 Phase 9A: Profile-specific evidence assessment
    assess_evidence_support=_xss_assess_evidence_support,
    assess_evidence_contradiction=_xss_assess_evidence_contradiction,
)

# Auto-register on import
VulnerabilityProfileRegistry.register(XSS_REFLECTION_PROFILE)