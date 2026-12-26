"""Phase 26.1: Excessive Data Exposure Analysis Profile.

Deterministic offline analysis of already-observed bounded response-body
evidence for high-confidence indicators of excessive data exposure.

Detection model: HIGH-SPECIFICITY field-name + value-shape correlation.
Field names alone are insufficient. Multi-token correlation required.

Bounded analysis of 2048-byte body preview. POTENTIAL ceiling.
NOT confirmable. Zero network. Zero AI. Zero credential capability.
"""

from __future__ import annotations

import re
from typing import Any, Dict, FrozenSet, List, Optional

from agent.controlled_execution import ControlledOperationCategory
from agent.vulnerability_hypothesis import VulnerabilityCategory
from agent.vulnerability_profile import (
    VulnerabilityProfile,
    VulnerabilityProfileRegistry,
)

__all__ = ["EXCESSIVE_DATA_EXPOSURE_PROFILE"]

_MAX_PARSE_DEPTH = 8
_MAX_JSON_PARSE_SIZE = 4096  # bounded JSON parse window
_MAX_FIELD_NAME_LEN = 100

# HIGH-SPECIFICITY: field-name patterns + required value-shape evidence
# Each requires the field NAME to match AND the value to have a suspicious shape
_EXPOSURE_PATTERNS: List[Dict[str, Any]] = [
    # Password/credential material
    {"label": "password_hash_field",
     "field_patterns": [re.compile(r'"password_hash"\s*:', re.I),
                        re.compile(r'"password_encrypted"\s*:', re.I),
                        re.compile(r'"passwd_hash"\s*:', re.I)],
     "value_shape": re.compile(r'^["\']?\$2[aby]\$[0-9]{2}\$[A-Za-z0-9+/=_-]+|^["\']?[a-f0-9]{32,}["\']?$'),
     "min_value_len": 20,
     "severity": "high"},
    {"label": "api_secret_field",
     "field_patterns": [re.compile(r'"api_secret"\s*:', re.I),
                        re.compile(r'"client_secret"\s*:', re.I),
                        re.compile(r'"signing_secret"\s*:', re.I)],
     "value_shape": re.compile(r'^["\']?[A-Za-z0-9+/=_-]{16,}["\']?$'),
     "min_value_len": 16,
     "severity": "high"},
    # Internal identifiers
    {"label": "internal_id_field",
     "field_patterns": [re.compile(r'"internal_id"\s*:', re.I),
                        re.compile(r'"_internal"\s*:', re.I),
                        re.compile(r'"admin_id"\s*:', re.I)],
     "value_shape": re.compile(r'^["\']?[a-f0-9-]{8,}["\']?$'),
     "min_value_len": 8,
     "severity": "medium"},
    # Session/authentication token material in JSON response
    {"label": "session_token_field",
     "field_patterns": [re.compile(r'"session_token"\s*:', re.I),
                        re.compile(r'"auth_token"\s*:', re.I),
                        re.compile(r'"access_token"\s*:', re.I),
                        re.compile(r'"refresh_token"\s*:', re.I)],
     "value_shape": re.compile(r'^["\']?[A-Za-z0-9+/=_-]{20,}["\']?$'),
     "min_value_len": 20,
     "severity": "high"},
    # Security-relevant metadata
    {"label": "security_metadata",
     "field_patterns": [re.compile(r'"password_policy"\s*:', re.I),
                        re.compile(r'"security_settings"\s*:', re.I),
                        re.compile(r'"admin_settings"\s*:', re.I)],
     "value_shape": re.compile(r'^\{'),  # any JSON object value
     "min_value_len": 10,
     "severity": "medium"},
    # JWT in response body (suspicious — JWTs should not appear in response)
    # NOTE: field pattern consumes only through the opening quote; the
    # value_shape must then match the full three-segment JWT shape starting
    # at eyJ (signature segment may be empty for alg:none tokens).
    {"label": "jwt_in_response",
     "field_patterns": [re.compile(r'"(?:id_token|access_token|token|jwt|json_web_token)"\s*:\s*"', re.I)],
     "value_shape": re.compile(r'^eyJ[A-Za-z0-9+/=_-]+\.[A-Za-z0-9+/=_-]+\.[A-Za-z0-9+/=_-]*$'),
     "min_value_len": 30,
     "severity": "high"},
]


def _analyze_excessive_data_exposure(body: str, test_value: str = "") -> Dict[str, Any]:
    """Deterministic excessive-data-exposure response-body analysis.

    Args:
        body: Bounded response-body preview (2048 bytes from GET adapter).
        test_value: Bound test value from the parameter binding. NOT used by
            this analyzer (EDE is response-content analysis; the value is not
            injected, mutated, or reflected). Accepted to satisfy the
            EvidenceAnalyzer contract evidence_analyzer(body, test_value).

    Returns:
        Dict with detection results. POTENTIAL ceiling.
    """
    del test_value  # analysis of already-observed response content only
    result: Dict[str, Any] = {
        "exposure_detected": False,
        "matched_patterns": [],
        "bounded_preview": True,
        "preview_limit": 2048,
        "analysis_scope": "bounded_body_preview_2048_bytes",
    }
    if not body or not body.strip():
        return result

    body_window = body[:_MAX_JSON_PARSE_SIZE]

    # Extract fields via field-name pattern + value-shape correlation.
    # The field-name regexes consume through the colon, so the value
    # extraction starts at the whitespace immediately after it.
    for pattern in _EXPOSURE_PATTERNS:
        for fp in pattern["field_patterns"]:
            match = fp.search(body_window)
            if not match:
                continue
            # Extract the value after the field name (quotes optional)
            rest = body_window[match.end():match.end() + 200]
            value_match = re.match(r'\s*("(?:[^"\\]|\\.)*"|[^\s,}\]]+)', rest)
            if not value_match:
                continue
            field_value = value_match.group(1).strip('"\'')
            if len(field_value) < pattern["min_value_len"]:
                continue
            # Value-shape validation
            if pattern["value_shape"].match(field_value):
                result["exposure_detected"] = True
                result["matched_patterns"].append({
                    "pattern_label": pattern["label"],
                    "severity": pattern["severity"],
                    "field_match": match.group(0)[:_MAX_FIELD_NAME_LEN],
                    "value_shape_matched": True,
                })
                break  # one match per pattern is sufficient

    return result


def _ede_format_observation(observation: Dict[str, Any]) -> str:
    if observation.get("exposure_detected"):
        patterns = ", ".join(
            p["pattern_label"] for p in observation.get("matched_patterns", []))
        return (f"EXPOSURE: exposure_detected=true; patterns={patterns}; "
                f"bounded_preview=true (2048 bytes); POTENTIAL ceiling")
    return ("EXPOSURE: exposure_detected=false; no excessive data exposure "
            "indicators found in bounded body preview")


def _ede_pattern_severity(label: str) -> str:
    """Deterministic severity lookup for a pattern label (fail-closed:
    unknown labels return "unknown", which never satisfies the
    high-severity support requirement)."""
    for pattern in _EXPOSURE_PATTERNS:
        if pattern["label"] == label:
            return pattern["severity"]
    return "unknown"


def _ede_parse_observation(evidence_str: str) -> Optional[Dict[str, Any]]:
    if "exposure_detected=true" in evidence_str:
        patterns = re.search(r"patterns=(.+?);", evidence_str)
        return {
            "exposure_detected": True,
            "matched_patterns": [
                {"pattern_label": p.strip(),
                 "severity": _ede_pattern_severity(p.strip())}
                for p in (patterns.group(1).split(", ") if patterns else [])
            ],
            "bounded_preview": True,
        }
    return {"exposure_detected": False}


def _ede_assess_evidence_support(insight, hypothesis) -> bool:
    if hypothesis.category != VulnerabilityCategory.EXCESSIVE_DATA_EXPOSURE:
        return False
    metadata = insight.extracted_metadata or {}
    if not metadata.get("exposure_detected"):
        return False
    # At least one high-severity pattern must match
    patterns = metadata.get("matched_patterns", [])
    return any(p.get("severity") == "high" for p in patterns
               if isinstance(p, dict))


def _ede_assess_evidence_contradiction(insight, hypothesis) -> bool:
    if hypothesis.category != VulnerabilityCategory.EXCESSIVE_DATA_EXPOSURE:
        return False
    metadata = insight.extracted_metadata or {}
    return not metadata.get("exposure_detected", False)


def _ede_validate_test_case(test_case, hypothesis):
    from agent.security_test_case import TestCaseValidationStatus
    params = test_case.test_parameters
    if params.get("test_profile") != "excessive_data_exposure_analysis":
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    if hypothesis.category != VulnerabilityCategory.EXCESSIVE_DATA_EXPOSURE:
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    # No AuthorizedTestInput needed: analysis of already-observed evidence
    return TestCaseValidationStatus.VALID


def _ede_check_parameter_relevance(parameter_name, category_value):
    if category_value != "excessive_data_exposure":
        return False
    return True  # any parameter can expose excessive data


def _ede_build_expected_evidence(hypothesis, strategy=None):
    return ["exposure_detected", "sensitive_field_evidence", "bounded_preview"]


def _ede_build_expected_patterns(hypothesis, strategy=None):
    return ["excessive_data_exposure", "sensitive_field", "data_leak"]


def _ede_extract_ai_context(hypothesis, insights):
    return (f"Excessive data exposure analysis for {hypothesis.title}. "
            f"Bounded body preview (2048 bytes). "
            f"High-specificity field+value correlation. POTENTIAL ceiling.")


def _ede_filter_relevant_insights(insights):
    return [i for i in (insights or [])
            if any(kw in (i.summary or "").lower()
                   for kw in ("exposure", "sensitive", "password",
                              "token", "secret", "data"))]


# Category binding: EXCESSIVE_DATA_EXPOSURE is a dedicated Phase 26 enum
# member (additive). It is NOT in any CONFIRMABLE_CATEGORIES set, so
# ConfirmationTrustPolicy.is_confirmable("excessive_data_exposure") returns
# False (fail-closed) and this profile's findings are structurally capped at
# POTENTIAL. Category isolation: evidence for this category never drives
# verdicts for other categories (every hook checks the hypothesis category).

EXCESSIVE_DATA_EXPOSURE_PROFILE = VulnerabilityProfile(
    profile_id="excessive_data_exposure_analysis",
    display_name="Excessive Data Exposure Analysis",
    supported_operation_categories=frozenset({
        ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
    }),
    supported_hypothesis_categories=frozenset({
        VulnerabilityCategory.EXCESSIVE_DATA_EXPOSURE,
    }),
    evidence_analyzer=_analyze_excessive_data_exposure,
    format_observation=_ede_format_observation,
    parse_observation=_ede_parse_observation,
    validate_test_case=_ede_validate_test_case,
    build_expected_evidence=_ede_build_expected_evidence,
    build_expected_patterns=_ede_build_expected_patterns,
    extract_ai_context=_ede_extract_ai_context,
    filter_relevant_insights=_ede_filter_relevant_insights,
    check_parameter_relevance=_ede_check_parameter_relevance,
    assess_evidence_support=_ede_assess_evidence_support,
    assess_evidence_contradiction=_ede_assess_evidence_contradiction,
)

VulnerabilityProfileRegistry.register(EXCESSIVE_DATA_EXPOSURE_PROFILE)
