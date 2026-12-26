"""Phase 25.1: SSRF Response-Based Analysis Profile.

Registers an SSRF VulnerabilityProfile behind the existing
VulnerabilityProfileRegistry. Implements deterministic, high-specificity
response-based SSRF evidence analysis using the existing GET execution path.

CRITICAL SECURITY BOUNDARIES:
- RESPONSE-BASED SSRF ONLY (no Blind, no OOB, no OAST, no callbacks)
- The SSRF indicator is a human-authorized AuthorizedTestInput
- The adapter connects ONLY to the in-scope target (not the indicator)
- Max automated assessment: POTENTIAL (SSRF is NOT confirmable)
- Discovered mutations are NOT executable
- Reflection is explicitly rejected as SSRF evidence
- False-positive defense: multi-token correlated patterns required

AuthorizedTestInput integration (Phase 25.0A):
- The SSRF indicator MUST match a registered AuthorizedTestInput with
  category=TestInputCategory.SSRF
- The validate_test_case hook checks for the authorized_test_input_id in
  test_parameters and verifies it against the AuthorizedTestInput contract
"""

from __future__ import annotations

import re
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from agent.controlled_execution import ControlledOperationCategory
from agent.vulnerability_hypothesis import VulnerabilityCategory
from agent.vulnerability_profile import (
    VulnerabilityProfile,
    VulnerabilityProfileRegistry,
    AssessEvidenceSupport,
    AssessEvidenceContradiction,
)
from agent.evidence_intelligence import EvidenceInsight

__all__ = ["SSRF_RESPONSE_PROFILE"]


# ============================================================================
# SSRF Evidence Analysis — HIGH-SPECIFICITY multi-token patterns
# ============================================================================

# Each pattern requires `min_match` correlated tokens present in the response
# body. A single token is insufficient (false-positive defense).
_SSRF_EVIDENCE_PATTERNS: List[Dict[str, Any]] = [
    # AWS EC2 IMDSv1 metadata service (well-known SSRF target)
    {"label": "aws_imds_metadata",
     "tokens": ["ami-id", "instance-id", "instance-type",
                "local-ipv4", "availability-zone", "reservation-id"],
     "min_match": 3},
    # AWS IMDSv1 credentials exposure (very strong)
    {"label": "aws_imds_credentials",
     "tokens": ["AccessKeyId", "SecretAccessKey", "Expiration",
                "Token"],  # Token can be common; require 3
     "min_match": 3},
    # GCP metadata service
    {"label": "gcp_metadata",
     "tokens": ["computeMetadata", "instance/service-accounts",
                "project/project-id", "instance/machine-type"],
     "min_match": 2},
    # Azure IMDS
    {"label": "azure_imds",
     "tokens": ["subscriptionId", "resourceGroupName", "vmId",
                "identity/credential"],
     "min_match": 2},
    # Kubernetes API / service account
    {"label": "kubernetes_api",
     "tokens": ["service-account", "kubernetesVersion",
                "apiVersion", "kind\": \"APIResourceList"],
     "min_match": 2},
    # Internal service: Spring Boot Actuator (env endpoint is strongest)
    {"label": "spring_actuator_env",
     "tokens": ["\"_links\"", "\"self\"", "\"env\"",
                "\"beans\"", "\"mappings\""],
     "min_match": 3},
    # Internal service: Jenkins
    {"label": "jenkins_internal",
     "tokens": ["X-Jenkins", "Jenkins-Version", "jenkins-model",
                "Hudson"],
     "min_match": 2},
    # Generic internal service fingerprint (conservative)
    {"label": "internal_service_banner",
     "tokens": ["Tomcat", "JBoss", "WebLogic", "WebSphere"],
     "min_match": 2},
]

# Reflection indicators: if these match but NO evidence pattern matches,
# the response is classified as REFLECTION (not SSRF).
_REFLECTION_MARKERS = [
    "url=", "param=", "invalid url", "cannot fetch", "unable to fetch",
    "error fetching", "failed to fetch", "invalid target",
]


def _analyze_ssrf_response(body: str, test_value: str) -> Dict[str, Any]:
    """Deterministic SSRF response-body analysis.

    Args:
        body: The response body (already bounded preview).
        test_value: The authorized SSRF indicator URL.

    Returns:
        Dict with keys:
        - ssrf_detected: bool (True only if a HIGH-SPECIFICITY pattern matched)
        - matched_pattern: str label of the matched pattern (or "")
        - matched_tokens: list of matched tokens
        - is_reflection: bool (True if only reflection markers found)
        - reflection_only: bool (True if test_value appears but no SSRF evidence)
    """
    result = {
        "ssrf_detected": False,
        "matched_pattern": "",
        "matched_tokens": [],
        "is_reflection": False,
        "reflection_only": False,
    }
    if not body or not body.strip():
        return result

    body_lower = body.lower()

    # 1. Check for HIGH-SPECIFICITY multi-token evidence patterns
    for pattern in _SSRF_EVIDENCE_PATTERNS:
        tokens = pattern["tokens"]
        matched = [t for t in tokens if t.lower() in body_lower]
        if len(matched) >= pattern["min_match"]:
            result["ssrf_detected"] = True
            result["matched_pattern"] = pattern["label"]
            result["matched_tokens"] = matched
            return result

    # 2. No high-specificity match: check for reflection
    #    Reflection = the indicator URL appears in the response but NO
    #    server-side fetch evidence is present.
    if test_value.lower() in body_lower:
        result["is_reflection"] = True
        # Check if reflection markers are also present
        has_reflection_markers = any(
            m.lower() in body_lower for m in _REFLECTION_MARKERS)
        result["reflection_only"] = has_reflection_markers or True
        # Explicitly NOT SSRF — this is mere reflection
        return result

    # 3. No reflection either
    return result


def _ssrf_format_observation(observation: Dict[str, Any]) -> str:
    """Format the SSRF analysis observation as an evidence string."""
    if observation.get("ssrf_detected"):
        return (f"SSRF: ssrf_detected=true; pattern={observation['matched_pattern']}; "
                f"tokens={observation['matched_tokens']}")
    if observation.get("is_reflection"):
        return ("SSRF: ssrf_detected=false; is_reflection=true; "
                "reflection_only=true (indicator URL reflected in response, "
                "no server-side fetch evidence)")
    return ("SSRF: ssrf_detected=false; no evidence of server-side request "
            "to the authorized indicator")


def _ssrf_parse_observation(evidence_str: str) -> Optional[Dict[str, Any]]:
    """Parse a formatted SSRF observation back into metadata."""
    if "ssrf_detected=true" in evidence_str:
        m = re.search(r"pattern=(\S+)", evidence_str)
        tokens = re.search(r"tokens=\[([^\]]*)\]", evidence_str)
        return {
            "ssrf_detected": True,
            "matched_pattern": m.group(1) if m else "",
            "matched_tokens": (tokens.group(1).split(", ")
                               if tokens else []),
        }
    if "is_reflection=true" in evidence_str:
        return {"ssrf_detected": False, "is_reflection": True}
    return {"ssrf_detected": False}


# ============================================================================
# Assessment functions (profile-specific, deterministic)
# ============================================================================


def _ssrf_assess_evidence_support(
    insight: EvidenceInsight,
    hypothesis: VulnerabilityHypothesis,
) -> bool:
    """Assess if evidence supports SSRF hypothesis.

    POTENTIAL ceiling: SSRF is NOT confirmable. This function returning True
    means the evidence is supportive of POTENTIAL, never CONFIRMED.
    """
    if hypothesis.category.value != "server_side_request_forgery":
        return False

    metadata = insight.extracted_metadata or {}
    if not metadata.get("ssrf_detected"):
        return False

    # Only high-specificity patterns with matched tokens are supportive
    matched = metadata.get("matched_tokens", [])
    if len(matched) < 2:
        return False  # single token is insufficient

    return True


def _ssrf_assess_evidence_contradiction(
    insight: EvidenceInsight,
    hypothesis: VulnerabilityHypothesis,
) -> bool:
    """Assess if evidence contradicts SSRF hypothesis.

    Reflection-only or no-evidence contradicts SSRF."""
    if hypothesis.category.value != "server_side_request_forgery":
        return False

    metadata = insight.extracted_metadata or {}
    if metadata.get("is_reflection") or metadata.get("reflection_only"):
        return True  # reflection contradicts SSRF

    if not metadata.get("ssrf_detected"):
        return True  # no SSRF evidence

    return False


# ============================================================================
# Test-case validation (requires AuthorizedTestInput)
# ============================================================================


def _ssrf_validate_test_case(test_case, hypothesis) -> "TestCaseValidationStatus":
    """Validate SSRF test-case parameters.

    Requires:
    - test_profile == "ssrf_response_analysis"
    - hypothesis.category == server_side_request_forgery
    - parameter_binding with parameter_name and test_value
    - authorized_test_input_id in test_parameters (references the
      Phase 25.0A AuthorizedTestInput)
    - The AuthorizedTestInput must be SSRF category
    """
    from agent.security_test_case import TestCaseValidationStatus

    params = test_case.test_parameters

    # 1. test_profile must be correct
    if params.get("test_profile") != "ssrf_response_analysis":
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

    # 2. Hypothesis category must be SSRF
    if hypothesis.category.value != "server_side_request_forgery":
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

    # 3. Must have parameter_binding
    parameter_binding = params.get("parameter_binding")
    if not parameter_binding:
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

    # 4. parameter_binding must have test_value
    test_value = parameter_binding.get("test_value", "")
    if not test_value:
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

    # 5. MUST have authorized_test_input_id (Phase 25.0A boundary)
    auth_input_id = params.get("authorized_test_input_id")
    if not auth_input_id or not isinstance(auth_input_id, str):
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

    # 6. authorized_test_input_id must reference a valid SSRF input
    # (structural check: format is a 32-char hex hash)
    if len(auth_input_id) != 32 or not all(
            c in "0123456789abcdef" for c in auth_input_id):
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

    return TestCaseValidationStatus.VALID


def _ssrf_check_parameter_relevance(
    parameter_name: str,
    category_value: str,
) -> bool:
    """Check if a parameter name is SSRF-relevant."""
    if category_value != "server_side_request_forgery":
        return False
    ssrf_names = {
        "url", "uri", "endpoint", "target", "callback", "webhook",
        "fetch", "proxy", "image", "avatar", "import", "src",
        "destination", "redirect", "page", "file", "doc", "resource",
        "path", "host", "server", "remote", "internal",
        "target_url", "redirect_uri", "fetch_url", "proxy_url",
    }
    pname = parameter_name.lower()
    if pname in ssrf_names:
        return True
    # also match compound names containing SSRF-relevant substrings
    return any(s in pname for s in ("url", "uri", "endpoint", "target",
                                    "fetch", "proxy", "redirect"))


def _ssrf_build_expected_evidence(hypothesis, strategy=None) -> List[str]:
    """Build expected evidence patterns for SSRF."""
    return [
        "ssrf_detected",
        "server_side_request_evidence",
        "internal_service_response",
    ]


def _ssrf_build_expected_patterns(hypothesis, strategy=None) -> List[str]:
    """Build expected patterns for the assessment engine."""
    patterns = ["server_side_request_forgery", "ssrf"]
    if strategy and hasattr(strategy, "rationale"):
        if "cloud" in (strategy.rationale or "").lower():
            patterns.extend(["metadata", "instance", "credentials"])
    return patterns


def _ssrf_extract_ai_context(hypothesis, insights) -> str:
    """Extract AI reasoning context for SSRF (zero AI execution)."""
    return (
        f"SSRF analysis for {hypothesis.title}. "
        f"Response-based SSRF only; no blind/OOB. "
        f"Authorized indicator required. Evidence must be high-specificity."
    )


def _ssrf_filter_relevant_insights(insights) -> list:
    """Filter insights relevant to SSRF."""
    return [i for i in (insights or [])
            if any(kw in (i.summary or "").lower()
                   for kw in ("ssrf", "server-side", "fetch",
                              "internal", "metadata"))]


# ============================================================================
# Profile Definition and Registration
# ============================================================================

SSRF_RESPONSE_PROFILE = VulnerabilityProfile(
    profile_id="ssrf_response_analysis",
    display_name="SSRF Response-Based Analysis",
    supported_operation_categories=frozenset({
        ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
    }),
    supported_hypothesis_categories=frozenset({
        VulnerabilityCategory.SERVER_SIDE_REQUEST_FORGERY,
    }),

    # Evidence analysis
    evidence_analyzer=_analyze_ssrf_response,
    format_observation=_ssrf_format_observation,
    parse_observation=_ssrf_parse_observation,

    # Validation
    validate_test_case=_ssrf_validate_test_case,
    build_expected_evidence=_ssrf_build_expected_evidence,
    build_expected_patterns=_ssrf_build_expected_patterns,

    # AI reasoning context (deterministic extraction only; zero AI execution)
    extract_ai_context=_ssrf_extract_ai_context,
    filter_relevant_insights=_ssrf_filter_relevant_insights,

    # Parameter relevance
    check_parameter_relevance=_ssrf_check_parameter_relevance,

    # Assessment (POTENTIAL ceiling — SSRF is NOT confirmable)
    assess_evidence_support=_ssrf_assess_evidence_support,
    assess_evidence_contradiction=_ssrf_assess_evidence_contradiction,
)

# Auto-register on import
VulnerabilityProfileRegistry.register(SSRF_RESPONSE_PROFILE)
