"""Phase 25.2: Path Traversal Response-Based Analysis Profile.

Registers a Path Traversal VulnerabilityProfile. Same GET-only execution
model as SSRF. Uses AuthorizedTestInput for payload authorization.

CRITICAL: MUTATION DISCOVERY ≠ EXECUTION. DISCOVERED PAYLOAD ≠ TEST AUTH.
POTENTIAL ceiling. Reflection rejected as evidence.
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

__all__ = ["PATH_TRAVERSAL_PROFILE"]

# High-specificity file-content markers (multi-token, correlated)
_TRAVERSAL_EVIDENCE_PATTERNS: List[Dict[str, Any]] = [
    # Linux /etc/passwd (line-format match, not just keyword)
    {"label": "etc_passwd",
     "tokens": ["root:x:0:0:", "bin:x:1:1:", "daemon:x:2:2:"],
     "min_match": 2},
    # Linux /etc/shadow (line-format match)
    {"label": "etc_shadow",
     "tokens": ["root:$", "bin:$", "daemon:$"],
     "min_match": 2},
    # Windows win.ini (section headers)
    {"label": "win_ini",
     "tokens": ["[fonts]", "[extensions]", "[mci extensions]"],
     "min_match": 2},
    # Windows boot.ini
    {"label": "boot_ini",
     "tokens": ["[boot loader]", "timeout=", "default=multi(0)"],
     "min_match": 2},
    # Kubernetes service account token (JWT-like structure)
    {"label": "k8s_service_account",
     "tokens": ["eyJhbGciOi", "eyJkaX", "kubernetes"],
     "min_match": 2},
]

# Traversal payload indicators (for reflection detection)
_TRAVERSAL_REFLECTION_MARKERS = [
    "../", "..\\", "%2e%2e", "etc/passwd", "win.ini", "boot.ini",
]


def _analyze_traversal_response(body: str, test_value: str) -> Dict[str, Any]:
    """Deterministic traversal response-body analysis."""
    result = {
        "traversal_detected": False,
        "matched_pattern": "",
        "matched_tokens": [],
        "is_reflection": False,
    }
    if not body or not body.strip():
        return result

    # 1. Check for high-specificity file-content patterns
    for pattern in _TRAVERSAL_EVIDENCE_PATTERNS:
        tokens = pattern["tokens"]
        matched = [t for t in tokens if t in body]
        if len(matched) >= pattern["min_match"]:
            result["traversal_detected"] = True
            result["matched_pattern"] = pattern["label"]
            result["matched_tokens"] = matched
            return result

    # 2. Check for reflection (payload echoed back but no file content)
    payload_lower = test_value.lower()
    body_lower = body.lower()
    if any(m.lower() in body_lower for m in _TRAVERSAL_REFLECTION_MARKERS):
        result["is_reflection"] = True

    return result


def _pt_format_observation(observation: Dict[str, Any]) -> str:
    if observation.get("traversal_detected"):
        return (f"TRAVERSAL: traversal_detected=true; "
                f"pattern={observation['matched_pattern']}; "
                f"tokens={observation['matched_tokens']}")
    if observation.get("is_reflection"):
        return ("TRAVERSAL: traversal_detected=false; is_reflection=true "
                "(payload reflected, no file-content evidence)")
    return ("TRAVERSAL: traversal_detected=false; no evidence of "
            "unauthorized file access")


def _pt_parse_observation(evidence_str: str) -> Optional[Dict[str, Any]]:
    if "traversal_detected=true" in evidence_str:
        m = re.search(r"pattern=(\S+)", evidence_str)
        return {"traversal_detected": True,
                "matched_pattern": m.group(1) if m else ""}
    if "is_reflection=true" in evidence_str:
        return {"traversal_detected": False, "is_reflection": True}
    return {"traversal_detected": False}


def _pt_assess_evidence_support(insight, hypothesis) -> bool:
    if hypothesis.category.value != "path_traversal":
        return False
    metadata = insight.extracted_metadata or {}
    if not metadata.get("traversal_detected"):
        return False
    matched = metadata.get("matched_tokens", [])
    return len(matched) >= 2  # multi-token correlation required


def _pt_assess_evidence_contradiction(insight, hypothesis) -> bool:
    if hypothesis.category.value != "path_traversal":
        return False
    metadata = insight.extracted_metadata or {}
    if metadata.get("is_reflection"):
        return True  # reflection contradicts traversal
    if not metadata.get("traversal_detected"):
        return True
    return False


def _pt_validate_test_case(test_case, hypothesis):
    from agent.security_test_case import TestCaseValidationStatus
    params = test_case.test_parameters
    if params.get("test_profile") != "path_traversal_analysis":
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    if hypothesis.category.value != "path_traversal":
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    parameter_binding = params.get("parameter_binding")
    if not parameter_binding:
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    test_value = parameter_binding.get("test_value", "")
    if not test_value:
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    auth_input_id = params.get("authorized_test_input_id")
    if not auth_input_id or not isinstance(auth_input_id, str):
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    if len(auth_input_id) != 32 or not all(
            c in "0123456789abcdef" for c in auth_input_id):
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    return TestCaseValidationStatus.VALID


def _pt_check_parameter_relevance(parameter_name, category_value):
    if category_value != "path_traversal":
        return False
    pt_names = {
        "file", "path", "page", "doc", "resource", "include",
        "template", "view", "read", "load", "dir", "folder",
        "download", "serve", "content", "layout", "partial",
    }
    pname = parameter_name.lower()
    return pname in pt_names or any(s in pname for s in ("file", "path", "page", "doc", "include", "template"))


def _pt_build_expected_evidence(hypothesis, strategy=None):
    return ["traversal_detected", "file_content_evidence", "unauthorized_file_access"]


def _pt_build_expected_patterns(hypothesis, strategy=None):
    return ["path_traversal", "traversal", "file_access"]


def _pt_extract_ai_context(hypothesis, insights):
    return (f"Path traversal analysis for {hypothesis.title}. "
            f"Response-based only. Authorized payload required. "
            f"Evidence must be high-specificity file-content markers.")


def _pt_filter_relevant_insights(insights):
    return [i for i in (insights or [])
            if any(kw in (i.summary or "").lower()
                   for kw in ("traversal", "file", "path", "passwd",
                              "win.ini", "unauthorized access"))]


PATH_TRAVERSAL_PROFILE = VulnerabilityProfile(
    profile_id="path_traversal_analysis",
    display_name="Path Traversal Response-Based Analysis",
    supported_operation_categories=frozenset({
        ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
    }),
    supported_hypothesis_categories=frozenset({
        VulnerabilityCategory.PATH_TRAVERSAL,
    }),
    evidence_analyzer=_analyze_traversal_response,
    format_observation=_pt_format_observation,
    parse_observation=_pt_parse_observation,
    validate_test_case=_pt_validate_test_case,
    build_expected_evidence=_pt_build_expected_evidence,
    build_expected_patterns=_pt_build_expected_patterns,
    extract_ai_context=_pt_extract_ai_context,
    filter_relevant_insights=_pt_filter_relevant_insights,
    check_parameter_relevance=_pt_check_parameter_relevance,
    assess_evidence_support=_pt_assess_evidence_support,
    assess_evidence_contradiction=_pt_assess_evidence_contradiction,
)

VulnerabilityProfileRegistry.register(PATH_TRAVERSAL_PROFILE)
