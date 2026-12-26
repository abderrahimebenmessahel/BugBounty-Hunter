"""Phase 25.3: CORS Misconfiguration Analysis Profile.

Deterministic CORS assessment using collected response headers (ACAO, ACAC).
Uses AuthorizedTestInput for Origin authorization. POTENTIAL ceiling.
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

__all__ = ["CORS_MISCONFIGURATION_PROFILE"]


def _analyze_cors_response(body: str, test_value: str,
                           response_headers: Optional[Dict[str, str]] = None,
                           sent_origin: Optional[str] = None) -> Dict[str, Any]:
    """Deterministic CORS analysis from response headers + sent Origin.

    Returns classification per the Phase 25.0 corrected evidence model."""
    result = {
        "cors_analyzed": True,
        "acao_value": "",
        "acac_value": "",
        "sent_origin": sent_origin or "",
        "classification": "no_cors_policy",
        "cors_misconfiguration_detected": False,
        "evidence_detail": "",
    }
    if response_headers is None:
        response_headers = {}
    acao = response_headers.get("Access-Control-Allow-Origin",
                                response_headers.get("access-control-allow-origin", ""))
    acac = response_headers.get("Access-Control-Allow-Credentials",
                                response_headers.get("access-control-allow-credentials", ""))
    result["acao_value"] = acao
    result["acac_value"] = acac
    origin = sent_origin or test_value

    if not acao:
        result["classification"] = "no_cors_policy"
        result["evidence_detail"] = "no ACAO header present"
        return result

    acac_true = acac.lower() == "true"

    if acao == "*":
        if acac_true:
            result["classification"] = "wildcard_with_credentials"
            result["cors_misconfiguration_detected"] = True
            result["evidence_detail"] = (
                "ACAO:* + ACAC:true — spec-invalid combination; browsers "
                "reject credentialed cross-origin reads with wildcard ACAO, "
                "but this indicates a server-side CORS configuration error")
        else:
            result["classification"] = "wildcard_no_credentials"
            result["evidence_detail"] = (
                "ACAO:* without credentials — generally harmless for "
                "public resources but may expose sensitive data if "
                "authentication is not enforced at the application level")
        return result

    if acao == "null":
        if acac_true:
            result["classification"] = "null_origin_with_credentials"
            result["cors_misconfiguration_detected"] = True
            result["evidence_detail"] = (
                "ACAO:null + ACAC:true — dangerous: null origin accepted "
                "with credentials (exploitable from sandboxed iframes)")
        else:
            result["classification"] = "null_origin_no_credentials"
            result["evidence_detail"] = (
                "ACAO:null — potential misconfiguration depending on context")
        return result

    # ACAO is a specific origin — check if it matches the sent Origin
    if origin and acao.lower() == origin.lower():
        if acac_true:
            result["classification"] = "reflected_origin_with_credentials"
            result["cors_misconfiguration_detected"] = True
            result["evidence_detail"] = (
                "ACAO reflects sent Origin + ACAC:true — dangerous if the "
                "Origin is attacker-controllable")
        else:
            result["classification"] = "reflected_origin_no_credentials"
            result["evidence_detail"] = (
                "ACAO reflects sent Origin without credentials — potentially "
                "exploitable for non-credentialed cross-origin reads")
        return result

    # ACAO is a specific origin that does NOT match the sent Origin
    result["classification"] = "properly_restricted"
    result["evidence_detail"] = (
        f"ACAO:{acao} does not match sent Origin:{origin} — CORS properly enforced")
    return result


def _cors_format_observation(observation: Dict[str, Any]) -> str:
    return (f"CORS: classification={observation.get('classification', 'unknown')}; "
            f"acao={observation.get('acao_value', '')!r}; "
            f"acac={observation.get('acac_value', '')!r}; "
            f"misconfiguration={observation.get('cors_misconfiguration_detected', False)}")


def _cors_parse_observation(evidence_str: str) -> Optional[Dict[str, Any]]:
    m = re.search(r"classification=(\S+)", evidence_str)
    acao = re.search(r"acao='([^']*)'", evidence_str)
    acac = re.search(r"acac='([^']*)'", evidence_str)
    detected = "misconfiguration=True" in evidence_str
    return {
        "classification": m.group(1) if m else "unknown",
        "acao_value": acao.group(1) if acao else "",
        "acac_value": acac.group(1) if acac else "",
        "cors_misconfiguration_detected": detected,
    }


def _cors_assess_evidence_support(insight, hypothesis) -> bool:
    if hypothesis.category.value != "cors_misconfiguration":
        return False
    metadata = insight.extracted_metadata or {}
    classification = metadata.get("classification", "")
    # Only dangerous classifications support the hypothesis
    return classification in (
        "reflected_origin_with_credentials",
        "null_origin_with_credentials",
        "wildcard_with_credentials",
    )


def _cors_assess_evidence_contradiction(insight, hypothesis) -> bool:
    if hypothesis.category.value != "cors_misconfiguration":
        return False
    metadata = insight.extracted_metadata or {}
    classification = metadata.get("classification", "")
    # Properly restricted or no CORS policy contradicts misconfiguration
    return classification in ("no_cors_policy", "properly_restricted")


def _cors_validate_test_case(test_case, hypothesis):
    from agent.security_test_case import TestCaseValidationStatus
    params = test_case.test_parameters
    if params.get("test_profile") != "cors_analysis":
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    if hypothesis.category.value != "cors_misconfiguration":
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    cors_origin = params.get("cors_origin")
    if not cors_origin or not isinstance(cors_origin, str):
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    auth_input_id = params.get("authorized_test_input_id")
    if not auth_input_id or not isinstance(auth_input_id, str):
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    if len(auth_input_id) != 32 or not all(
            c in "0123456789abcdef" for c in auth_input_id):
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    return TestCaseValidationStatus.VALID


def _cors_check_parameter_relevance(parameter_name, category_value):
    if category_value != "cors_misconfiguration":
        return False
    return parameter_name.lower() in ("origin", "cors", "acao", "cross_origin")


def _cors_build_expected_evidence(hypothesis, strategy=None):
    return ["cors_analyzed", "acao_present", "cors_classification"]


def _cors_build_expected_patterns(hypothesis, strategy=None):
    return ["cors_misconfiguration", "access-control-allow-origin",
            "access-control-allow-credentials"]


def _cors_extract_ai_context(hypothesis, insights):
    return (f"CORS analysis for {hypothesis.title}. "
            f"Controlled Origin required. Deterministic assessment. "
            f"POTENTIAL ceiling.")


def _cors_filter_relevant_insights(insights):
    return [i for i in (insights or [])
            if any(kw in (i.summary or "").lower()
                   for kw in ("cors", "origin", "acao", "cross-origin",
                              "access-control"))]


CORS_MISCONFIGURATION_PROFILE = VulnerabilityProfile(
    profile_id="cors_analysis",
    display_name="CORS Misconfiguration Analysis",
    supported_operation_categories=frozenset({
        ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
    }),
    supported_hypothesis_categories=frozenset({
        VulnerabilityCategory.CORS_MISCONFIGURATION,
    }),
    evidence_analyzer=_analyze_cors_response,
    format_observation=_cors_format_observation,
    parse_observation=_cors_parse_observation,
    validate_test_case=_cors_validate_test_case,
    build_expected_evidence=_cors_build_expected_evidence,
    build_expected_patterns=_cors_build_expected_patterns,
    extract_ai_context=_cors_extract_ai_context,
    filter_relevant_insights=_cors_filter_relevant_insights,
    check_parameter_relevance=_cors_check_parameter_relevance,
    assess_evidence_support=_cors_assess_evidence_support,
    assess_evidence_contradiction=_cors_assess_evidence_contradiction,
)

VulnerabilityProfileRegistry.register(CORS_MISCONFIGURATION_PROFILE)
