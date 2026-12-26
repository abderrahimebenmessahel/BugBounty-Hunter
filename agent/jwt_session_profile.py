"""Phase 26.2: JWT / Session Structural Analysis Profile.

Deterministic offline structural analysis of already-observed JWT-like
strings in bounded response-body evidence. STRUCTURAL ANALYSIS ONLY.

CRITICAL BOUNDARIES:
OBSERVED TOKEN ≠ CREDENTIAL CAPABILITY ≠ AUTHORIZED TEST INPUT ≠ EXECUTION AUTHORIZATION

STRICTLY PROHIBITED (structurally impossible — no network, no mutation, no replay):
- token modification, re-signing, brute force, replay, substitution
- algorithm-confusion execution, signature bypass execution
- credential validation, session takeover
- any new network request

POTENTIAL ceiling. NOT confirmable. Zero network. Zero AI.
"""

from __future__ import annotations

import base64
import json
import re
import time
from typing import Any, Dict, FrozenSet, List, Optional

from agent.controlled_execution import ControlledOperationCategory
from agent.vulnerability_hypothesis import VulnerabilityCategory
from agent.vulnerability_profile import (
    VulnerabilityProfile,
    VulnerabilityProfileRegistry,
)

__all__ = ["JWT_SESSION_ANALYSIS_PROFILE"]

# Bounded parsing limits
_MAX_TOKEN_LENGTH = 4096
_MAX_CLAIMS = 50
_MAX_DEPTH = 4
_MAX_PAYLOAD_FIELDS = 50
_JWT_SHAPE_RE = re.compile(r"eyJ[A-Za-z0-9+/=_-]+\.eyJ[A-Za-z0-9+/=_-]+\.[A-Za-z0-9+/=_-]*")

# Suspicious algorithms
_SUSPICIOUS_ALGS = {"none", "HS256-with-public-key", "RS256-with-HS256-secret"}

# Sensitive payload claim names (structural, not value-based)
_SENSITIVE_CLAIMS = frozenset({
    "password", "password_hash", "secret", "api_key", "admin",
    "is_admin", "role", "permission", "internal_id", "ssn",
    "credit_card", "bank_account", "private_key",
})

# Common JWT header/payload claim names for structural analysis
_KNOWN_HEADER_FIELDS = frozenset({"alg", "typ", "kid", "jku", "x5u"})
_KNOWN_PAYLOAD_FIELDS = frozenset({
    "iss", "sub", "aud", "exp", "nbf", "iat", "jti", "scope",
    "role", "permissions", "admin", "email", "user_id",
})


def _decode_jwt_segment(segment: str) -> Optional[Dict]:
    """Bounded Base64url decode + JSON parse of a JWT segment."""
    if not segment or len(segment) > _MAX_TOKEN_LENGTH // 2:
        return None
    try:
        # Add padding if needed
        padded = segment + "=" * (4 - len(segment) % 4)
        decoded = base64.urlsafe_b64decode(padded)
        if len(decoded) > _MAX_TOKEN_LENGTH:
            return None
        result = json.loads(decoded)
        if not isinstance(result, dict):
            return None
        if len(result) > _MAX_CLAIMS:
            return None
        return result
    except Exception:
        return None


def _analyze_jwt_structure(body: str, test_value: str = "") -> Dict[str, Any]:
    """Deterministic JWT structural analysis of bounded response body.

    Args:
        body: Bounded response-body preview (2048 bytes from GET adapter).
        test_value: Bound test value from the parameter binding. NOT used by
            this analyzer (structural observation only; the token is never
            modified, replayed, or validated). Accepted to satisfy the
            EvidenceAnalyzer contract evidence_analyzer(body, test_value).

    Returns structural findings. POTENTIAL ceiling. No exploitation."""
    del test_value
    result: Dict[str, Any] = {
        "jwt_found": False,
        "jwt_count": 0,
        "alg_none_detected": False,
        "suspicious_algorithm": False,
        "algorithm": "",
        "missing_expiration": False,
        "expired_token": False,
        "sensitive_payload_claims": [],
        "structural_findings": [],
        "bounded_analysis": True,
    }
    if not body or not body.strip():
        return result

    # Find JWT-shaped strings in the bounded body
    body_window = body[:_MAX_TOKEN_LENGTH * 2]
    jwt_matches = _JWT_SHAPE_RE.finditer(body_window)
    tokens_found = 0

    for match in jwt_matches:
        if tokens_found >= 5:  # bounded: analyze at most 5 JWTs
            break
        token = match.group(0)
        if len(token) > _MAX_TOKEN_LENGTH:
            continue
        tokens_found += 1
        result["jwt_found"] = True

        # Split into segments
        parts = token.split(".")
        if len(parts) < 2:
            continue

        # Decode header
        header = _decode_jwt_segment(parts[0])
        if header is None:
            continue

        alg = header.get("alg", "")
        result["algorithm"] = alg

        # Check for alg:none
        if alg.lower() == "none":
            result["alg_none_detected"] = True
            result["structural_findings"].append("alg:none detected")

        # Check for suspicious algorithm
        if alg in _SUSPICIOUS_ALGS:
            result["suspicious_algorithm"] = True

        # Decode payload
        payload = _decode_jwt_segment(parts[1]) if len(parts) > 1 else None
        if payload is None:
            continue

        # Check for missing expiration
        if "exp" not in payload:
            result["missing_expiration"] = True
            result["structural_findings"].append("missing exp claim")

        # Check for expired token
        exp = payload.get("exp")
        if isinstance(exp, (int, float)):
            try:
                if exp < time.time():
                    result["expired_token"] = True
                    result["structural_findings"].append("token is expired")
            except (OSError, ValueError):
                pass

        # Check for sensitive payload claims
        for claim_name in payload:
            if claim_name.lower() in _SENSITIVE_CLAIMS:
                result["sensitive_payload_claims"].append(claim_name)

    result["jwt_count"] = tokens_found
    return result


def _jwt_format_observation(observation: Dict[str, Any]) -> str:
    if observation.get("jwt_found"):
        findings = "; ".join(observation.get("structural_findings", []))
        return (f"JWT: jwt_found=true; count={observation['jwt_count']}; "
                f"alg={observation.get('algorithm', '')!r}; "
                f"alg_none={observation.get('alg_none_detected', False)}; "
                f"missing_exp={observation.get('missing_expiration', False)}; "
                f"expired={observation.get('expired_token', False)}; "
                f"sensitive_claims={observation.get('sensitive_payload_claims', [])}; "
                f"findings=[{findings}]; "
                f"structural_analysis_only=true (no exploitation)")
    return ("JWT: jwt_found=false; no JWT-shaped strings in bounded body preview")


def _jwt_parse_observation(evidence_str: str) -> Optional[Dict[str, Any]]:
    """Reconstruct the structural observation from its formatted evidence.

    Preserves every flag that _jwt_assess_evidence_support needs. An
    alg:none token with no expiry claims and no sensitive claims must still
    parse as supportive."""
    if "jwt_found=true" not in evidence_str:
        return {"jwt_found": False}
    return {
        "jwt_found": True,
        "jwt_count": _jwt_int_field(evidence_str, "count"),
        "alg_none_detected": "alg_none=True" in evidence_str,
        "suspicious_algorithm": False,  # not serialized; not support-gating
        "algorithm": _jwt_quoted_field(evidence_str, "alg"),
        "missing_expiration": "missing_exp=True" in evidence_str,
        "expired_token": "expired=True" in evidence_str,
        "sensitive_payload_claims": _jwt_list_field(evidence_str, "sensitive_claims"),
        "structural_analysis_only": True,
        "bounded_analysis": True,
    }


def _jwt_int_field(evidence_str: str, name: str) -> int:
    m = re.search(rf"{name}=(\d+)", evidence_str)
    return int(m.group(1)) if m else 0


def _jwt_quoted_field(evidence_str: str, name: str) -> str:
    m = re.search(rf"{name}='([^']*)'", evidence_str)
    return m.group(1) if m else ""


def _jwt_list_field(evidence_str: str, name: str) -> List[str]:
    m = re.search(rf"{name}=\[([^\]]*)\]", evidence_str)
    if not m or not m.group(1).strip():
        return []
    return [item.strip().strip("'\"") for item in m.group(1).split(",")]


def _jwt_assess_evidence_support(insight, hypothesis) -> bool:
    if hypothesis.category != VulnerabilityCategory.JWT_SESSION_WEAKNESS:
        return False
    metadata = insight.extracted_metadata or {}
    if not metadata.get("jwt_found"):
        return False
    # Support if: alg:none, expired token, or sensitive claims present
    if metadata.get("alg_none_detected"):
        return True
    if metadata.get("expired_token"):
        return True
    if metadata.get("sensitive_payload_claims"):
        return True
    if metadata.get("missing_expiration"):
        return True
    return False


def _jwt_assess_evidence_contradiction(insight, hypothesis) -> bool:
    if hypothesis.category != VulnerabilityCategory.JWT_SESSION_WEAKNESS:
        return False
    metadata = insight.extracted_metadata or {}
    return not metadata.get("jwt_found", False)


def _jwt_validate_test_case(test_case, hypothesis):
    from agent.security_test_case import TestCaseValidationStatus
    params = test_case.test_parameters
    if params.get("test_profile") != "jwt_session_analysis":
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    if hypothesis.category != VulnerabilityCategory.JWT_SESSION_WEAKNESS:
        return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
    return TestCaseValidationStatus.VALID


def _jwt_check_parameter_relevance(parameter_name, category_value):
    return category_value == "jwt_session_weakness"


def _jwt_build_expected_evidence(hypothesis, strategy=None):
    return ["jwt_found", "jwt_structural_analysis", "jwt_structure"]


def _jwt_build_expected_patterns(hypothesis, strategy=None):
    return ["jwt", "session", "token", "alg", "exp"]


def _jwt_extract_ai_context(hypothesis, insights):
    return (f"JWT structural analysis for {hypothesis.title}. "
            f"STRUCTURAL ONLY — no exploitation, no replay, no token mutation. "
            f"POTENTIAL ceiling.")


def _jwt_filter_relevant_insights(insights):
    return [i for i in (insights or [])
            if any(kw in (i.summary or "").lower()
                   for kw in ("jwt", "token", "session", "auth",
                              "alg", "expiration"))]


# Category binding: JWT_SESSION_WEAKNESS is a dedicated Phase 26 enum
# member (additive). It is NOT in any CONFIRMABLE_CATEGORIES set, so
# ConfirmationTrustPolicy.is_confirmable("jwt_session_weakness") returns
# False (fail-closed) and this profile's findings are structurally capped at
# POTENTIAL — an alg:none observation can never CONFIRM, even with trusted
# HTTP_GET_EVIDENCE_CHECK provenance. Category isolation: evidence for this
# category never drives verdicts for other categories (every hook checks the
# hypothesis category).

JWT_SESSION_ANALYSIS_PROFILE = VulnerabilityProfile(
    profile_id="jwt_session_analysis",
    display_name="JWT / Session Structural Analysis",
    supported_operation_categories=frozenset({
        ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
    }),
    supported_hypothesis_categories=frozenset({
        VulnerabilityCategory.JWT_SESSION_WEAKNESS,
    }),
    evidence_analyzer=_analyze_jwt_structure,
    format_observation=_jwt_format_observation,
    parse_observation=_jwt_parse_observation,
    validate_test_case=_jwt_validate_test_case,
    build_expected_evidence=_jwt_build_expected_evidence,
    build_expected_patterns=_jwt_build_expected_patterns,
    extract_ai_context=_jwt_extract_ai_context,
    filter_relevant_insights=_jwt_filter_relevant_insights,
    check_parameter_relevance=_jwt_check_parameter_relevance,
    assess_evidence_support=_jwt_assess_evidence_support,
    assess_evidence_contradiction=_jwt_assess_evidence_contradiction,
)

VulnerabilityProfileRegistry.register(JWT_SESSION_ANALYSIS_PROFILE)
