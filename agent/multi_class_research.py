"""Multi-class research metadata and secret-free family evidence.

This module is an integration layer, not a second testing engine.  It maps the
existing authorized-operation contracts and deterministic analyzers into one
family vocabulary, decides when an analyzer has enough input to run honestly,
and persists only bounded normalized facts with provenance.

An authorized response, an analyzer indicator, and a verified vulnerability are
three different states.  Nothing in this module promotes one into another.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

RESEARCH_PROTOCOL = "multi-class-v1"
FAMILY_EVIDENCE_SCHEMA = "bbh-multi-class-evidence-v1"
FAMILY_COVERAGE_SCHEMA = "bbh-multi-class-coverage-v1"

# Runtime family ownership.  A capability observation is not automatically a
# vulnerability demonstration; these labels say which research question the
# operation informs.
CAPABILITY_FAMILIES: Mapping[str, Tuple[str, ...]] = {
    "controlled_principal_object_observation": ("access_control",),
    "controlled_principal_differential_observation": ("access_control",),
    "controlled_mutation_field_observation": ("mass_assignment",),
    "controlled_duplicate_parameter_observation": ("parameter_pollution",),
    "controlled_evidence_parameter_observation": ("parameter_pollution",),
    "controlled_duplicate_binding_differential": ("parameter_pollution",),
    "controlled_workflow_state_observation": ("business_logic",),
    "controlled_state_transition_observation": ("business_logic",),
    "controlled_callback_input_observation": ("ssrf",),
    "controlled_reflection_context_observation": ("xss_reflection",),
    "controlled_server_side_fetch_observation": ("ssrf",),
    "controlled_graphql_mutation_observation": ("graphql_mutation",),
    "controlled_graphql_schema_acquisition": ("graphql_schema",),
    "controlled_bounded_race_observation": ("race_condition",),
    "controlled_openapi_schema_observation": ("api_schema",),
    "controlled_authenticated_endpoint_observation": ("access_control",),
}

BEHAVIOR_FAMILIES: Mapping[str, str] = {
    "open_redirect": "open_redirect",
    "csrf_binding": "csrf",
    "authorization_binding": "access_control",
    "error_disclosure": "information_disclosure",
    "reflection": "xss_reflection",
    "parameter_binding": "parameter_pollution",
}

# Analyzer-only families have no independent active capability in the current
# scheduler.  They run only over evidence an existing authorized operation has
# already acquired, and only when their own required inputs are present.
#: Reflection contexts that can actually execute or break out.  A marker echoed
#: anywhere else -- a JSON body, a comment, plain text with no markup -- cannot
#: be an XSS indicator, and promoting it is a measured false positive.
_XSS_SINK_CONTEXTS = frozenset({"html_text", "html_attribute",
                                "script_context"})

ANALYZER_FAMILIES = (
    "sql_injection",
    "jwt_session",
    "excessive_data_exposure",
    "cors_misconfiguration",
    "path_traversal",
    "security_misconfiguration",
)

FAMILY_IMPLEMENTATIONS: Mapping[str, Mapping[str, Any]] = {
    "xss_reflection": {
        "implementation": "agent/xss_reflection_analyzer.py",
        "tests": "tests/test_v12_phase12_step1.py; tests/test_multi_class_end_to_end.py",
        "status": "indicator_only",
        "limit": "static reflection context; no JavaScript execution or XSS verdict",
    },
    "sql_injection": {
        "implementation": "agent/sqli_error_based_profile.py",
        "tests": "tests/test_v9b_sqli_error_based_profile.py",
        "status": "indicator_only",
        "limit": "error-signature observation without a baseline is not SQLi proof",
    },
    "access_control": {
        "implementation": "agent/principal_differential.py",
        "tests": "tests/test_independent_reproduction.py",
        "status": "functional_observation",
        "limit": "only principal_differential_v1 has real independent reproduction",
    },
    "parameter_pollution": {
        "implementation": "agent/response_observation.py",
        "tests": "tests/test_authorized_duplicate_parameter_experiment.py",
        "status": "functional_observation",
        "limit": "binding observations are not automatically security findings",
    },
    "ssrf": {
        "implementation": "agent/ssrf_profile.py",
        "tests": "tests/test_phase25_1_ssrf.py",
        "status": "indicator_only",
        "limit": "response heuristics do not prove a server-side fetch or SSRF",
    },
    "cors_misconfiguration": {
        "implementation": "agent/cors_profile.py",
        "tests": "tests/test_phase25_2_3_traversal_cors.py",
        "status": "indicator_only",
        "limit": "requires the actual sent Origin and retained ACAO/ACAC headers",
    },
    "path_traversal": {
        "implementation": "agent/path_traversal_profile.py",
        "tests": "tests/test_phase25_2_3_traversal_cors.py",
        "status": "indicator_only",
        "limit": "requires an authorized traversal input; passive file-like text is insufficient",
    },
    "jwt_session": {
        "implementation": "agent/jwt_session_profile.py",
        "tests": "tests/test_phase26_profiles.py",
        "status": "indicator_only",
        "limit": "structural token facts only; no token replay or validation",
    },
    "excessive_data_exposure": {
        "implementation": "agent/excessive_data_exposure_profile.py",
        "tests": "tests/test_phase26_profiles.py",
        "status": "indicator_only",
        "limit": "field/value-shape correlation does not establish unauthorized exposure",
    },
    "open_redirect": {
        "implementation": "agent/behavioral_follow_up.py",
        "tests": "tests/test_behavioral_follow_up.py",
        "status": "functional_observation",
        "limit": "redirect target deltas do not alone prove attacker-controlled redirect",
    },
    "csrf": {
        "implementation": "agent/behavioral_input_discovery.py",
        "tests": "tests/test_behavioral_input_discovery.py",
        "status": "indicator_only",
        "limit": "no state-changing form submission or token validation",
    },
    "business_logic": {
        "implementation": "agent/authorized_operation_capabilities.py",
        "tests": "tests/test_autonomous_campaign.py",
        "status": "functional_observation",
        "limit": "single workflow reads do not prove a state invariant violation",
    },
    "mass_assignment": {
        "implementation": "agent/mass_assignment_engine.py",
        "tests": "tests/test_phase30_highvalue.py; tests/test_phase30_e2e.py",
        "status": "design_only",
        "limit": "the mutation adapter is not reachable through the production GET-only driver",
    },
    "race_condition": {
        "implementation": "agent/race_condition_engine.py",
        "tests": "tests/test_phase30_highvalue.py; tests/test_phase30_e2e.py",
        "status": "design_only",
        "limit": "simulation and budget contract only; no live synchronized burst",
    },
    "graphql_mutation": {
        "implementation": "agent/graphql_mutation_engine.py",
        "tests": "tests/test_phase30_highvalue.py; tests/test_phase30_e2e.py",
        "status": "design_only",
        "limit": "no production mutation executor",
    },
    "graphql_schema": {
        "implementation": "agent/graphql_introspection.py",
        "tests": "tests/test_phase23_graphql.py; tests/test_graphql_schema_capability_extension.py",
        "status": "standalone_transport",
        "limit": "POST introspection is not wired into the autonomous GET-only scheduler",
    },
    "api_schema": {
        "implementation": "agent/controlled_evidence.py",
        "tests": "tests/test_integrated_authentication.py",
        "status": "functional_observation",
        "limit": "schema acquisition is evidence, not an information-disclosure verdict",
    },
    "idor_bola": {
        "implementation": "agent/principal_differential.py",
        "tests": "tests/test_principal_differential.py; tests/test_independent_reproduction.py",
        "status": "functional_observation",
        "limit": "a normalized principal difference is not automatically IDOR/BOLA proof",
    },
    "bopla": {
        "implementation": "agent/mass_assignment_engine.py",
        "tests": "tests/test_phase30_highvalue.py",
        "status": "enum_only",
        "limit": "the enum exists but no distinct BOPLA producer or write test exists",
    },
    "privilege_escalation": {
        "implementation": "agent/privilege_differential_engine.py",
        "tests": "tests/test_phase30_highvalue.py",
        "status": "offline_candidate",
        "limit": "classifies operator-supplied outcomes; it does not acquire principals or execute a differential",
    },
    "blind_ssrf": {
        "implementation": "agent/blind_ssrf_engine.py",
        "tests": "tests/test_phase30_highvalue.py",
        "status": "simulation_only",
        "limit": "SIMULATED_OFFLINE callbacks only; no DNS/OAST listener or live callback evidence",
    },
    "authentication_bypass": {
        "implementation": "agent/auth_differential.py",
        "tests": "tests/test_phase18_1a_auth_differential.py",
        "status": "indicator_only",
        "limit": "no dedicated login, session substitution, MFA, password-reset or auth-bypass executor",
    },
    "information_disclosure": {
        "implementation": "agent/vulnerability_assessment.py",
        "tests": "tests/test_v62_vulnerability_assessment.py",
        "status": "indicator_only",
        "limit": "narrow response facts only; no broad sensitive-data verdict",
    },
    "security_misconfiguration": {
        "implementation": "agent/response_observation.py",
        "tests": "tests/test_v62_vulnerability_assessment.py; tests/test_evidence_follow_up_derivation.py",
        "status": "indicator_only",
        "limit": "selected header-presence facts only; no general configuration scanner",
    },
}

# Analyzer outputs that are safe to retain.  Snippets, matched text, tokens,
# raw header values, URLs supplied as credentials, and response bodies are
# deliberately absent.
_SAFE_FACTS: Mapping[str, Tuple[str, ...]] = {
    "xss_reflection": ("reflected", "context", "encoding", "confidence",
                       "sink_context"),
    "sql_injection": (
        "indicator_detected", "indicator_family", "matched_signature_category",
        "confidence", "baseline_comparison_result"),
    "ssrf": (
        "ssrf_detected", "matched_pattern", "is_reflection", "reflection_only",
        "server_fetch_indicated", "fetched_host_in_response",
        "fetched_resource_markers", "response_content_type"),
    "cors_misconfiguration": (
        "cors_analyzed", "classification", "cors_misconfiguration_detected",
        "acao_present", "acac_true", "origin_comparison"),
    "path_traversal": (
        "traversal_detected", "matched_pattern", "matched_token_count",
        "is_reflection"),
    "jwt_session": (
        "jwt_found", "jwt_count", "alg_none_detected", "suspicious_algorithm",
        "algorithm", "missing_expiration", "expired_token",
        "sensitive_payload_claims", "structural_findings", "bounded_analysis"),
    "excessive_data_exposure": (
        "exposure_detected", "matched_patterns", "bounded_preview",
        "analysis_scope"),
    "open_redirect": (
        "redirect_observed", "redirect_target_changed", "comparison_verdict"),
    "csrf": ("csrf_form_observed", "comparison_verdict"),
    "information_disclosure": ("comparison_verdict", "structural_markers"),
    "security_misconfiguration": ("security_headers_present",),
    "access_control": ("response_status", "comparison_verdict"),
    "parameter_pollution": ("response_status", "comparison_verdict"),
    "business_logic": ("response_status",),
    "mass_assignment": ("response_status",),
    "race_condition": ("response_status",),
    "graphql_mutation": ("response_status",),
    "graphql_schema": ("response_status",),
    "api_schema": (
        "response_status", "schema_document_observed", "documented_path_count",
        "documented_methods"),
}


def families_for_action(action: Mapping[str, Any]) -> Tuple[str, ...]:
    """Families this action can inform, in deterministic order."""
    families = list(CAPABILITY_FAMILIES.get(
        str(action.get("capability_id", "")), ()))
    behavior = BEHAVIOR_FAMILIES.get(str(action.get("behavior_class", "")))
    if behavior and behavior not in families:
        families.append(behavior)
    return tuple(families)


def applicability_for_action(action: Mapping[str, Any]) -> Dict[str, Any]:
    """Explain the action's applicability without granting execution rights."""
    families = families_for_action(action)
    if not families:
        return {"applicable": False,
                "reason": "no multi-class family mapping is registered"}
    if not bool(action.get("pinnable", True)):
        return {"applicable": True, "families": list(families),
                "mode": "offline_hypothesis",
                "reason": "no exact authorized target can be pinned from current evidence"}
    if action.get("inputs_needed"):
        return {"applicable": True, "families": list(families),
                "mode": "awaiting_input",
                "reason": "the declared operation requires operator-supplied input"}
    return {"applicable": True, "families": list(families),
            "mode": "authorized_observation",
            "reason": "a registered bounded observation can inform this family"}


def _result(family: str, status: str, facts: Optional[Mapping[str, Any]] = None,
            *, reason: str = "", analyzer: str = "") -> Dict[str, Any]:
    allowed = _SAFE_FACTS.get(family, ())
    safe = {key: facts.get(key) for key in allowed
            if isinstance(facts, Mapping) and key in facts}
    if isinstance(facts, Mapping) and "response_status" in facts:
        # A normalized status is safe for every family and is the fact that
        # distinguishes comparable application evidence from an HTTP error.
        safe["response_status"] = facts["response_status"]
    return {
        "family": family,
        "status": status,
        "indicator_observed": status == "indicator_observed",
        "vulnerability_demonstrated": False,
        "independently_verified": False,
        "analyzer": analyzer,
        "facts": safe,
        "reason": reason,
    }


def _unsupported(family: str, reason: str) -> Dict[str, Any]:
    return _result(family, "unsupported", reason=reason)


def analyze_family_evidence(*, action: Mapping[str, Any],
                            body: str,
                            response_headers: Optional[Mapping[str, str]] = None,
                            response_observation: Optional[Mapping[str, Any]] = None,
                            fetch_analysis: Optional[Mapping[str, Any]] = None,
                            differential_results: Sequence[Mapping[str, Any]] = (),
                            ) -> List[Dict[str, Any]]:
    """Run only applicable existing analyzers and project safe facts.

    ``body`` is an in-memory bounded preview supplied by the caller.  It is never
    included in the returned records.  Analyzer exceptions become inconclusive
    evidence; they are never converted into support for a hypothesis.
    """
    capability = str(action.get("capability_id", ""))
    inputs = dict(action.get("resolved_inputs") or {})
    behavior = str(action.get("behavior_class", ""))
    response = dict(response_observation or {})
    headers = {str(k): str(v) for k, v in dict(response_headers or {}).items()}
    results: List[Dict[str, Any]] = []
    status_value = None
    if response:
        for name in ("status_code", "response_status"):
            if name in response and response[name] is not None:
                status_value = response[name]
                break
    if status_value is not None:
        try:
            response_status = int(status_value)
        except (TypeError, ValueError):
            response_status = 0
        if response_status == 0 or response_status >= 400:
            return [_result(
                family, "inconclusive",
                {"response_status": response_status},
                reason=("a transport, rate-limit or HTTP error response is "
                        "not comparable application evidence"),
                analyzer="authorized_operation_observation")
                for family in families_for_action(action)]

    if capability == "controlled_reflection_context_observation":
        marker = str(inputs.get("marker_value", ""))
        if not marker or not body:
            results.append(_result(
                "xss_reflection", "inconclusive",
                reason="the reflection analyzer needs the exact marker and a retained bounded body"))
        else:
            try:
                from agent.xss_reflection_analyzer import analyze_reflection
                obs = analyze_reflection(body, marker)
                # A reflection is only an XSS *indicator* when it lands in a
                # context that can execute or break out: HTML text, an HTML
                # attribute, or a script block.  A marker echoed into a JSON
                # body (context "unknown", no markup) is a measured false
                # positive if it is promoted -- the analyzer cannot see a sink
                # there.  The reflection is still recorded; it is just not
                # reported as an indicator.
                sink_context = str(obs.context) in _XSS_SINK_CONTEXTS
                facts = {
                    "reflected": bool(obs.reflected), "context": obs.context,
                    "encoding": obs.encoding,
                    "confidence": float(obs.confidence),
                    "sink_context": bool(sink_context),
                }
                if obs.reflected and sink_context:
                    results.append(_result(
                        "xss_reflection", "indicator_observed", facts,
                        analyzer="analyze_reflection",
                        reason=("reflected in an executable HTML/JS sink "
                                "context; static evidence only, no XSS "
                                "demonstration")))
                elif obs.reflected:
                    results.append(_result(
                        "xss_reflection", "not_indicated", facts,
                        analyzer="analyze_reflection",
                        reason=("the marker was reflected but not in an "
                                "HTML/JS sink context (for example a JSON "
                                "body), so it is not an XSS indicator")))
                else:
                    results.append(_result(
                        "xss_reflection", "not_indicated", facts,
                        analyzer="analyze_reflection",
                        reason="the marker was not reflected in the retained body"))
            except Exception as exc:
                results.append(_result(
                    "xss_reflection", "inconclusive",
                    reason="reflection analyzer failed: %s" % type(exc).__name__))

    # SQL error signatures are useful on any authorized response, but without a
    # baseline and an authorized SQL-specific input they remain passive facts.
    if body:
        try:
            from agent.sqli_error_based_profile import analyze_sqli_error
            obs = analyze_sqli_error(body, str(inputs.get("marker_value", "")))
            facts = {
                "indicator_detected": bool(obs.indicator_detected),
                "indicator_family": obs.indicator_family,
                "matched_signature_category": obs.matched_signature_category,
                "confidence": float(obs.confidence),
                "baseline_comparison_result": obs.baseline_comparison_result,
            }
            results.append(_result(
                "sql_injection",
                "indicator_observed" if obs.indicator_detected else "not_indicated",
                facts, analyzer="analyze_sqli_error",
                reason="SQL error signature only; no SQL-specific active test or baseline"))
        except Exception as exc:
            results.append(_result(
                "sql_injection", "inconclusive",
                reason="SQL error analyzer failed: %s" % type(exc).__name__))

        try:
            from agent.jwt_session_profile import _analyze_jwt_structure
            observed = _analyze_jwt_structure(body, "")
            facts = {key: observed.get(key) for key in _SAFE_FACTS["jwt_session"]
                     if key in observed}
            # Token signatures and claim values never leave the analyzer.  Claim
            # names and structural algorithm labels are bounded by the analyzer.
            facts["sensitive_payload_claims"] = sorted({
                str(v)[:64] for v in observed.get("sensitive_payload_claims") or ()
            })[:16]
            facts["structural_findings"] = [
                str(v)[:96] for v in observed.get("structural_findings") or ()
            ][:16]
            supportive = bool(observed.get("alg_none_detected")
                              or observed.get("missing_expiration")
                              or observed.get("suspicious_algorithm")
                              or observed.get("sensitive_payload_claims"))
            results.append(_result(
                "jwt_session",
                "indicator_observed" if supportive else "not_indicated",
                facts, analyzer="_analyze_jwt_structure",
                reason="structural token analysis only; no token was retained or replayed"))
        except Exception as exc:
            results.append(_result(
                "jwt_session", "inconclusive",
                reason="JWT analyzer failed: %s" % type(exc).__name__))

        try:
            from agent.excessive_data_exposure_profile import (
                _analyze_excessive_data_exposure)
            observed = _analyze_excessive_data_exposure(body, "")
            patterns = [{
                "pattern_label": str(p.get("pattern_label", ""))[:96],
                "severity": str(p.get("severity", ""))[:32],
                "value_shape_matched": bool(p.get("value_shape_matched")),
            } for p in observed.get("matched_patterns") or ()][:16]
            facts = {
                "exposure_detected": bool(observed.get("exposure_detected")),
                "matched_patterns": patterns,
                "bounded_preview": True,
                "analysis_scope": observed.get("analysis_scope", ""),
            }
            results.append(_result(
                "excessive_data_exposure",
                "indicator_observed" if observed.get("exposure_detected")
                else "not_indicated", facts,
                analyzer="_analyze_excessive_data_exposure",
                reason="field/value-shape indicator only; authorization and data sensitivity remain unproved"))
        except Exception as exc:
            results.append(_result(
                "excessive_data_exposure", "inconclusive",
                reason="exposure analyzer failed: %s" % type(exc).__name__))

    if capability == "controlled_server_side_fetch_observation":
        url_value = str(inputs.get("url_value", ""))
        if not url_value or not body:
            results.append(_result(
                "ssrf", "inconclusive",
                reason="the SSRF analyzer needs the exact authorized URL input and response body"))
        else:
            try:
                from agent.ssrf_profile import _analyze_ssrf_response
                observed = dict(_analyze_ssrf_response(body, url_value))
                fetch = dict(fetch_analysis or {})
                observed["server_fetch_indicated"] = bool(
                    fetch.get("server_fetch_indicated"))
                observed["fetched_host_in_response"] = bool(
                    fetch.get("fetched_host_in_response"))
                observed["fetched_resource_markers"] = int(
                    fetch.get("fetched_resource_markers", 0) or 0)
                observed["response_content_type"] = str(
                    fetch.get("response_content_type", ""))[:128]
                supportive = bool(observed.get("ssrf_detected") or (
                    observed.get("server_fetch_indicated")
                    and not observed.get("reflection_only")))
                results.append(_result(
                    "ssrf", "indicator_observed" if supportive else "not_indicated",
                    observed, analyzer="_analyze_ssrf_response+_analyze_fetch_response",
                    reason="response heuristic only; no callback or SSRF demonstration"))
            except Exception as exc:
                results.append(_result(
                    "ssrf", "inconclusive",
                    reason="SSRF analyzer failed: %s" % type(exc).__name__))

    # These analyzers require class-specific attested transport inputs that the
    # current production preparation path cannot supply.  Do not infer an Origin
    # or traversal payload merely because a caller injected a similarly named
    # value into another operation's inputs.
    if "cors_origin" in inputs or "origin" in inputs:
        results.append(_unsupported(
            "cors_misconfiguration",
            "no production capability attests the exact Origin sent on the request"))
    if "traversal_value" in inputs:
        results.append(_unsupported(
            "path_traversal",
            "no production capability attests an authorized traversal payload"))

    markers = [str(v) for v in response.get("structural_markers") or ()][:32]
    if behavior == "open_redirect" or "redirect_target" in markers:
        verdict = _latest_verdict(differential_results, behavior="open_redirect")
        results.append(_result(
            "open_redirect", "indicator_observed" if (
                verdict == "DELTA" and bool(
                    response.get("redirect_target")
                    or response.get("redirect_target_digest")))
            else "not_indicated" if verdict == "SAME" else "inconclusive", {
                "redirect_observed": bool(response.get("redirect_target")),
                "redirect_target_changed": verdict == "DELTA",
                "comparison_verdict": verdict,
            }, analyzer="compare_response_observations",
            reason="a redirect target delta is not by itself an open-redirect finding"))
    if behavior == "csrf_binding" or "csrf_form" in markers:
        verdict = _latest_verdict(differential_results, behavior="csrf_binding")
        results.append(_result(
            "csrf", "indicator_observed" if verdict == "DELTA"
            else "not_indicated" if verdict == "SAME" else "inconclusive", {
                "csrf_form_observed": "csrf_form" in markers,
                "comparison_verdict": verdict,
            }, analyzer="behavioral_input_discovery+compare_response_observations",
            reason="a CSRF-shaped form or response delta does not demonstrate CSRF"))
    if behavior == "error_disclosure":
        verdict = _latest_verdict(differential_results, behavior="error_disclosure")
        results.append(_result(
            "information_disclosure", "indicator_observed" if verdict == "DELTA"
            else "not_indicated" if verdict == "SAME" else "inconclusive", {
                "comparison_verdict": verdict, "structural_markers": markers,
            }, analyzer="compare_response_observations",
            reason="an error-response delta does not identify disclosed sensitive data"))

    # Header presence is a normalized configuration fact.  Values are not
    # retained, and absence from the selected safe-header set is not asserted
    # as a server-side absence unless the transport actually supplied headers.
    present = sorted({str(name) for name in (
        "Content-Security-Policy", "Strict-Transport-Security",
        "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy",
        "Permissions-Policy") if name in headers})
    if present:
        results.append(_result(
            "security_misconfiguration", "not_indicated", {
                "security_headers_present": present,
            }, analyzer="bounded_safe_header_projection",
            reason="selected safe headers were present; no general configuration verdict"))

    if capability == "controlled_openapi_schema_observation":
        schema_facts = {
            "response_status": int(response.get("status_code", 0) or 0),
            "schema_document_observed": False,
            "documented_path_count": 0,
            "documented_methods": [],
        }
        try:
            document = json.loads(body) if body else {}
            paths = document.get("paths") if isinstance(document, Mapping) else None
            schema_valid = isinstance(paths, Mapping) and bool(
                document.get("openapi") or document.get("swagger"))
            path_items = paths if isinstance(paths, Mapping) else {}
            methods = sorted({str(method).upper()
                              for item in path_items.values()
                              if isinstance(item, Mapping)
                              for method in item
                              if str(method).lower() in {
                                  "get", "post", "put", "patch", "delete",
                                  "head", "options"}})[:16]
            schema_facts.update({
                "schema_document_observed": bool(schema_valid),
                "documented_path_count": len(path_items),
                "documented_methods": methods,
            })
            results.append(_result(
                "api_schema", "indicator_observed" if schema_valid
                else "not_indicated", schema_facts,
                analyzer="bounded_openapi_shape_projection",
                reason="schema presence and operation counts only; no disclosure or authorization verdict"))
        except (ValueError, TypeError):
            results.append(_result(
                "api_schema", "inconclusive", schema_facts,
                analyzer="bounded_openapi_shape_projection",
                reason="the bounded response is not a complete readable schema document"))

    present_families = {str(result.get("family", "")) for result in results}
    for family in families_for_action(action):
        if family in present_families:
            continue
        facts = {"response_status": int(response.get("status_code", 0) or 0)}
        results.append(_result(
            family, "not_indicated" if response else "inconclusive", facts,
            analyzer="authorized_operation_observation",
            reason="the authorized operation informed this family; no family-specific vulnerability verdict"))
    return results


def public_evidence_projection(value: Any) -> Any:
    """Remove raw response fields and redact secret-shaped strings for views.

    Durable state is not mutated.  This is the common live/report boundary for
    legacy observations as well as new family evidence.
    """
    from agent.secret_redaction import redact_secrets
    raw_keys = {
        "response_body_preview", "raw_body", "body_content", "body_preview",
        "context_evidence", "matched_text", "raw_response",
    }
    if isinstance(value, Mapping):
        url_keys = {
            "target_url", "redirect_target", "observed_url", "source_url",
            "url_value", "location", "destination", "callback_url",
        }
        projected = {}
        from agent.dynamic_discovery import _sanitize_url
        for key, item in value.items():
            name = str(key)
            if name in raw_keys:
                continue
            if name in url_keys and isinstance(item, str) and item:
                projected[name] = _sanitize_url(item) or "invalid_url"
            else:
                projected[name] = public_evidence_projection(item)
        return projected
    if isinstance(value, (list, tuple)):
        return [public_evidence_projection(item) for item in value]
    if isinstance(value, str):
        return redact_secrets(value)
    return value


def safe_response_headers(lines: Sequence[str]) -> Dict[str, str]:
    """Read the adapter's allowlisted safe headers for in-memory analysis.

    Values are used only while classifying the response.  The durable family
    record retains booleans/classifications, never these raw values.
    """
    allowed = {name.lower(): name for name in (
        "Content-Type", "Content-Security-Policy",
        "Strict-Transport-Security", "X-Frame-Options",
        "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
        "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials")}
    headers: Dict[str, str] = {}
    for line in lines:
        text = str(line)
        if ":" not in text:
            continue
        name, value = text.split(":", 1)
        canonical = allowed.get(name.strip().lower())
        if canonical:
            headers[canonical] = value.strip()[:2048]
    return headers


def _redirect_delta(item: Mapping[str, Any]) -> bool:
    """True only when the actual destination changed, not merely the body."""
    comparison = dict(item.get("comparison") or {})
    fields = {str(entry.get("field", ""))
              for entry in comparison.get("field_deltas") or ()}
    if not fields.intersection({"redirect_target", "redirect_target_digest"}):
        return False
    baseline = dict(item.get("baseline") or {})
    probe = dict(item.get("probe") or {})
    baseline_target = str(baseline.get("redirect_target", ""))
    probe_target = str(probe.get("redirect_target", ""))
    baseline_digest = str(baseline.get("redirect_target_digest", ""))
    probe_digest = str(probe.get("redirect_target_digest", ""))
    if baseline_target and probe_target:
        return baseline_target != probe_target
    if baseline_digest and probe_digest:
        return baseline_digest != probe_digest
    return False


def _latest_verdict(results: Sequence[Mapping[str, Any]], *, behavior: str,
                    asset: str = "", target_digest: str = "",
                    program_id: str = "") -> str:
    for item in reversed(list(results or ())):
        if str(item.get("behavior_class", item.get("kind", ""))) not in (
                behavior, "value_differential"):
            continue
        probe = dict(item.get("probe") or {})
        if asset and str(item.get("asset", "")) != asset:
            continue
        if program_id and str(probe.get("program_id", "")) != program_id:
            continue
        if target_digest:
            target = str(probe.get("target_url", ""))
            if not target or hashlib.sha256(
                    target.encode("utf-8")).hexdigest() != target_digest:
                continue
        verdict = str(item.get("verdict", item.get("comparison", {}).get(
            "verdict", "")) or "")
        if verdict == "DELTA" and behavior == "open_redirect" and \
                not _redirect_delta(item):
            # A body/status/length delta is not an open-redirect transition.
            continue
        if verdict in ("DELTA", "SAME", "INDETERMINATE"):
            return verdict
    return "INDETERMINATE"


_FORBIDDEN_EVIDENCE_KEYS = frozenset({
    "body", "raw_body", "body_preview", "response_body_preview", "snippet",
    "context_evidence", "matched_text", "token", "cookie", "cookies",
    "authorization", "password", "secret", "acao_value", "acac_value",
    "sent_origin", "field_match", "matched_tokens",
})
_RESULT_STATUSES = frozenset({
    "indicator_observed", "not_indicated", "inconclusive", "unsupported",
})


def _safe_text(value: Any, limit: int = 512) -> str:
    from agent.secret_redaction import redact_secrets
    return redact_secrets(str(value or ""))[:limit]


def _safe_value(value: Any, *, depth: int = 0) -> Any:
    if depth > 4:
        return None
    if isinstance(value, Mapping):
        out = {}
        for key, item in list(value.items())[:32]:
            name = str(key)
            if name.lower() in _FORBIDDEN_EVIDENCE_KEYS:
                continue
            out[name[:96]] = _safe_value(item, depth=depth + 1)
        return out
    if isinstance(value, (list, tuple, set)):
        return [_safe_value(item, depth=depth + 1)
                for item in list(value)[:32]]
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return max(-10**9, min(10**9, value))
    if isinstance(value, float):
        return max(-1e9, min(1e9, value))
    return _safe_text(value)


def _sanitize_result(result: Mapping[str, Any]) -> Dict[str, Any]:
    family = _safe_text(result.get("family", ""), 96)
    status = str(result.get("status", "inconclusive"))
    if status not in _RESULT_STATUSES:
        status = "inconclusive"
    allowed = _SAFE_FACTS.get(family, ())
    facts = dict(result.get("facts") or {})
    safe_facts = {key: _safe_value(facts.get(key)) for key in allowed
                  if key in facts}
    if family == "jwt_session" and "algorithm" in safe_facts:
        import re
        algorithm = str(safe_facts["algorithm"] or "")
        safe_facts["algorithm"] = (algorithm if re.fullmatch(
            r"[A-Za-z0-9._-]{1,32}", algorithm) else "invalid_label")
    return {
        "family": family, "status": status,
        "indicator_observed": status == "indicator_observed",
        "vulnerability_demonstrated": False,
        "independently_verified": False,
        "analyzer": _safe_text(result.get("analyzer", ""), 128),
        "facts": safe_facts,
        "reason": _safe_text(result.get("reason", ""), 512),
    }


def _safe_target_url(target_url: str) -> str:
    from agent.dynamic_discovery import _sanitize_url
    safe = _sanitize_url(str(target_url or ""))
    if safe is None:
        raise ValueError("family evidence target URL is not credential-safe")
    return safe


def _evidence_digest(record: Mapping[str, Any]) -> str:
    payload = {key: value for key, value in record.items()
               if key not in ("evidence_digest", "record")}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=True)
    return "fed-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _write_family_record(root: Path, record: Mapping[str, Any]) -> Path:
    encoded = json.dumps(record, indent=2, sort_keys=True).encode("utf-8")
    if len(encoded) > 512 * 1024:
        raise ValueError("family evidence exceeds the 512 KiB durable bound")
    out_dir = Path(root) / "family_evidence"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / ("%s.json" % record["evidence_id"])
    handle, tmp_name = tempfile.mkstemp(dir=str(out_dir), prefix=".family-")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise
    return path


def capture_family_evidence(root: Path, *, asset: str, capability_id: str,
                            target_url: str, request_id: str, mission_id: str,
                            authorization_id: str, program_id: str,
                            operation_fingerprint: str,
                            results: Sequence[Mapping[str, Any]],
                            depends_on: Sequence[str] = (),
                            behavior_class: str = "",
                            analysis_revision: int = 0,
                            supersedes_digest: str = "",
                            ) -> Dict[str, Any]:
    """Atomically persist one bounded family-evidence record.

    The path and digest are returned for scheduler provenance.  The durable
    record has no free-form body, snippet, credential, or raw-header field.
    """
    safe_target = _safe_target_url(target_url)
    target_digest = hashlib.sha256(
        str(target_url).encode("utf-8")).hexdigest()
    identity = "|".join((FAMILY_EVIDENCE_SCHEMA, program_id, mission_id,
                         request_id, authorization_id, capability_id,
                         operation_fingerprint, target_digest))
    evidence_id = "fev-" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
    safe_results = [_sanitize_result(result) for result in list(results)[:64]]
    record = {
        "schema_version": FAMILY_EVIDENCE_SCHEMA,
        "evidence_id": evidence_id,
        "asset": _safe_text(asset, 255),
        "capability_id": _safe_text(capability_id, 128),
        "target_url": safe_target,
        "target_url_digest": target_digest,
        "request_id": _safe_text(request_id, 256),
        "mission_id": _safe_text(mission_id, 256),
        "authorization_id": _safe_text(authorization_id, 256),
        "program_id": _safe_text(program_id, 128),
        "operation_fingerprint": _safe_text(operation_fingerprint, 256),
        "depends_on": [_safe_text(v, 256) for v in list(depends_on)[:32]],
        "behavior_class": _safe_text(behavior_class, 96),
        "analysis_revision": max(0, int(analysis_revision)),
        "supersedes_digest": _safe_text(supersedes_digest, 64),
        "results": safe_results,
    }
    record["evidence_digest"] = _evidence_digest(record)
    path = _write_family_record(root, record)
    return {"record": str(path), "evidence_id": evidence_id,
            "evidence_digest": record["evidence_digest"],
            "program_id": record["program_id"], "asset": record["asset"],
            "capability_id": record["capability_id"],
            "target_url": safe_target, "target_url_digest": target_digest,
            "result_count": len(safe_results),
            "families": sorted({str(v.get("family", ""))
                                for v in safe_results}),
            "results": safe_results,
            "depends_on": list(record["depends_on"]),
            "behavior_class": record["behavior_class"],
            "analysis_revision": record["analysis_revision"],
            "supersedes_digest": record["supersedes_digest"]}


def load_family_evidence(root: Path) -> List[Dict[str, Any]]:
    """Load only schema-conforming, digest-valid, secret-free records."""
    directory = Path(root) / "family_evidence"
    if not directory.is_dir():
        return []
    records: List[Dict[str, Any]] = []
    fields = (
        "schema_version", "evidence_id", "asset", "capability_id",
        "target_url", "target_url_digest", "request_id", "mission_id",
        "authorization_id", "program_id", "operation_fingerprint",
        "depends_on", "behavior_class", "analysis_revision",
        "supersedes_digest", "results", "evidence_digest",
    )
    for path in sorted(directory.glob("fev-*.json")):
        try:
            if path.stat().st_size > 512 * 1024:
                continue
            source = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(source, dict) or set(source) != set(fields):
                continue
            if source.get("schema_version") != FAMILY_EVIDENCE_SCHEMA:
                continue
            record = {
                "schema_version": FAMILY_EVIDENCE_SCHEMA,
                "evidence_id": _safe_text(source.get("evidence_id", ""), 64),
                "asset": _safe_text(source.get("asset", ""), 255),
                "capability_id": _safe_text(
                    source.get("capability_id", ""), 128),
                "target_url": _safe_target_url(source.get("target_url", "")),
                "target_url_digest": _safe_text(
                    source.get("target_url_digest", ""), 64),
                "request_id": _safe_text(source.get("request_id", ""), 256),
                "mission_id": _safe_text(source.get("mission_id", ""), 256),
                "authorization_id": _safe_text(
                    source.get("authorization_id", ""), 256),
                "program_id": _safe_text(source.get("program_id", ""), 128),
                "operation_fingerprint": _safe_text(
                    source.get("operation_fingerprint", ""), 256),
                "depends_on": [_safe_text(v, 256)
                               for v in list(source.get("depends_on") or ())[:32]],
                "behavior_class": _safe_text(
                    source.get("behavior_class", ""), 96),
                "analysis_revision": max(0, int(
                    source.get("analysis_revision", 0) or 0)),
                "supersedes_digest": _safe_text(
                    source.get("supersedes_digest", ""), 64),
                "results": [_sanitize_result(v)
                            for v in list(source.get("results") or ())[:64]],
            }
            record["evidence_digest"] = _evidence_digest(record)
            if record["evidence_digest"] != source.get("evidence_digest"):
                continue
            identity = "|".join((
                FAMILY_EVIDENCE_SCHEMA, record["program_id"],
                record["mission_id"], record["request_id"],
                record["authorization_id"], record["capability_id"],
                record["operation_fingerprint"], record["target_url_digest"]))
            expected_id = "fev-" + hashlib.sha256(
                identity.encode("utf-8")).hexdigest()[:24]
            if record["evidence_id"] != expected_id:
                continue
            record["record"] = str(path)
            records.append(record)
        except (OSError, ValueError, TypeError):
            continue
    return records


def family_evidence_summary(record: Mapping[str, Any]) -> Dict[str, Any]:
    """Public in-memory summary of one validated durable family record."""
    return {
        "record": str(record.get("record", "")),
        "evidence_id": str(record.get("evidence_id", "")),
        "evidence_digest": str(record.get("evidence_digest", "")),
        "program_id": str(record.get("program_id", "")),
        "asset": str(record.get("asset", "")),
        "capability_id": str(record.get("capability_id", "")),
        "target_url": str(record.get("target_url", "")),
        "target_url_digest": str(record.get("target_url_digest", "")),
        "result_count": len(record.get("results") or ()),
        "families": sorted({str(v.get("family", ""))
                            for v in record.get("results") or ()}),
        "results": [dict(v) for v in record.get("results") or ()],
        "depends_on": [str(v) for v in record.get("depends_on") or ()],
        "behavior_class": str(record.get("behavior_class", "")),
        "analysis_revision": int(record.get("analysis_revision", 0) or 0),
        "supersedes_digest": str(record.get("supersedes_digest", "")),
    }


def refresh_family_differential_evidence(
        root: Path, *, evidence_id: str,
        differential_results: Sequence[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    """Revise behavior-family verdicts after a real response comparison.

    No request is repeated.  The operation identity stays stable while the
    evidence digest, analysis revision and superseded digest record the new
    derived analysis.  Indeterminate input causes no write.
    """
    record = next((item for item in load_family_evidence(root)
                   if str(item.get("evidence_id", "")) == evidence_id), None)
    if record is None:
        return None
    behavior = str(record.get("behavior_class", ""))
    family_by_behavior = {
        "open_redirect": "open_redirect",
        "csrf_binding": "csrf",
        "error_disclosure": "information_disclosure",
    }
    family = family_by_behavior.get(behavior)
    if family is None:
        return None
    verdict = _latest_verdict(
        differential_results, behavior=behavior,
        asset=str(record.get("asset", "")),
        target_digest=str(record.get("target_url_digest", "")),
        program_id=str(record.get("program_id", "")))
    if verdict == "INDETERMINATE":
        return None
    status = ("indicator_observed" if verdict == "DELTA"
              else "not_indicated" if verdict == "SAME" else "inconclusive")
    results = []
    changed = False
    for existing in record.get("results") or ():
        result = dict(existing)
        if str(result.get("family", "")) == family:
            facts = dict(result.get("facts") or {})
            if family == "open_redirect":
                facts["redirect_target_changed"] = verdict == "DELTA"
            facts["comparison_verdict"] = verdict
            if result.get("status") != status or facts != result.get("facts", {}):
                changed = True
            result["status"] = status
            result["indicator_observed"] = status == "indicator_observed"
            result["facts"] = facts
        results.append(_sanitize_result(result))
    if not changed:
        return None
    previous = str(record.get("evidence_digest", ""))
    # ``record`` is a runtime path returned by the loader, never a durable
    # schema field; serializing it makes the revised artifact fail closed.
    record.pop("record", None)
    record["results"] = results
    record["analysis_revision"] = int(
        record.get("analysis_revision", 0) or 0) + 1
    record["supersedes_digest"] = previous
    record["evidence_digest"] = _evidence_digest(record)
    path = _write_family_record(root, record)
    return {
        "record": str(path), "evidence_id": record["evidence_id"],
        "evidence_digest": record["evidence_digest"],
        "program_id": record["program_id"], "asset": record["asset"],
        "capability_id": record["capability_id"],
        "target_url": record["target_url"],
        "target_url_digest": record["target_url_digest"],
        "result_count": len(results),
        "families": sorted({str(v.get("family", "")) for v in results}),
        "results": results, "depends_on": list(record["depends_on"]),
        "behavior_class": behavior,
        "analysis_revision": record["analysis_revision"],
        "supersedes_digest": previous,
    }


def resolve_evidence_parent_ids(observations: Sequence[Any], *, asset: str,
                                evidence_id: str = "", source_digest: str = "",
                                target_url: str = "") -> Tuple[str, ...]:
    """Resolve retained-artifact identifiers to actual scheduler observations.

    Observed-link ids, response-observation digests and scheduler observation
    ids are distinct namespaces.  A parent is returned only when durable
    detail establishes the mapping; an unresolved name is never treated as an
    executed observation merely because it appears in a derivation record.
    """
    direct = str(evidence_id or "")
    digest = str(source_digest or (direct if direct.startswith("robs-") else ""))
    target = str(target_url or "")
    candidates: List[str] = []
    for observation in observations:
        if str(getattr(observation, "asset", "")) != asset:
            continue
        observation_id = str(getattr(observation, "observation_id", ""))
        if direct and observation_id == direct:
            return (direct,)
        detail = dict(getattr(observation, "detail", {}) or {})
        response = dict(detail.get("response_observation") or {})
        matched = False
        if digest and str(response.get("observation_digest", "")) == digest:
            matched = True
        if direct and str(response.get("observation_digest", "")) == direct:
            matched = True
        if digest and digest in str(detail.get("discovery_record", "")):
            matched = True
        if digest and digest in json.dumps(
                detail.get("evidence") or {}, sort_keys=True):
            matched = True
        if target and str(response.get("target_url", "")) == target:
            matched = True
        if matched and int(getattr(observation, "request_cost", 0) or 0) > 0:
            candidates.append(observation_id)
    # URL-only equivalence is safe only when it identifies one operation.  A
    # digest/direct match can legitimately name repeated principals and each is
    # retained, but an ambiguous URL alone cannot choose a parent.
    if not digest and not direct and target and len(set(candidates)) != 1:
        return ()
    return tuple(dict.fromkeys(candidates))


def initial_family_coverage(plan: Mapping[str, Any]) -> Tuple[Dict[str, Any], ...]:
    """Seed per-asset family rows from actions the planner actually selected."""
    rows: List[Dict[str, Any]] = []
    for asset_plan in plan.get("assets") or ():
        asset = str(asset_plan.get("asset", ""))
        by_family: Dict[str, Dict[str, Any]] = {}
        for action in asset_plan.get("actions") or ():
            applicability = dict(action.get("applicability") or {})
            for family in action.get("vulnerability_families") or ():
                row = by_family.setdefault(str(family), {
                    "schema_version": FAMILY_COVERAGE_SCHEMA,
                    "coverage_id": "",
                    "asset": asset,
                    "family": str(family),
                    "status": "pending",
                    "applicability": applicability or applicability_for_action(action),
                    "capabilities": [],
                    "operation_ids": [],
                    "evidence_refs": [],
                    "request_cost": 0,
                    "blocker": "",
                    "remediation": "",
                })
                capability = str(action.get("capability_id", ""))
                if capability not in row["capabilities"]:
                    row["capabilities"].append(capability)
        for family, row in sorted(by_family.items()):
            identity = "%s|%s|%s" % (plan.get("program_id", ""), asset, family)
            row["coverage_id"] = "fcov-" + hashlib.sha256(
                identity.encode("utf-8")).hexdigest()[:20]
            rows.append(row)
    return tuple(rows)


def initial_research_state(plan: Mapping[str, Any]) -> Dict[str, Any]:
    """Initial Stage A/Stage B checkpoint for the unified protocol."""
    if str(plan.get("research_protocol", "")) != RESEARCH_PROTOCOL:
        return {}
    blockers = []
    for asset in plan.get("assets") or ():
        planned = {str(a.get("capability_id", ""))
                   for a in asset.get("actions") or ()}
        derived_get_routes = {
            "controlled_evidence_parameter_observation",
            "controlled_duplicate_binding_differential",
            "controlled_server_side_fetch_observation",
            "controlled_reflection_context_observation",
        }
        for capability, families in CAPABILITY_FAMILIES.items():
            if capability in planned or capability in derived_get_routes:
                continue
            # Only execution constraints known from the contract are asserted
            # here.  No claim is made that the family applies to this asset.
            from agent.authorized_operation_capabilities import CAPABILITY_INDEX
            contract = CAPABILITY_INDEX.get(capability)
            if contract is None:
                continue
            if not set(contract.methods) <= {"GET", "HEAD"}:
                blockers.append({
                    "asset": str(asset.get("asset", "")),
                    "capability_id": capability,
                    "families": list(families),
                    "status": "unsupported",
                    "reason": "the production scheduler's authorized driver is GET-only",
                    "remediation": "a capability-specific authorized execution surface is required",
                })
        blockers.extend(({
            "asset": str(asset.get("asset", "")),
            "capability_id": "legacy_cors_profile",
            "families": ["cors_misconfiguration"],
            "status": "unsupported",
            "reason": "no production operation attests the exact Origin sent on the request",
            "remediation": "a CORS-specific authorized input and transport contract is required",
        }, {
            "asset": str(asset.get("asset", "")),
            "capability_id": "legacy_path_traversal_profile",
            "families": ["path_traversal"],
            "status": "unsupported",
            "reason": "the generic marker validator and authorized traversal grammar are incompatible",
            "remediation": "a traversal-specific authorized input and transport contract is required",
        }))
    return {
        "schema_version": "bbh-multi-class-research-state-v1",
        "protocol": RESEARCH_PROTOCOL,
        "stage_a": {"status": "researching", "completed_families": 0,
                    "pending_families": 0, "blocked_families": 0},
        "stage_b": {"status": "pending", "current_input_fingerprint": "",
                    "last_completed_fingerprint": "", "correlation_runs": 0,
                    "final": False, "observation_count": 0,
                    "chain_count": 0, "candidate_count": 0},
        "capability_blockers": blockers,
    }


def evidence_fingerprint(observations: Sequence[Any]) -> str:
    """Stable Stage-B input identity over durable evidence and its dependencies."""
    material = []
    for observation in observations:
        detail = dict(getattr(observation, "detail", {}) or {})
        family = dict(detail.get("family_evidence") or {})
        material.append({
            "observation_id": str(getattr(observation, "observation_id", "")),
            "kind": str(getattr(observation, "kind", "")),
            "cost": int(getattr(observation, "request_cost", 0) or 0),
            "family_evidence": str(family.get("evidence_id", "")),
            "family_evidence_digest": str(family.get("evidence_digest", "")),
            "analysis_revision": int(family.get("analysis_revision", 0) or 0),
            "depends_on": sorted(str(v) for v in detail.get("depends_on") or ()),
        })
    raw = json.dumps(material, sort_keys=True, separators=(",", ":"))
    return "mcor-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]
