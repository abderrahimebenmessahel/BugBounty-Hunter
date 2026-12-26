"""Deterministic Execution Test Double for BugBounty-Hunter V6.5 Phase 6/10.

This test double replaces HttpGetEvidenceAdapter for zero-network closed-loop testing.
It implements the ExternalEvidenceAdapter protocol and returns pre-canned EvidenceResult
objects with structured ReflectionObservation (XSS) or SQLErrorObservation (SQLi) evidence.

Scenarios:
- A_STRONG_XSS: reflected=true, context=html_attribute, encoding=none
- B_WEAK_XSS: reflected=true, context=html_text, encoding=html_entity  
- C_CONTRADICTORY: reflected=false, context=no_reflection, encoding=unknown
- D_MULTI_PARAM: multiple parameters with different reflection profiles
- E_STRONG_SQLI: indicator_detected=true, family=mysql, category=syntax_error
- F_WEAK_SQLI: indicator_detected=true, family=postgresql, category=type_mismatch
- G_CONTRADICTORY_SQLI: indicator_detected=false, family=unknown
- H_MULTI_PARAM_SQLI: multiple parameters with different SQLi profiles
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Literal, Union, Tuple

from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.controlled_execution import ControlledOperationCategory, ControlledResearchRequest
from agent.external_adapter import ExternalEvidenceAdapter
from agent.parameter_artifact import ParameterDiscoveryResult
from agent.research_planning import EvidenceReference, EvidenceType


@dataclass(frozen=True)
class ReflectionScenario:
    """Pre-defined reflection scenario configuration (XSS)."""
    name: str
    reflected: bool
    context: Literal["html_text", "html_attribute", "script_context", "unknown", "no_reflection"]
    encoding: Literal["none", "html_entity", "url", "javascript", "unknown"]
    marker: str = "bbh_test_marker_abc123"
    confidence: float = 0.95
    offset: int = 100
    evidence_snippet: str = '<input value="{marker}">'


@dataclass(frozen=True)
class SQLErrorScenario:
    """Pre-defined SQL error scenario configuration (SQLi)."""
    name: str
    indicator_detected: bool
    family: Literal["mysql", "postgresql", "sqlite", "oracle", "unknown"]
    category: Literal["syntax_error", "function_error", "type_mismatch", "permission_error", "unknown"]
    marker: str = "bbh_test_marker_sqli_abc123"
    confidence: float = 0.90
    matched_text: str = "You have an error in your SQL syntax"
    context_evidence: str = "...SQL error..."
    baseline_comparison_result: Literal["matches_baseline", "differs_from_baseline", "no_baseline"] = "no_baseline"


# Pre-defined scenarios matching Phase 6 (XSS) and Phase 10 (SQLi) requirements
SCENARIOS: Dict[str, Union[ReflectionScenario, SQLErrorScenario]] = {
    # XSS Scenarios (Phase 6)
    "A_STRONG_XSS": ReflectionScenario(
        name="A_STRONG_XSS",
        reflected=True,
        context="html_attribute",
        encoding="none",
        marker="bbh_test_marker_strong123",
        confidence=0.95,
        offset=50,
        evidence_snippet='<input type="text" value="{marker}" onfocus="alert(1)">',
    ),
    "B_WEAK_XSS": ReflectionScenario(
        name="B_WEAK_XSS",
        reflected=True,
        context="html_text",
        encoding="html_entity",
        marker="bbh_test_marker_weak456",
        confidence=0.85,
        offset=75,
        evidence_snippet='<div>Search results for "{marker}"</div>',
    ),
    "C_CONTRADICTORY": ReflectionScenario(
        name="C_CONTRADICTORY",
        reflected=False,
        context="no_reflection",
        encoding="unknown",
        marker="bbh_test_marker_contra789",
        confidence=1.0,
        offset=-1,
        evidence_snippet='No reflection found for marker',
    ),
    "D_MULTI_PARAM_Q": ReflectionScenario(
        name="D_MULTI_PARAM_Q",
        reflected=True,
        context="html_attribute",
        encoding="none",
        marker="bbh_test_marker_multi_q",
        confidence=0.95,
        offset=30,
        evidence_snippet='<input name="q" value="{marker}">',
    ),
    "D_MULTI_PARAM_SEARCH": ReflectionScenario(
        name="D_MULTI_PARAM_SEARCH",
        reflected=True,
        context="html_text",
        encoding="html_entity",
        marker="bbh_test_marker_multi_search",
        confidence=0.85,
        offset=60,
        evidence_snippet='<p>Results for "{marker}"</p>',
    ),
    "D_MULTI_PARAM_PAGE": ReflectionScenario(
        name="D_MULTI_PARAM_PAGE",
        reflected=False,
        context="no_reflection",
        encoding="unknown",
        marker="bbh_test_marker_multi_page",
        confidence=1.0,
        offset=-1,
        evidence_snippet='No reflection found',
    ),
    
    # SQLi Scenarios (Phase 10)
    "E_STRONG_SQLI": SQLErrorScenario(
        name="E_STRONG_SQLI",
        indicator_detected=True,
        family="mysql",
        category="syntax_error",
        marker="bbh_test_marker_sqli_strong",
        confidence=0.90,
        matched_text="You have an error in your SQL syntax",
        context_evidence='...You have an error in your SQL syntax near \'{marker}\'...',
        baseline_comparison_result="no_baseline",
    ),
    "F_WEAK_SQLI": SQLErrorScenario(
        name="F_WEAK_SQLI",
        indicator_detected=True,
        family="postgresql",
        category="type_mismatch",
        marker="bbh_test_marker_sqli_weak",
        confidence=0.75,
        matched_text="column \"id\" does not exist",
        context_evidence='...ERROR: column "id" does not exist...',
        baseline_comparison_result="no_baseline",
    ),
    "G_CONTRADICTORY_SQLI": SQLErrorScenario(
        name="G_CONTRADICTORY_SQLI",
        indicator_detected=False,
        family="unknown",
        category="unknown",
        marker="bbh_test_marker_sqli_contra",
        confidence=1.0,
        matched_text="",
        context_evidence="No SQL error found",
        baseline_comparison_result="no_baseline",
    ),
    "H_MULTI_PARAM_SQLI_ID": SQLErrorScenario(
        name="H_MULTI_PARAM_SQLI_ID",
        indicator_detected=True,
        family="mysql",
        category="syntax_error",
        marker="bbh_test_marker_sqli_id",
        confidence=0.90,
        matched_text="You have an error in your SQL syntax",
        context_evidence='...You have an error in your SQL syntax near \'{marker}\'...',
        baseline_comparison_result="no_baseline",
    ),
    "H_MULTI_PARAM_SQLI_FILTER": SQLErrorScenario(
        name="H_MULTI_PARAM_SQLI_FILTER",
        indicator_detected=True,
        family="postgresql",
        category="syntax_error",
        marker="bbh_test_marker_sqli_filter",
        confidence=0.85,
        matched_text="syntax error at or near",
        context_evidence='...ERROR: syntax error at or near \'{marker}\'...',
        baseline_comparison_result="no_baseline",
    ),
    "H_MULTI_PARAM_SQLI_PAGE": SQLErrorScenario(
        name="H_MULTI_PARAM_SQLI_PAGE",
        indicator_detected=False,
        family="unknown",
        category="unknown",
        marker="bbh_test_marker_sqli_page",
        confidence=1.0,
        matched_text="",
        context_evidence="No SQL error found",
        baseline_comparison_result="no_baseline",
    ),
}


class DeterministicExecutionAdapter(ExternalEvidenceAdapter):
    """Deterministic test double for HTTP GET evidence collection.
    
    Zero network. Returns pre-canned EvidenceResult with structured
    ReflectionObservation (XSS) or SQLErrorObservation (SQLi) evidence
    matching the exact format expected by vulnerability_assessment.py
    and evidence_intelligence.py parsers.
    """
    
    def __init__(
        self,
        scenario: str = "A_STRONG_XSS",
        multi_param_mode: bool = False,
    ):
        """
        Args:
            scenario: One of SCENARIOS keys, or "D_MULTI_PARAM" for multi-param mode
            multi_param_mode: If True, selects scenario based on parameter_name in request
        """
        self.scenario = scenario
        self.multi_param_mode = multi_param_mode
        self.call_history: List[Dict[str, Any]] = []
    
    def supports_operation(self, operation_category: str) -> bool:
        return operation_category == ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK.value
    
    def collect_evidence(self, request: ControlledResearchRequest) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        """Return deterministic EvidenceResult based on configured scenario."""
        # Record call for verification
        self.call_history.append({
            "request_id": request.request_id,
            "bounded_plan_id": request.bounded_plan_id,
            "operation_category": request.operation_category.value,
            "test_parameters": request.test_parameters,
        })
        
        # Extract parameter binding to determine which scenario to use
        param_binding = request.test_parameters.get("parameter_binding", {})
        param_name = param_binding.get("parameter_name", "")
        test_value = param_binding.get("test_value", "bbh_test_marker_default")
        
        # Detect profile from test_parameters to select appropriate scenario type
        test_profile = request.test_parameters.get("test_profile", "xss_reflection")
        
        # Select scenario
        if self.multi_param_mode:
            scenario_name = self._select_multi_param_scenario(param_name, test_profile)
        else:
            scenario_name = self.scenario
        
        scenario = SCENARIOS.get(scenario_name, SCENARIOS["A_STRONG_XSS"])
        
        # Build evidence string based on scenario type (XSS vs SQLi)
        if isinstance(scenario, ReflectionScenario):
            # XSS ReflectionObservation format
            if scenario.reflected:
                observation_evidence = (
                    f"ReflectionObservation: reflected=true "
                    f"encoding={scenario.encoding} "
                    f"context={scenario.context} "
                    f"snippet={scenario.evidence_snippet.format(marker=scenario.marker)} "
                    f"marker={scenario.marker} "
                    f"offset={scenario.offset} "
                    f"confidence={scenario.confidence:.2f}"
                )
            else:
                observation_evidence = (
                    f"ReflectionObservation: reflected=false "
                    f"encoding={scenario.encoding} "
                    f"context={scenario.context} "
                    f"marker={scenario.marker} "
                    f"offset={scenario.offset} "
                    f"confidence={scenario.confidence:.2f} "
                    f"evidence='No reflection found'"
                )
            body_snippet = scenario.evidence_snippet.format(marker=scenario.marker)
            
        elif isinstance(scenario, SQLErrorScenario):
            # SQLi SQLErrorObservation format (matching format_sqli_error_evidence)
            if scenario.indicator_detected:
                observation_evidence = (
                    f"SQLErrorObservation: indicator_detected=true "
                    f"family={scenario.family} "
                    f"category={scenario.category} "
                    f"marker={scenario.marker} "
                    f"confidence={scenario.confidence:.2f} "
                    f"matched_text={scenario.matched_text} "
                    f"context_evidence={scenario.context_evidence.format(marker=scenario.marker)} "
                    f"baseline={scenario.baseline_comparison_result}"
                )
            else:
                observation_evidence = (
                    f"SQLErrorObservation: indicator_detected=false "
                    f"family={scenario.family} "
                    f"category={scenario.category} "
                    f"marker={scenario.marker} "
                    f"confidence={scenario.confidence:.2f} "
                    f"matched_text= "
                    f"context_evidence={scenario.context_evidence} "
                    f"baseline={scenario.baseline_comparison_result}"
                )
            body_snippet = scenario.context_evidence.format(marker=scenario.marker)
            
        else:
            # Fallback (should not happen)
            observation_evidence = "UnknownObservation: error=unknown_scenario_type"
            body_snippet = ""
        
        # Build evidence collected list
        evidence_collected = [
            f"GET {param_binding.get('source_url', 'https://example.com/search')} -> 200",
            f"Content-Length: 1024 bytes",
            "Content-Type: text/html; charset=utf-8",
            f"Body preview (2048 chars): <html>...{body_snippet}...</html>",
            observation_evidence,
        ]
        
        # Extract URL from evidence references for provenance
        url = "https://example.com/search"
        for ref in request.evidence_references:
            if ref.evidence_type == EvidenceType.SOURCE_FACT and ref.source_field in ["url", "endpoint", "asset"]:
                url = ref.source_value
                break
        
        # Apply parameter binding to URL if present
        if param_binding:
            from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
            try:
                parsed = urlparse(url)
                existing_params = parse_qs(parsed.query, keep_blank_values=True)
                existing_params[param_name] = [test_value]
                new_query = urlencode(existing_params, doseq=True)
                url = urlunparse(parsed._replace(query=new_query))
            except Exception:
                pass
        
        evidence_collected[0] = f"GET {url} -> 200"
        
        # Generate deterministic result_id
        result_id = f"res-{request.request_id}-{request.operation_category.value}"
        
        return EvidenceResult(
            result_id=result_id,
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.COMPLETED,
            status_rationale=f"Deterministic execution completed for scenario {scenario_name}",
            evidence_collected=evidence_collected,
            # Copy all provenance from request
            decision=request.decision.value,
            reviewer=request.reviewer,
            decision_rationale=request.decision_rationale,
            authorization_decision=request.authorization_decision.value,
            authorization_rationale=request.authorization_rationale,
            title=request.title,
            description=request.description,
            category=request.category,
            priority=request.priority,
            rationale=request.rationale,
            evidence_references=[ref.to_dict() for ref in request.evidence_references],
            authorized_scope_summary=request.authorized_scope_summary,
            applicable_restrictions=request.applicable_restrictions.copy(),
            test_parameters=request.test_parameters.copy(),
        ), None
    
    def _select_multi_param_scenario(self, param_name: str, test_profile: str = "xss_reflection") -> str:
        """Select scenario based on parameter name and profile for multi-param testing."""
        if test_profile == "sqli_error_based":
            # SQLi multi-param scenarios
            if param_name == "id":
                return "H_MULTI_PARAM_SQLI_ID"
            elif param_name == "filter":
                return "H_MULTI_PARAM_SQLI_FILTER"
            elif param_name == "page":
                return "H_MULTI_PARAM_SQLI_PAGE"
            return "E_STRONG_SQLI"
        else:
            # XSS multi-param scenarios (default)
            if param_name == "q":
                return "D_MULTI_PARAM_Q"
            elif param_name == "search":
                return "D_MULTI_PARAM_SEARCH"
            elif param_name == "page":
                return "D_MULTI_PARAM_PAGE"
            return "A_STRONG_XSS"
    
    def get_call_history(self) -> List[Dict[str, Any]]:
        """Return call history for test verification."""
        return self.call_history
    
    def reset(self) -> None:
        """Reset call history."""
        self.call_history.clear()


def create_deterministic_adapter(
    scenario: str = "A_STRONG_XSS",
    multi_param_mode: bool = False,
) -> DeterministicExecutionAdapter:
    """Factory function to create a deterministic execution adapter."""
    return DeterministicExecutionAdapter(scenario=scenario, multi_param_mode=multi_param_mode)