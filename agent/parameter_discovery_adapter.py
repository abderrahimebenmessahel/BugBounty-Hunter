"""Parameter Discovery Adapter for BugBounty-Hunter V6.5 Phase 1.

This adapter discovers parameters from already authorized evidence sources.
It is strictly read-only and performs no form submission, no POST requests,
no credential handling, no session creation, and no crawling.
"""

from __future__ import annotations

import json
from typing import List, Optional, Tuple, TYPE_CHECKING

from agent.controlled_execution import ControlledResearchRequest, ControlledOperationCategory
from agent.parameter_artifact import (
    DiscoveredParameter,
    ParameterDiscoveryResult,
    ParameterLocation,
    ParameterDiscoverySource,
    generate_parameter_id,
)
from agent.external_adapter import ExternalEvidenceAdapter
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.research_planning import EvidenceType

# New discovery modules
from agent.discovery.config import DEFAULT_DISCOVERY_CONFIG
from agent.discovery.source_extractors import (
    HTMLExtractor,
    OpenAPIExtractor,
    JavaScriptExtractor,
    HTTPBodyExtractor,
    SourceEvidence,
    ExtractedParameter,
)
from agent.discovery.normalizer import ParameterNormalizer
from agent.discovery.deduplicator import DeterministicDeduplicator
from agent.discovery.confidence_scorer import ConfidenceScorer
from agent.discovery.prioritizer import CandidatePrioritizer, PrioritizedParameter
from agent.discovery.evidence_aware import (
    EvidenceContext,
    EvidenceAwareFilter,
    build_evidence_context,
)

if TYPE_CHECKING:
    from agent.controlled_evidence import EvidenceResult


class ParameterDiscoveryAdapter(ExternalEvidenceAdapter):
    """Adapter that discovers parameters from authorized evidence sources.
    
    Strictly read-only: no form submission, no POST, no brute-forcing,
    no authentication, no crawling, no JavaScript execution.
    
    Discovery sources (from already authorized evidence):
    - HTML forms (input/select/textarea names, form actions)
    - HTML links with query parameters
    - OpenAPI/Swagger specifications (when explicitly present in evidence)
    - JavaScript static references (from already collected authorized JS evidence)
    - HTTP GET evidence body content (query strings, JSON references)
    """
    
    MAX_PARAMETERS = 100
    
    def __init__(self):
        # Initialize new discovery modules with config
        self.html_extractor = HTMLExtractor(DEFAULT_DISCOVERY_CONFIG.source_extractors["html"])
        self.openapi_extractor = OpenAPIExtractor(DEFAULT_DISCOVERY_CONFIG.source_extractors["openapi"])
        self.js_extractor = JavaScriptExtractor(DEFAULT_DISCOVERY_CONFIG.source_extractors["javascript"])
        self.http_body_extractor = HTTPBodyExtractor(DEFAULT_DISCOVERY_CONFIG.source_extractors["http_body"])
        
        self.normalizer = ParameterNormalizer(DEFAULT_DISCOVERY_CONFIG.normalization)
        self.deduplicator = DeterministicDeduplicator(DEFAULT_DISCOVERY_CONFIG.deduplication)
        self.confidence_scorer = ConfidenceScorer(DEFAULT_DISCOVERY_CONFIG.confidence_scoring)
        self.prioritizer = CandidatePrioritizer(DEFAULT_DISCOVERY_CONFIG.prioritization)
        self.evidence_filter = EvidenceAwareFilter()
    
    def supports_operation(self, operation_category: str) -> bool:
        return operation_category == ControlledOperationCategory.PARAMETER_DISCOVERY.value
    
    def collect_evidence(
        self, request: ControlledResearchRequest
    ) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        # Validate operation category
        if request.operation_category != ControlledOperationCategory.PARAMETER_DISCOVERY:
            blocked_result = self._blocked_result(
                request,
                f"Expected PARAMETER_DISCOVERY, got {request.operation_category.value}"
            )
            return blocked_result, None
        
        # Extract source evidence from evidence_references
        # We need SOURCE_FACT evidence with source_field indicating the source type
        source_evidence = self._extract_source_evidence(request)
        if not source_evidence:
            return self._blocked_result(
                request,
                "Missing source evidence for parameter discovery (need SOURCE_FACT with source_field in ['html', 'openapi', 'javascript', 'http_body'])"
            )
        
        # Get the authorized scope for scope enforcement
        authorized_scope = request.authorized_scope_summary or ""
        program_id = request.program_id
        hypothesis_id = self._extract_hypothesis_id(request)
        strategy_id = self._extract_strategy_id(request)
        
        # Build evidence context from prior results
        evidence_context = self._build_evidence_context(request)
        
        # Discover parameters from each source using new extractors
        all_raw_parameters: List[ExtractedParameter] = []
        
        for ev_id, ev_content, ev_type in source_evidence:
            discovered = self._discover_from_source(
                ev_content=ev_content,
                ev_type=ev_type,
                source_evidence_id=ev_id,
                authorized_scope=authorized_scope,
                program_id=program_id,
                hypothesis_id=hypothesis_id,
                strategy_id=strategy_id,
            )
            all_raw_parameters.extend(discovered)
        
        # Normalize parameters
        normalized_parameters = [
            self.normalizer.normalize(param) for param in all_raw_parameters
        ]
        
        # Deduplicate parameters
        deduplicated = self.deduplicator.deduplicate(normalized_parameters, program_id)
        
        # Apply evidence-aware filtering (expects DeduplicatedParameter)
        deduplicated = self.evidence_filter.filter_parameters(
            deduplicated, evidence_context
        )
        
        # Score confidence
        confidence_scores = self.confidence_scorer.score_batch(deduplicated)
        
        # Enhance with prior evidence
        deduplicated = self.evidence_filter.enhance_with_prior_evidence(
            deduplicated, evidence_context
        )
        
        # Re-score after enhancement
        confidence_scores = self.confidence_scorer.score_batch(deduplicated)
        
        # Build confidence breakdown map for passing to DiscoveredParameter
        confidence_breakdown_map = {}
        scored_confidence_map = {}  # Map parameter key -> final scored confidence
        for param, breakdown in confidence_scores:
            key = (param.primary.normalized_name, param.primary.canonical_location.value, param.primary.source_url)
            confidence_breakdown_map[key] = breakdown.to_dict()
            scored_confidence_map[key] = breakdown.final_confidence
        
        # Prioritize for test generation (requires hypothesis context)
        prioritized = self.prioritizer.prioritize(
            deduplicated,
            confidence_scores,
            hypothesis=None,  # Would need to extract from evidence
            evidence_insights=list(evidence_context.parameter_insights.values())
        )
        
        # The enclosing result identity is known before the parameter artifacts
        # are built, so each artifact can be bound to the authoritative record
        # that observed it (DiscoveredParameter.source_result_id).
        result_id = f"res-{request.request_id}-{request.operation_category.value}"

        # Convert top-K to final DiscoveredParameter list
        top_k_prioritized = self.prioritizer.get_top_k(prioritized, self.MAX_PARAMETERS)
        final_params = [self._create_parameter_from_prioritized(
            p, authorized_scope, program_id, hypothesis_id, strategy_id,
            confidence_breakdown_map, scored_confidence_map, result_id
        ) for p in top_k_prioritized]

        # Build result
        
        if not final_params:
            evidence_result = EvidenceResult(
                result_id=result_id,
                controlled_request_id=request.request_id,
                bounded_plan_id=request.bounded_plan_id,
                program_id=program_id,
                operation_category=request.operation_category,
                execution_rationale=request.execution_rationale,
                status=EvidenceResultStatus.COMPLETED,
                status_rationale="Parameter discovery completed - no parameters found in authorized sources",
                evidence_collected=["No parameters discovered from authorized evidence sources"],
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
            )
            return evidence_result, None
        
        # Convert parameters to evidence strings
        evidence_strings = []
        for param in final_params:
            evidence_strings.append(
                f"Discovered parameter: {param.parameter_name} "
                f"(location={param.location.value}, source={param.discovery_source.value}, "
                f"url={param.source_url}, confidence={param.confidence:.2f})"
            )
        
        # Also store full parameter artifacts in a way that can be retrieved
        param_artifacts_json = json.dumps([p.to_dict() for p in final_params], ensure_ascii=False)
        evidence_strings.append(f"ParameterArtifacts: {param_artifacts_json}")
        
        evidence_result = EvidenceResult(
            result_id=result_id,
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.COMPLETED,
            status_rationale=f"Parameter discovery completed - found {len(final_params)} parameters",
            evidence_collected=evidence_strings,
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
        )
        
        # Create ParameterDiscoveryResult from discovered parameters
        param_discovery_result = ParameterDiscoveryResult(
            result_id=result_id,
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=evidence_result.status,
            status_rationale=evidence_result.status_rationale,
            discovered_parameters=final_params,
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
        )
        
        return evidence_result, param_discovery_result
    
    def _extract_source_evidence(
        self, request: ControlledResearchRequest
    ) -> List[tuple]:
        """Extract source evidence from request evidence_references.
        
        Returns list of (evidence_id, content, type) tuples.
        """
        sources = []
        
        for ref in request.evidence_references:
            if ref.evidence_type != EvidenceType.SOURCE_FACT:
                continue
            
            # Look for specific source fields that indicate parameter discovery sources
            if ref.source_field in ["html", "openapi", "javascript", "http_body", "evidence_body"]:
                # The source_value should contain the actual content or reference to it
                content = ref.source_value
                if content:
                    sources.append((ref.source_field, content, ref.source_field))
        
        return sources
    
    def _extract_hypothesis_id(self, request: ControlledResearchRequest) -> Optional[str]:
        """Extract hypothesis_id from evidence references if present."""
        for ref in request.evidence_references:
            if ref.source_field == "vulnerability_hypothesis":
                return ref.source_value
        return None
    
    def _extract_strategy_id(self, request: ControlledResearchRequest) -> Optional[str]:
        """Extract strategy_id from evidence references if present."""
        for ref in request.evidence_references:
            if ref.source_field == "research_strategy":
                return ref.source_value
        return None
    
    def _build_evidence_context(self, request: ControlledResearchRequest) -> EvidenceContext:
        """Build evidence context from prior evidence results in the request."""
        # Get prior evidence results from the bounded plan
        # For now, extract from evidence_collected strings in references
        evidence_results = []
        
        for ref in request.evidence_references:
            if ref.evidence_type == EvidenceType.SOURCE_FACT:
                # Try to reconstruct EvidenceResult from reference
                # In a full implementation, this would fetch from persistence
                pass
        
        # For now, return empty context - will be enhanced when we have
        # access to prior EvidenceResult objects
        return EvidenceContext(
            parameter_insights={},
            parameter_locations={},
            parameter_evidence_ids={},
            parameter_assessments={},
            operation_categories=set(),
        )
    
    def _discover_from_source(
        self,
        ev_content: str,
        ev_type: str,
        source_evidence_id: str,
        authorized_scope: str,
        program_id: str,
        hypothesis_id: Optional[str],
        strategy_id: Optional[str],
    ) -> List[ExtractedParameter]:
        """Discover parameters from a single evidence source using new extractors."""
        parameters = []
        
        # Create SourceEvidence object
        evidence = SourceEvidence(
            evidence_id=source_evidence_id,
            content=ev_content,
            source_type=ev_type,
            source_url=authorized_scope,
        )
        
        if ev_type == "html":
            raw_params = self.html_extractor.extract(evidence, authorized_scope)
            parameters.extend(raw_params)
            # Also extract link parameters
            link_params = self.html_extractor.extract_link_parameters(ev_content, source_evidence_id)
            parameters.extend(link_params)
                
        elif ev_type == "openapi":
            raw_params = self.openapi_extractor.extract(evidence, authorized_scope)
            parameters.extend(raw_params)
                
        elif ev_type == "javascript":
            raw_params = self.js_extractor.extract(evidence, authorized_scope)
            parameters.extend(raw_params)
                
        elif ev_type in ["http_body", "evidence_body"]:
            # Extract from body using HTTPBodyExtractor (JSON, URLs, XML, etc.)
            raw_params = self.http_body_extractor.extract(evidence, authorized_scope)
            parameters.extend(raw_params)
            # Also extract HTML forms and links from body content
            raw_params = self.html_extractor.extract(evidence, authorized_scope)
            parameters.extend(raw_params)
            link_params = self.html_extractor.extract_link_parameters(ev_content, source_evidence_id)
            parameters.extend(link_params)
        
        return parameters
    
    def _create_parameter_from_prioritized(
        self,
        prioritized: PrioritizedParameter,
        authorized_scope: str,
        program_id: str,
        hypothesis_id: Optional[str],
        strategy_id: Optional[str],
        confidence_breakdown_map: Dict,
        scored_confidence_map: Dict,
        source_result_id: str = "",
    ) -> DiscoveredParameter:
        """Create a DiscoveredParameter from a PrioritizedParameter."""
        raw_param = prioritized.parameter
        # DeduplicatedParameter has primary as NormalizedParameter
        normalized = raw_param.primary
        discovery_source_str = normalized.discovery_source
        
        # Map string to enum
        discovery_source_map = {
            "html_form": ParameterDiscoverySource.HTML_FORM,
            "html_link": ParameterDiscoverySource.HTML_LINK,
            "openapi_spec": ParameterDiscoverySource.OPENAPI_SPEC,
            "javascript_static": ParameterDiscoverySource.JAVASCRIPT_STATIC,
            "http_evidence_body": ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
        }
        discovery_source = discovery_source_map.get(discovery_source_str, ParameterDiscoverySource.HTTP_EVIDENCE_BODY)
        
        # Determine location
        location_map = {
            "query": ParameterLocation.QUERY,
            "path": ParameterLocation.PATH,
            "form": ParameterLocation.FORM,
            "header": ParameterLocation.HEADER_REFERENCE,
            "json_body": ParameterLocation.JSON_BODY_REFERENCE,
            "json_body_reference": ParameterLocation.JSON_BODY_REFERENCE,
        }
        location = location_map.get(normalized.canonical_location.value, ParameterLocation.QUERY)
        
        # Determine source_url
        source_url = normalized.source_url or authorized_scope
        
        param_id = generate_parameter_id(
            program_id, source_url, normalized.normalized_name, location, normalized.source_evidence_id
        )
        
        # Get confidence breakdown if available
        confidence_breakdown = None
        final_confidence = normalized.confidence_hint  # fallback to hint
        if confidence_breakdown_map:
            key = (normalized.normalized_name, normalized.canonical_location.value, normalized.source_url)
            confidence_breakdown = confidence_breakdown_map.get(key)
        # Use scored confidence if available
        if scored_confidence_map:
            key = (normalized.normalized_name, normalized.canonical_location.value, normalized.source_url)
            if key in scored_confidence_map:
                final_confidence = scored_confidence_map[key]
        
        return DiscoveredParameter(
            parameter_id=param_id,
            program_id=program_id,
            parameter_name=normalized.normalized_name,
            location=location,
            source_url=source_url,
            discovery_source=discovery_source,
            source_evidence_id=normalized.source_evidence_id,
            hypothesis_id=hypothesis_id,
            strategy_id=strategy_id,
            confidence=final_confidence,
            confidence_breakdown=confidence_breakdown,
            discovery_rationale=normalized.raw_context,
            provenance_notes=f"Discovered from {discovery_source.value} in evidence {normalized.source_evidence_id}",
            source_result_id=source_result_id or None,
        )
    
    def _blocked_result(self, request: ControlledResearchRequest, rationale: str) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        """Create a blocked EvidenceResult."""
        result_id = f"res-{request.request_id}-{request.operation_category.value}"
        evidence_result = EvidenceResult(
            result_id=result_id,
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.BLOCKED,
            status_rationale=rationale,
            evidence_collected=[],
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
        )
        return evidence_result, None