"""Evidence-Aware Discovery for BugBounty-Hunter Discovery Intelligence Layer.

Integrates evidence insights from prior operations to filter and enhance parameter discovery.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Any
from collections import defaultdict

from agent.discovery.deduplicator import DeduplicatedParameter
from agent.discovery.confidence_scorer import EvidenceInsight
from agent.parameter_artifact import ParameterLocation
from agent.controlled_evidence import EvidenceResult
from agent.controlled_execution import ControlledOperationCategory


# ============================================================================
# Data Classes
# ============================================================================

@dataclass(frozen=True)
class EvidenceContext:
    """Context built from prior evidence results."""
    # Parameter -> EvidenceInsight mapping
    parameter_insights: Dict[str, List[EvidenceInsight]]
    # Parameter -> Set of locations seen
    parameter_locations: Dict[str, Set[str]]
    # Parameter -> Set of evidence result IDs
    parameter_evidence_ids: Dict[str, Set[str]]
    # Parameter -> assessment statuses seen
    parameter_assessments: Dict[str, List[str]]
    # Operation categories seen
    operation_categories: Set[str]
    
    @classmethod
    def from_evidence_results(cls, evidence_results: List[EvidenceResult]) -> "EvidenceContext":
        """Build EvidenceContext from a list of EvidenceResult objects."""
        param_insights = defaultdict(list)
        param_locations = defaultdict(set)
        param_evidence_ids = defaultdict(set)
        param_assessments = defaultdict(list)
        op_categories = set()

        for er in evidence_results:
            op_categories.add(er.operation_category)
            
            # Extract insights from evidence_collected
            for collected in er.evidence_collected:
                # Parse parameter artifacts if present
                if collected.startswith("ParameterArtifacts:"):
                    import json
                    try:
                        artifacts = json.loads(collected.split("ParameterArtifacts: ")[1])
                        for art in artifacts:
                            param_name = art.get("parameter_name", "").lower()
                            if param_name:
                                loc = art.get("location", "")
                                if loc:
                                    param_locations[param_name].add(loc)
                                evidence_id = art.get("source_evidence_id", "")
                                if evidence_id:
                                    param_evidence_ids[param_name].add(evidence_id)
                    except (json.JSONDecodeError, IndexError):
                        pass
                
                # Parse evidence strings
                elif collected.startswith("Discovered parameter:"):
                    # Format: "Discovered parameter: name (location=..., source=..., url=..., confidence=...)"
                    import re
                    match = re.search(r'Discovered parameter:\s+(\S+)\s+\(location=([^,]+)', collected)
                    if match:
                        param_name = match.group(1).lower()
                        location = match.group(2).strip()
                        param_locations[param_name].add(location)
                        
                        # Try to extract confidence
                        conf_match = re.search(r'confidence=([\d.]+)', collected)
                        if conf_match:
                            confidence = float(conf_match.group(1))
                            # Create a synthetic insight
                            param_insights[param_name].append(EvidenceInsight(
                                parameter_name=param_name,
                                parameter_location=location,
                                evidence_result_id=er.result_id,
                                observation_type="discovery",
                                observation_confidence=confidence,
                                assessment_status="potential" if confidence > 0.7 else "needs_more_evidence",
                            ))

        return cls(
            parameter_insights=dict(param_insights),
            parameter_locations=dict(param_locations),
            parameter_evidence_ids=dict(param_evidence_ids),
            parameter_assessments=dict(param_assessments),
            operation_categories=op_categories,
        )

    @classmethod
    def from_evidence_insights(cls, insights: List[EvidenceInsight]) -> "EvidenceContext":
        """Build EvidenceContext from a list of EvidenceInsight objects."""
        param_insights = defaultdict(list)
        param_locations = defaultdict(set)
        param_evidence_ids = defaultdict(set)
        param_assessments = defaultdict(list)

        for insight in insights:
            param_name = insight.parameter_name.lower()
            param_insights[param_name].append(insight)
            if insight.parameter_location:
                param_locations[param_name].add(insight.parameter_location)
            if insight.evidence_result_id:
                param_evidence_ids[param_name].add(insight.evidence_result_id)
            if insight.assessment_status:
                param_assessments[param_name].append(insight.assessment_status)

        return cls(
            parameter_insights=dict(param_insights),
            parameter_locations=dict(param_locations),
            parameter_evidence_ids=dict(param_evidence_ids),
            parameter_assessments=dict(param_assessments),
            operation_categories=set(),
        )

    def get_insights_for(self, parameter_name: str) -> List[EvidenceInsight]:
        """Get all insights for a parameter."""
        return self.parameter_insights.get(parameter_name.lower(), [])

    def has_prior_discovery(self, parameter_name: str) -> bool:
        """Check if parameter was previously discovered."""
        return parameter_name.lower() in self.parameter_insights

    def get_best_assessment(self, parameter_name: str) -> Optional[str]:
        """Get the best (highest) assessment status for a parameter."""
        assessments = self.parameter_assessments.get(parameter_name.lower(), [])
        if not assessments:
            return None
        # Priority: confirmed > potential > needs_more_evidence > false_positive
        priority = {"confirmed": 4, "potential": 3, "needs_more_evidence": 2, "false_positive": 1}
        return max(assessments, key=lambda a: priority.get(a, 0))

    def get_max_confidence(self, parameter_name: str) -> float:
        """Get maximum confidence seen for a parameter."""
        insights = self.get_insights_for(parameter_name)
        if not insights:
            return 0.0
        return max(i.observation_confidence for i in insights)


@dataclass
class EvidenceAwareFilter:
    """Filters and enhances parameters based on prior evidence."""
    
    # Minimum confidence to consider a prior discovery
    min_prior_confidence: float = 0.3
    
    # Assessment statuses that indicate value
    valuable_assessments: Set[str] = frozenset({"confirmed", "potential", "needs_more_evidence"})
    
    def filter_parameters(
        self,
        params: List[DeduplicatedParameter],
        context: EvidenceContext,
    ) -> List[DeduplicatedParameter]:
        """Filter parameters, keeping those with evidence support or high potential."""
        filtered = []
        
        for param in params:
            name = param.primary.normalized_name.lower()
            
            if context.has_prior_discovery(name):
                # Has prior evidence - check if valuable
                best_assessment = context.get_best_assessment(name)
                max_conf = context.get_max_confidence(name)
                
                if best_assessment in self.valuable_assessments and max_conf >= self.min_prior_confidence:
                    # Keep - has valuable prior evidence
                    filtered.append(param)
                elif best_assessment == "false_positive":
                    # Skip - previously found to be false positive
                    continue
                else:
                    # Keep with lower priority - needs more evidence
                    filtered.append(param)
            else:
                # No prior evidence - keep for discovery
                filtered.append(param)
        
        return filtered

    def enhance_with_prior_evidence(
        self,
        params: List[DeduplicatedParameter],
        context: EvidenceContext,
    ) -> List[DeduplicatedParameter]:
        """Enhance parameters with prior evidence metadata (returns new list)."""
        enhanced = []
        
        for param in params:
            name = param.primary.normalized_name.lower()
            
            if context.has_prior_discovery(name):
                insights = context.get_insights_for(name)
                best_assessment = context.get_best_assessment(name)
                max_conf = context.get_max_confidence(name)
                
                # Create enhanced parameter with updated confidence
                enhanced_param = self._enhance_parameter(param, insights, best_assessment, max_conf)
                enhanced.append(enhanced_param)
            else:
                enhanced.append(param)
        
        return enhanced

    def _enhance_parameter(
        self,
        param: DeduplicatedParameter,
        insights: List[EvidenceInsight],
        best_assessment: Optional[str],
        max_conf: float,
    ) -> DeduplicatedParameter:
        """Create an enhanced version of a parameter with prior evidence factored in."""
        # Boost confidence based on prior evidence
        current_conf = param.primary.confidence_hint
        
        # Calculate boost
        if best_assessment == "confirmed":
            boost = 0.3
        elif best_assessment == "potential":
            boost = 0.2
        elif best_assessment == "needs_more_evidence":
            boost = 0.1
        else:
            boost = 0.0
        
        # Also consider max prior confidence
        boost += max_conf * 0.1
        
        new_conf = min(1.0, current_conf + boost)
        
        # Create enhanced NormalizedParameter (not DiscoveredParameter - primary must be NormalizedParameter)
        from agent.discovery.normalizer import NormalizedParameter
        from agent.parameter_artifact import ParameterLocation
        
        new_primary = NormalizedParameter(
            name=param.primary.name,
            original_name=param.primary.original_name,
            location=param.primary.location,
            source_url=param.primary.source_url,
            discovery_source=param.primary.discovery_source,
            source_evidence_id=param.primary.source_evidence_id,
            raw_context=param.primary.raw_context + " (enhanced with prior evidence)",
            confidence_hint=new_conf,
            normalized_name=param.primary.normalized_name,
            canonical_location=param.primary.canonical_location,
            value_pattern=param.primary.value_pattern,
            inferred_type=param.primary.inferred_type,
            is_array=param.primary.is_array,
            is_nested=param.primary.is_nested,
            parent_param=param.primary.parent_param,
            parameter_id=param.primary.parameter_id,
        )
        
        # Recreate DeduplicatedParameter with new primary
        return DeduplicatedParameter(
            primary=new_primary,
            all_sources=param.all_sources,
            all_source_evidence_ids=param.all_source_evidence_ids,
            all_raw_contexts=param.all_raw_contexts,
            max_confidence_hint=new_conf,
            source_count=param.source_count,
            merge_notes=param.merge_notes + " (enhanced with prior evidence)",
        )


def build_evidence_context(
    evidence_results: List[EvidenceResult],
    evidence_insights: Optional[List[EvidenceInsight]] = None
) -> EvidenceContext:
    """Build combined EvidenceContext from results and insights."""
    ctx1 = EvidenceContext.from_evidence_results(evidence_results) if evidence_results else EvidenceContext(
        parameter_insights={}, parameter_locations={}, parameter_evidence_ids={},
        parameter_assessments={}, operation_categories=set()
    )
    
    if evidence_insights:
        ctx2 = EvidenceContext.from_evidence_insights(evidence_insights)
        # Merge
        merged_insights = {**ctx1.parameter_insights}
        for k, v in ctx2.parameter_insights.items():
            merged_insights.setdefault(k, []).extend(v)
        
        merged_locations = {**ctx1.parameter_locations}
        for k, v in ctx2.parameter_locations.items():
            merged_locations.setdefault(k, set()).update(v)
        
        merged_evidence_ids = {**ctx1.parameter_evidence_ids}
        for k, v in ctx2.parameter_evidence_ids.items():
            merged_evidence_ids.setdefault(k, set()).update(v)
        
        merged_assessments = {**ctx1.parameter_assessments}
        for k, v in ctx2.parameter_assessments.items():
            merged_assessments.setdefault(k, []).extend(v)
        
        return EvidenceContext(
            parameter_insights=merged_insights,
            parameter_locations=merged_locations,
            parameter_evidence_ids=merged_evidence_ids,
            parameter_assessments=merged_assessments,
            operation_categories=ctx1.operation_categories,
        )
    
    return ctx1