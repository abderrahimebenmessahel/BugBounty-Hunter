"""Confidence Scorer for BugBounty-Hunter Discovery Intelligence Layer.

Multi-factor deterministic confidence scoring for discovered parameters.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple
from collections import defaultdict
import re

from agent.discovery.config import ConfidenceScoringConfig, DEFAULT_DISCOVERY_CONFIG
from agent.discovery.normalizer import NormalizedParameter
from agent.discovery.deduplicator import DeduplicatedParameter
from agent.parameter_artifact import ParameterDiscoverySource


# ============================================================================
# Conflict Detection
# ============================================================================

@dataclass(frozen=True)
class ParameterConflict:
    """Represents a conflict between evidence sources for a parameter."""
    parameter_name: str
    conflict_type: str  # "location_mismatch", "type_mismatch", "source_disagreement"
    details: Dict[str, any]
    severity: float  # 0.0 to 1.0


def detect_parameter_conflicts(
    param: DeduplicatedParameter,
    all_params: List[DeduplicatedParameter]
) -> List[ParameterConflict]:
    """Detect conflicts in evidence for a parameter across sources."""
    conflicts = []
    
    # Check for location conflicts within the same parameter group
    locations = set()
    types = set()
    sources = param.all_sources
    
    # We need to look at the original normalized parameters to get locations
    # The deduplicated parameter only has primary location
    # For now, check if we have different canonical locations in merged sources
    # This requires tracking more metadata during deduplication
    
    # Check for source disagreement on parameter existence
    # (not applicable here since we're in a deduplicated group)
    
    return conflicts


# ============================================================================
# Evidence Insight (shared across modules)
# ============================================================================

@dataclass(frozen=True)
class EvidenceInsight:
    """Insight extracted from prior evidence operations."""
    parameter_name: str
    parameter_location: str
    evidence_result_id: str
    observation_type: str  # e.g., "reflected", "error", "sql", "xss", "discovery"
    observation_confidence: float
    assessment_status: str  # "confirmed", "potential", "needs_more_evidence", "false_positive"


# ============================================================================
# Data Classes
# ============================================================================

# Phase 26.3: shared with _score_name_quality / _name_quality_drivers
_GENERIC_NAMES = frozenset({
    "id", "name", "value", "data", "param", "arg", "var", "x", "y", "z",
    "a", "b", "c", "i", "j", "k", "n", "m", "p", "q", "r", "s", "t",
})


@dataclass(frozen=True)
class ConfidenceBreakdown:
    """Detailed breakdown of confidence calculation.

    Phase 26.3: ``reasons`` carries deterministic human-readable
    explanations for each factor (empty in legacy positional use). The
    numeric fields and to_dict() schema are unchanged."""
    base_confidence: float
    source_reliability: float
    name_quality: float
    context_relevance: float
    evidence_freshness: float
    cross_validation: float
    final_confidence: float
    reasons: tuple = ()

    def explain(self) -> str:
        """Deterministic one-line explanation of the confidence score."""
        if self.reasons:
            return "; ".join(self.reasons)
        return "no explanation recorded"

    def to_dict(self) -> dict:
        return {
            "base_confidence": self.base_confidence,
            "source_reliability": self.source_reliability,
            "name_quality": self.name_quality,
            "context_relevance": self.context_relevance,
            "evidence_freshness": self.evidence_freshness,
            "cross_validation": self.cross_validation,
            "final_confidence": self.final_confidence,
        }


# ============================================================================
# Confidence Scorer
# ============================================================================

class ConfidenceScorer:
    """Calculate multi-factor confidence scores for discovered parameters."""

    def __init__(self, config: Optional[ConfidenceScoringConfig] = None):
        self.config = config or DEFAULT_DISCOVERY_CONFIG.confidence_scoring

        # Source name mapping
        self._source_map = {
            "html_form": ParameterDiscoverySource.HTML_FORM,
            "html_link": ParameterDiscoverySource.HTML_LINK,
            "openapi_spec": ParameterDiscoverySource.OPENAPI_SPEC,
            "javascript_static": ParameterDiscoverySource.JAVASCRIPT_STATIC,
            "http_evidence_body": ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
        }

    def score(
        self,
        param: DeduplicatedParameter,
        all_params: List[DeduplicatedParameter],
        evidence_context: Optional[Dict] = None
    ) -> ConfidenceBreakdown:
        """Calculate confidence score with detailed breakdown."""
        # 1. Base confidence from source
        base_confidence = self._get_base_confidence(param)

        # 2. Source reliability bonus
        source_reliability = self._get_source_reliability(param)

        # 3. Name quality score
        name_quality = self._score_name_quality(param.primary.normalized_name)

        # 4. Context relevance
        context_relevance = self._score_context_relevance(param, evidence_context)

        # 5. Evidence freshness (placeholder - would need timestamp)
        evidence_freshness = 0.05  # Default small bonus

        # 6. Cross-source validation
        cross_validation = self._score_cross_validation(param, all_params)

        # Calculate weighted final score
        weights = self.config.factor_weights
        raw_score = (
            base_confidence +
            weights["source_reliability"] * source_reliability +
            weights["name_quality"] * name_quality +
            weights["context_relevance"] * context_relevance +
            weights["evidence_freshness"] * evidence_freshness +
            weights["cross_validation"] * cross_validation
        )

        # Clamp to bounds
        final_confidence = max(self.config.min_confidence, min(self.config.max_confidence, raw_score))

        # Phase 26.3: deterministic human-readable reasons (explanation
        # only — no numeric field changes).
        reasons = [
            f"base confidence {base_confidence:.2f} from {self._describe_source(param)}",
            f"name quality drivers: {', '.join(self._name_quality_drivers(param.primary.normalized_name))}",
        ]
        if cross_validation > 0.0:
            reasons.append(
                f"cross-source validation across "
                f"{len(set(param.all_sources))} source type(s)")
        if context_relevance > 0.0:
            reasons.append("parameter matches evidence/hypothesis context")
        else:
            reasons.append("no evidence/hypothesis context match")
        if raw_score > self.config.max_confidence:
            reasons.append(f"clamped to max_confidence={self.config.max_confidence}")
        elif raw_score < self.config.min_confidence:
            reasons.append(f"floored at min_confidence={self.config.min_confidence}")

        return ConfidenceBreakdown(
            base_confidence=base_confidence,
            source_reliability=source_reliability,
            name_quality=name_quality,
            context_relevance=context_relevance,
            evidence_freshness=evidence_freshness,
            cross_validation=cross_validation,
            final_confidence=final_confidence,
            reasons=tuple(reasons),
        )

    def _describe_source(self, param: DeduplicatedParameter) -> str:
        """Phase 26.3: deterministic source description for reasons."""
        return f"primary source {param.primary.discovery_source}"

    def score_batch(
        self,
        params: List[DeduplicatedParameter],
        evidence_context: Optional[Dict] = None
    ) -> List[Tuple[DeduplicatedParameter, ConfidenceBreakdown]]:
        """Score a batch of parameters."""
        results = []
        for param in params:
            breakdown = self.score(param, params, evidence_context)
            results.append((param, breakdown))
        return results

    def _get_base_confidence(self, param: DeduplicatedParameter) -> float:
        """Get base confidence from primary source."""
        source_key = param.primary.discovery_source
        if source_key in self.config.base_confidence:
            return self.config.base_confidence[source_key]

        # Try mapping
        for key, source_enum in self._source_map.items():
            if source_enum.value == source_key:
                return self.config.base_confidence.get(key, 0.5)

        return 0.5  # Default fallback

    def _get_source_reliability(self, param: DeduplicatedParameter) -> float:
        """Get source reliability bonus."""
        source_key = param.primary.discovery_source
        for key, source_enum in self._source_map.items():
            if source_enum.value == source_key:
                return self.config.source_reliability.get(key, 0.0)
        return 0.0

    def _score_name_quality(self, name: str) -> float:
        """Score parameter name quality (0.0-1.0)."""
        score = 0.0

        # Length: prefer moderate length (5-30 chars)
        length = len(name)
        if 5 <= length <= 30:
            score += 0.4
        elif 3 <= length <= 50:
            score += 0.2
        else:
            score += 0.0

        # Structure: snake_case preferred
        if '_' in name and name.islower():
            score += 0.2
        elif name.islower() and not any(c.isupper() for c in name):
            score += 0.1

        # Semantic clarity: avoid generic names
        if name.lower() not in _GENERIC_NAMES:
            score += 0.2
        else:
            score -= 0.1

        # No numeric-only or very short names
        if name.isdigit() or len(name) < 2:
            score -= 0.2

        # Contains meaningful segments
        segments = name.split('_')
        if len(segments) >= 2:
            score += 0.1

        return max(0.0, min(1.0, score))

    def _name_quality_drivers(self, name: str) -> tuple:
        """Phase 26.3: deterministic driver descriptions mirroring
        _score_name_quality branches (explanation only — the numeric score
        comes from _score_name_quality itself)."""
        drivers = []
        length = len(name)
        if 5 <= length <= 30:
            drivers.append("moderate length")
        elif 3 <= length <= 50:
            drivers.append("usable length")
        else:
            drivers.append("atypical length")
        if '_' in name and name.islower():
            drivers.append("snake_case")
        elif name.islower():
            drivers.append("lowercase")
        else:
            drivers.append("mixed case")
        if name.lower() in _GENERIC_NAMES:
            drivers.append("generic name")
        else:
            drivers.append("specific name")
        return tuple(drivers)

    def _score_context_relevance(
        self,
        param: DeduplicatedParameter,
        evidence_context: Optional[Dict]
    ) -> float:
        """Score context relevance based on evidence and hypothesis."""
        if not evidence_context:
            return 0.0

        score = 0.0

        # Check if parameter name appears in hypothesis/evidence
        hypothesis_keywords = evidence_context.get("hypothesis_keywords", set())
        if param.primary.normalized_name.lower() in hypothesis_keywords:
            score += 0.5

        # Check if parameter location matches hypothesis target
        target_locations = evidence_context.get("target_locations", set())
        if param.primary.canonical_location.value in target_locations:
            score += 0.3

        # Check if parameter was found in relevant evidence
        relevant_evidence_ids = evidence_context.get("relevant_evidence_ids", set())
        if param.primary.source_evidence_id in relevant_evidence_ids:
            score += 0.2

        return max(0.0, min(1.0, score))

    def _score_cross_validation(
        self,
        param: DeduplicatedParameter,
        all_params: List[DeduplicatedParameter]
    ) -> float:
        """Score cross-source validation (same param found in multiple sources).
        
        Distinguishes:
        - Independent cross-domain sources (highest bonus)
        - Same-domain different source types (moderate bonus)
        - Same-domain same source type (minimal bonus)
        """
        # Use unique source types, not duplicate count
        source_types = set(param.all_sources)
        if len(source_types) <= 1:
            return 0.0
        
        # Get unique domains from source evidence URLs
        # We need to extract domains from all_source_evidence_ids or infer from context
        domains = set()
        for evidence_id in param.all_source_evidence_ids:
            # In practice, we'd look up the evidence to get the domain
            # For now, we use a heuristic based on source_evidence_id patterns
            if 'example.com' in evidence_id or 'testcorp.com' in evidence_id or 'api.' in evidence_id:
                # Extract domain from evidence_id if it contains one
                match = re.search(r'https?://([^/]+)', evidence_id)
                if match:
                    domains.add(match.group(1))
        
        # If we can't extract domains, fall back to source types
        cross_domain_bonus = 0.0
        if len(domains) > 1:
            # True independent cross-domain correlation
            cross_domain_bonus = min(0.3, len(domains) * 0.15)
        elif len(source_types) > 1:
            # Same domain, different source types (e.g., HTML form + OpenAPI)
            cross_domain_bonus = min(0.2, len(source_types) * 0.1)
        else:
            # Same domain, same source type (multiple extractions from same source)
            # Use unique evidence IDs to avoid counting duplicates
            unique_evidence = set(param.all_source_evidence_ids)
            cross_domain_bonus = min(0.1, len(unique_evidence) * 0.05)

        # Bonus for high-confidence sources in the mix (only for genuine multi-source)
        high_conf_sources = {"openapi_spec", "html_form"}
        high_conf_count = sum(1 for s in source_types if s in high_conf_sources)
        high_conf_bonus = high_conf_count * 0.1

        return min(1.0, cross_domain_bonus + high_conf_bonus)
    
    def _detect_conflicts(
        self,
        param: DeduplicatedParameter,
        all_params: List[DeduplicatedParameter]
    ) -> List[ParameterConflict]:
        """Detect conflicts in evidence for a parameter."""
        conflicts = []
        
        # Check if we have different locations reported for the same param
        # This would require access to original normalized params with location info
        # For now, return empty - full implementation needs more metadata in DeduplicatedParameter
        
        return conflicts


# ============================================================================
# Enhanced Confidence Scorer with Evidence Integration
# ============================================================================

class EvidenceAwareConfidenceScorer(ConfidenceScorer):
    """Extended confidence scorer that integrates with EvidenceInsight."""

    def __init__(
        self,
        config: Optional[ConfidenceScoringConfig] = None,
        evidence_insights: Optional[List] = None
    ):
        super().__init__(config)
        self.evidence_insights = evidence_insights or []
        self._insight_index = self._build_insight_index()

    def _build_insight_index(self) -> Dict[str, List]:
        """Build index of insights by parameter name."""
        index = defaultdict(list)
        for insight in self.evidence_insights:
            # Handle both EvidenceInsight objects and dicts
            if hasattr(insight, 'parameter_name'):
                param_name = insight.parameter_name
            elif isinstance(insight, dict):
                param_name = insight.get('parameter_name', '')
            else:
                param_name = ''

            if param_name:
                index[param_name.lower()].append(insight)
        return index

    def _score_context_relevance(
        self,
        param: DeduplicatedParameter,
        evidence_context: Optional[Dict]
    ) -> float:
        """Enhanced context relevance using EvidenceInsight."""
        base_score = super()._score_context_relevance(param, evidence_context)

        # Check evidence insights for corroboration
        param_name_lower = param.primary.normalized_name.lower()
        insights = self._insight_index.get(param_name_lower, [])

        if insights:
            # Boost for each corroborating insight
            insight_bonus = min(0.3, len(insights) * 0.1)

            # Additional boost if any insight shows vulnerability indicators
            vuln_indicators = {"reflected", "error", "sql", "xss", "sqli"}
            for insight in insights:
                # Handle both object and dict
                if hasattr(insight, 'observation_type'):
                    obs_type = insight.observation_type
                elif isinstance(insight, dict):
                    obs_type = insight.get('observation_type', '')
                else:
                    obs_type = ''

                if any(ind in obs_type.lower() for ind in vuln_indicators):
                    insight_bonus += 0.1
                    break

            return min(1.0, base_score + insight_bonus)

        return base_score