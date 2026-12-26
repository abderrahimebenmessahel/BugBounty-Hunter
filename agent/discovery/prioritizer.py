"""Candidate Prioritizer for BugBounty-Hunter Discovery Intelligence Layer.

Deterministic prioritization of discovered parameters for test generation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Any
from collections import defaultdict

from agent.discovery.config import PrioritizationConfig, DEFAULT_DISCOVERY_CONFIG
from agent.discovery.deduplicator import DeduplicatedParameter
from agent.discovery.confidence_scorer import ConfidenceBreakdown
from agent.parameter_artifact import ParameterLocation
from agent.vulnerability_intelligence import VulnerabilityCategory
from agent.vulnerability_profile import VulnerabilityProfileRegistry


# ============================================================================
# Data Classes
# ============================================================================

@dataclass(frozen=True)
class PrioritizationBreakdown:
    """Detailed breakdown of prioritization score.

    Phase 26.3: ``reasons`` carries deterministic human-readable
    explanations for each factor (empty in legacy positional use). The
    numeric fields and to_dict() schema are unchanged."""
    hypothesis_relevance: float
    confidence: float
    attack_surface_breadth: float
    historical_yield: float
    composite_score: float
    reasons: tuple = ()

    def explain(self) -> str:
        """Deterministic one-line explanation of the priority score."""
        if self.reasons:
            return "; ".join(self.reasons)
        return "no explanation recorded"

    def to_dict(self) -> dict:
        return {
            "hypothesis_relevance": self.hypothesis_relevance,
            "confidence": self.confidence,
            "attack_surface_breadth": self.attack_surface_breadth,
            "historical_yield": self.historical_yield,
            "composite_score": self.composite_score,
        }


@dataclass
class PrioritizedParameter:
    """Parameter with prioritization metadata."""
    parameter: DeduplicatedParameter
    confidence_breakdown: ConfidenceBreakdown
    prioritization_breakdown: PrioritizationBreakdown
    final_priority: float

    def __lt__(self, other):
        # Sort by priority descending, then confidence descending
        if self.final_priority != other.final_priority:
            return self.final_priority > other.final_priority
        return self.parameter.primary.confidence_hint > other.parameter.primary.confidence_hint


# ============================================================================
# Prioritizer
# ============================================================================

class CandidatePrioritizer:
    """Prioritize discovered parameters for test generation."""

    def __init__(self, config: Optional[PrioritizationConfig] = None):
        self.config = config or DEFAULT_DISCOVERY_CONFIG.prioritization

    def prioritize(
        self,
        params: List[DeduplicatedParameter],
        confidence_scores: List[Tuple[DeduplicatedParameter, ConfidenceBreakdown]],
        hypothesis: Optional[Any] = None,  # VulnerabilityHypothesis
        evidence_insights: Optional[List[Any]] = None
    ) -> List[PrioritizedParameter]:
        """Prioritize parameters for a given hypothesis."""
        # Build lookup maps
        confidence_map = {p.primary.parameter_id: cb for p, cb in confidence_scores}

        # Build evidence context
        evidence_context = self._build_evidence_context(evidence_insights)

        # Build hypothesis context
        hypothesis_context = self._build_hypothesis_context(hypothesis)

        results = []
        for param in params:
            confidence_bd = confidence_map.get(param.primary.parameter_id)
            if not confidence_bd:
                continue

            # Calculate prioritization factors
            relevance = self._score_hypothesis_relevance(param, hypothesis, hypothesis_context)
            confidence = confidence_bd.final_confidence
            breadth = self._score_attack_surface_breadth(param, evidence_context)
            historical = self._score_historical_yield(param, evidence_insights)

            # Composite score
            weights = self.config.factor_weights
            composite = (
                weights["hypothesis_relevance"] * relevance +
                weights["confidence"] * confidence +
                weights["attack_surface_breadth"] * breadth +
                weights["historical_yield"] * historical
            )

            # Filter by minimum relevance threshold
            if relevance < self.config.min_relevance_threshold and relevance == 0.0:
                # Still include but with very low priority
                pass

            breakdown = PrioritizationBreakdown(
                hypothesis_relevance=relevance,
                confidence=confidence,
                attack_surface_breadth=breadth,
                historical_yield=historical,
                composite_score=composite,
                reasons=tuple(self._build_reasons(
                    param, relevance, breadth, historical, hypothesis_context)),
            )

            results.append(PrioritizedParameter(
                parameter=param,
                confidence_breakdown=confidence_bd,
                prioritization_breakdown=breakdown,
                final_priority=composite,
            ))

        # Sort: highest priority first, then highest confidence for tie-breaking
        results.sort(key=lambda p: (-p.final_priority, -p.parameter.primary.confidence_hint))

        return results

    def _build_evidence_context(self, evidence_insights: Optional[List[Any]]) -> Dict:
        """Build context from evidence insights."""
        if not evidence_insights:
            return {}

        param_observations = defaultdict(list)
        param_locations = defaultdict(set)
        param_evidence_ids = set()

        for insight in evidence_insights:
            # Handle both object and dict
            if hasattr(insight, 'parameter_name'):
                param_name = insight.parameter_name
                param_loc = getattr(insight, 'parameter_location', '')
                evidence_id = getattr(insight, 'evidence_result_id', '')
                obs_type = getattr(insight, 'observation_type', '')
            elif isinstance(insight, dict):
                param_name = insight.get('parameter_name', '')
                param_loc = insight.get('parameter_location', '')
                evidence_id = insight.get('evidence_result_id', '')
                obs_type = insight.get('observation_type', '')
            else:
                continue

            if param_name:
                param_observations[param_name.lower()].append(obs_type)
                if param_loc:
                    param_locations[param_name.lower()].add(param_loc)
                if evidence_id:
                    param_evidence_ids.add(evidence_id)

        return {
            "param_observations": param_observations,
            "param_locations": param_locations,
            "param_evidence_ids": param_evidence_ids,
        }

    def _build_hypothesis_context(self, hypothesis: Optional[Any]) -> Dict:
        """Build context from hypothesis."""
        if not hypothesis:
            return {}

        # Get hypothesis category
        category = getattr(hypothesis, 'category', None)
        if hasattr(category, 'value'):
            category = category.value

        # Category-specific target parameters
        category_targets = {
            "potential_xss_indicator": {
                "keywords": {"q", "query", "search", "term", "text", "input", "message",
                            "comment", "content", "name", "value", "data", "payload",
                            "keyword", "filter", "search", "find", "lookup"},
                "locations": {"query", "form", "json_body_reference"},
            },
            "potential_sqli_indicator": {
                "keywords": {"id", "query", "search", "filter", "where", "select",
                            "order", "limit", "offset", "page", "sort", "group",
                            "having", "union", "join", "table", "column"},
                "locations": {"query", "form", "path", "json_body_reference"},
            },
            "potential_ssrf_indicator": {
                "keywords": {"url", "uri", "link", "href", "target", "dest",
                            "destination", "redirect", "return", "next", "callback"},
                "locations": {"query", "form", "json_body_reference"},
            },
            "potential_open_redirect_indicator": {
                "keywords": {"url", "uri", "link", "href", "target", "dest",
                            "destination", "redirect", "return", "next", "callback",
                            "continue", "goto", "forward"},
                "locations": {"query", "form", "json_body_reference"},
            },
            "potential_xxe_indicator": {
                "keywords": {"xml", "data", "payload", "content", "body", "input",
                            "file", "document", "feed", "import"},
                "locations": {"form", "json_body_reference", "header_reference"},
            },
        }

        targets = category_targets.get(category, {"keywords": set(), "locations": set()})

        return {
            "category": category,
            "target_keywords": targets["keywords"],
            "target_locations": targets["locations"],
        }

    def _build_reasons(
        self,
        param: "DeduplicatedParameter",
        relevance: float,
        breadth: float,
        historical: float,
        hypothesis_context: Dict,
    ) -> list:
        """Phase 26.3: deterministic factor explanations (explanation only —
        the numeric scores come from the factor methods themselves)."""
        reasons = []
        category = hypothesis_context.get("category", "")
        name = param.primary.normalized_name.lower()
        location = param.primary.canonical_location.value
        target_keywords = hypothesis_context.get("target_keywords", set())
        target_locations = hypothesis_context.get("target_locations", set())

        if relevance <= 0.0:
            reasons.append(
                f"no keyword/location overlap with hypothesis {category!r}")
        elif relevance >= 1.0:
            reasons.append(
                f"name and location both match hypothesis {category!r}")
        else:
            matched_kw = any(kw in name for kw in target_keywords)
            reasons.append(
                f"name {'matches' if matched_kw else 'does not match'} "
                f"hypothesis keywords; location {location!r} "
                f"{'is' if location in target_locations else 'is not'} a target location")

        reasons.append(
            f"attack surface breadth {breadth:.2f} from "
            f"{param.source_count} source(s)")
        if historical > 0.0:
            reasons.append(
                f"prior evidence on this parameter raises historical yield to {historical:.2f}")
        else:
            reasons.append("no prior evidence for this parameter")
        return reasons

    def _score_hypothesis_relevance(
        self,
        param: DeduplicatedParameter,
        hypothesis: Optional[Any],
        hypothesis_context: Dict
    ) -> float:
        """Score parameter relevance to hypothesis (0.0-1.0)."""
        if not hypothesis or not hypothesis_context.get("target_keywords"):
            return 0.0

        target_keywords = hypothesis_context["target_keywords"]
        target_locations = hypothesis_context["target_locations"]

        name = param.primary.normalized_name.lower()
        location = param.primary.canonical_location.value

        # Check name match
        name_match = any(keyword in name for keyword in target_keywords)

        # Check location match
        location_match = location in target_locations

        if name_match and location_match:
            return 1.0
        elif name_match:
            return 0.7
        elif location_match:
            return 0.5
        else:
            return 0.0

    def _score_attack_surface_breadth(
        self,
        param: DeduplicatedParameter,
        evidence_context: Dict
    ) -> float:
        """Score attack surface breadth (0.0-1.0)."""
        # More sources = broader attack surface
        source_score = min(1.0, param.source_count * 0.2)

        # More evidence contexts = more entry points
        param_name = param.primary.normalized_name.lower()
        evidence_ids = evidence_context.get("param_evidence_ids", set())
        evidence_count = len(evidence_ids)
        evidence_score = min(1.0, evidence_count * 0.15)

        # Different locations for same parameter
        locations = evidence_context.get("param_locations", {}).get(param_name, set())
        location_score = min(1.0, len(locations) * 0.2)

        # Combine
        return max(source_score, evidence_score, location_score)

    def _score_historical_yield(
        self,
        param: DeduplicatedParameter,
        evidence_insights: Optional[List[Any]]
    ) -> float:
        """Score historical yield from previous evidence (0.0-1.0)."""
        if not evidence_insights:
            return 0.0

        param_name = param.primary.normalized_name.lower()
        yield_score = 0.0

        for insight in evidence_insights:
            # Handle both object and dict
            if hasattr(insight, 'parameter_name'):
                insight_name = insight.parameter_name
                assessment = getattr(insight, 'assessment_status', '')
                confidence = getattr(insight, 'observation_confidence', 0.0)
            elif isinstance(insight, dict):
                insight_name = insight.get('parameter_name', '')
                assessment = insight.get('assessment_status', '')
                confidence = insight.get('observation_confidence', 0.0)
            else:
                continue

            if insight_name and insight_name.lower() == param_name:
                # Boost for previous findings
                if assessment in {"potential", "confirmed"}:
                    yield_score += 0.4
                elif assessment == "needs_more_evidence":
                    yield_score += 0.2

                # Weight by confidence
                yield_score += confidence * 0.1

        return min(1.0, yield_score)

    def get_top_k(self, params: List[PrioritizedParameter], k: int) -> List[PrioritizedParameter]:
        """Get top K prioritized parameters."""
        return params[:k]

    def filter_by_priority(self, params: List[PrioritizedParameter], threshold: float) -> List[PrioritizedParameter]:
        """Filter parameters by priority threshold."""
        return [p for p in params if p.final_priority >= threshold]