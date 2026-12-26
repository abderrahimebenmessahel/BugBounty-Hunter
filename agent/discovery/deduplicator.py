"""Deterministic Deduplicator for BugBounty-Hunter Discovery Intelligence Layer.

Provides deterministic deduplication of discovered parameters with configurable merge strategies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple, Any
from collections import defaultdict

from agent.discovery.config import DeduplicationConfig, DEFAULT_DISCOVERY_CONFIG
from agent.discovery.normalizer import NormalizedParameter
from agent.parameter_artifact import ParameterLocation
from agent.discovery.source_extractors import _parse_url_for_scope


# ============================================================================
# Data Classes
# ============================================================================

@dataclass(frozen=True)
class DeduplicationKey:
    """Immutable deduplication key."""
    program_id: str
    normalized_name: str
    canonical_location: str  # ParameterLocation.value
    source_domain: str

    def __hash__(self):
        return hash((self.program_id, self.normalized_name, self.canonical_location, self.source_domain))

    def __eq__(self, other):
        if not isinstance(other, DeduplicationKey):
            return False
        return (self.program_id == other.program_id and
                self.normalized_name == other.normalized_name and
                self.canonical_location == other.canonical_location and
                self.source_domain == other.source_domain)


@dataclass
class DeduplicatedParameter:
    """Parameter after deduplication with merged metadata."""
    # Core parameter (use highest confidence as primary)
    primary: NormalizedParameter

    # Merged metadata
    all_sources: List[str] = field(default_factory=list)  # DiscoverySource values
    all_source_evidence_ids: List[str] = field(default_factory=list)
    all_raw_contexts: List[str] = field(default_factory=list)
    max_confidence_hint: float = 0.0
    source_count: int = 1

    # Provenance
    merge_notes: str = ""

    def __post_init__(self):
        self.max_confidence_hint = max(p.confidence_hint for p in [self.primary] if p)
        self.source_count = len(self.all_sources) if self.all_sources else 1


# ============================================================================
# Deduplicator
# ============================================================================

class DeterministicDeduplicator:
    """Deterministic deduplication with configurable merge strategies."""

    def __init__(self, config: Optional[DeduplicationConfig] = None):
        self.config = config or DEFAULT_DISCOVERY_CONFIG.deduplication

    def deduplicate(
        self,
        params: List[NormalizedParameter],
        program_id: str
    ) -> List[DeduplicatedParameter]:
        """Deduplicate parameters using deterministic keys."""
        if not self.config.enabled:
            # Return as-is, wrapped in DeduplicatedParameter
            return [
                DeduplicatedParameter(
                    primary=p,
                    all_sources=[p.discovery_source],
                    all_source_evidence_ids=[p.source_evidence_id],
                    all_raw_contexts=[p.raw_context],
                    max_confidence_hint=p.confidence_hint,
                    source_count=1,
                )
                for p in params
            ]

        # Group by deduplication key
        groups: Dict[DeduplicationKey, List[NormalizedParameter]] = defaultdict(list)

        for param in params:
            key = self._make_key(param, program_id)
            groups[key].append(param)

        # Merge each group
        result = []
        for key, group in groups.items():
            merged = self._merge_group(key, group)
            result.append(merged)

        # Sort deterministically: by normalized_name, then canonical_location, then source_domain
        result.sort(key=lambda p: (
            p.primary.normalized_name,
            p.primary.canonical_location.value,
            _parse_url_for_scope(p.primary.source_url).netloc
        ))

        return result

    def _make_key(self, param: NormalizedParameter, program_id: str) -> DeduplicationKey:
        """Create deduplication key from parameter."""
        domain = _parse_url_for_scope(param.source_url).netloc
        return DeduplicationKey(
            program_id=program_id,
            normalized_name=param.normalized_name,
            canonical_location=param.canonical_location.value,
            source_domain=domain,
        )

    def _merge_group(self, key: DeduplicationKey, group: List[NormalizedParameter]) -> DeduplicatedParameter:
        """Merge a group of duplicate parameters."""
        if len(group) == 1:
            p = group[0]
            return DeduplicatedParameter(
                primary=p,
                all_sources=[p.discovery_source],
                all_source_evidence_ids=[p.source_evidence_id],
                all_raw_contexts=[p.raw_context],
                max_confidence_hint=p.confidence_hint,
                source_count=1,
            )

        # Sort by confidence hint descending, then by source priority
        source_priority = {
            "openapi_spec": 5,
            "html_form": 4,
            "html_link": 3,
            "http_evidence_body": 2,
            "javascript_static": 1,
        }

        group.sort(key=lambda p: (
            -p.confidence_hint,
            -source_priority.get(p.discovery_source, 0),
            p.source_evidence_id,  # Deterministic tiebreaker
        ))

        primary = group[0]

        if self.config.merge_strategy == "highest_confidence":
            # Use highest confidence as primary, merge metadata
            merged = DeduplicatedParameter(
                primary=primary,
                all_sources=[p.discovery_source for p in group],
                all_source_evidence_ids=[p.source_evidence_id for p in group],
                all_raw_contexts=[p.raw_context for p in group],
                max_confidence_hint=primary.confidence_hint,
                source_count=len(group),
                merge_notes=f"Merged {len(group)} duplicates; kept highest confidence ({primary.confidence_hint:.2f})"
            )
        elif self.config.merge_strategy == "first_seen":
            # Use first seen (by source_evidence_id) as primary
            group.sort(key=lambda p: p.source_evidence_id)
            primary = group[0]
            merged = DeduplicatedParameter(
                primary=primary,
                all_sources=[p.discovery_source for p in group],
                all_source_evidence_ids=[p.source_evidence_id for p in group],
                all_raw_contexts=[p.raw_context for p in group],
                max_confidence_hint=primary.confidence_hint,
                source_count=len(group),
                merge_notes=f"Merged {len(group)} duplicates; kept first seen"
            )
        else:  # "merge_all" - combine all info into primary
            # Create a synthetic primary with combined info
            merged = DeduplicatedParameter(
                primary=primary,
                all_sources=[p.discovery_source for p in group],
                all_source_evidence_ids=[p.source_evidence_id for p in group],
                all_raw_contexts=[p.raw_context for p in group],
                max_confidence_hint=max(p.confidence_hint for p in group),
                source_count=len(group),
                merge_notes=f"Merged {len(group)} duplicates; combined metadata"
            )

        # Limit merged sources if configured. Selection preserves legitimate
        # source diversity: one entry per distinct discovery_source first (in
        # the deterministic confidence order), then remaining slots by the same
        # order. Without this, heavy duplication of one high-confidence source
        # type would crowd all other source types out of the bounded provenance.
        if merged.source_count > self.config.max_merged_sources:
            limit = self.config.max_merged_sources
            selected_idx: List[int] = []
            seen_types: List[str] = []
            for i, src in enumerate(merged.all_sources):
                if src not in seen_types:
                    seen_types.append(src)
                    selected_idx.append(i)
                    if len(selected_idx) == limit:
                        break
            if len(selected_idx) < limit:
                for i in range(len(merged.all_sources)):
                    if len(selected_idx) == limit:
                        break
                    if i not in selected_idx:
                        selected_idx.append(i)
            selected_idx.sort()
            merged.all_sources = [merged.all_sources[i] for i in selected_idx]
            merged.all_source_evidence_ids = [merged.all_source_evidence_ids[i] for i in selected_idx]
            merged.all_raw_contexts = [merged.all_raw_contexts[i] for i in selected_idx]
            merged.merge_notes += f" (diversity-preserving selection of {limit} sources)"

        return merged

    def get_duplicate_groups(
        self,
        params: List[NormalizedParameter],
        program_id: str
    ) -> Dict[DeduplicationKey, List[NormalizedParameter]]:
        """Get duplicate groups for analysis (does not merge)."""
        groups: Dict[DeduplicationKey, List[NormalizedParameter]] = defaultdict(list)
        for param in params:
            key = self._make_key(param, program_id)
            groups[key].append(param)
        return {k: v for k, v in groups.items() if len(v) > 1}