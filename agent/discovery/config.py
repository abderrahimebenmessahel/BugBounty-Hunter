"""Discovery Configuration for BugBounty-Hunter Discovery Intelligence Layer.

Configuration classes for the enhanced parameter discovery pipeline.
All settings have safe defaults and are fully deterministic.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional


@dataclass(frozen=True)
class SourceExtractorConfig:
    """Configuration for a single source extractor."""
    enabled: bool = True
    max_parameters_per_source: int = 50
    timeout_seconds: float = 5.0
    # Source-specific options
    options: Dict[str, any] = field(default_factory=dict)


@dataclass(frozen=True)
class NormalizationConfig:
    """Configuration for parameter normalization."""
    enabled: bool = True
    strip_prefixes: FrozenSet[str] = frozenset({"data-", "aria-", "ng-", "v-", "x-", "on"})
    convert_case: str = "snake_case"  # "snake_case", "camelCase", "preserve"
    max_name_length: int = 128


@dataclass(frozen=True)
class DeduplicationConfig:
    """Configuration for deterministic deduplication."""
    enabled: bool = True
    # Key components: program_id, normalized_name, canonical_location, source_domain
    merge_strategy: str = "highest_confidence"  # "highest_confidence", "first_seen", "merge_all"
    max_merged_sources: int = 5


@dataclass(frozen=True)
class ConfidenceScoringConfig:
    """Configuration for multi-factor confidence scoring."""
    enabled: bool = True
    # Base confidence by source (preserves current values as baseline)
    base_confidence: Dict[str, float] = field(default_factory=lambda: {
        "openapi_spec": 1.0,
        "html_form": 0.9,
        "html_link": 0.8,
        "http_evidence_body": 0.7,
        "javascript_static": 0.6,
    })
    # Factor weights (must sum to 1.0)
    factor_weights: Dict[str, float] = field(default_factory=lambda: {
        "source_reliability": 0.30,
        "name_quality": 0.20,
        "context_relevance": 0.20,
        "evidence_freshness": 0.10,
        "cross_validation": 0.20,
    })
    # Source reliability bonuses
    source_reliability: Dict[str, float] = field(default_factory=lambda: {
        "openapi_spec": 0.0,   # Already at 1.0
        "html_form": 0.05,
        "html_link": 0.0,
        "http_evidence_body": 0.05,
        "javascript_static": 0.0,
    })
    # Minimum confidence floor
    min_confidence: float = 0.1
    # Maximum confidence ceiling
    max_confidence: float = 1.0


@dataclass(frozen=True)
class PrioritizationConfig:
    """Configuration for candidate prioritization."""
    enabled: bool = True
    # Priority factor weights (must sum to 1.0)
    factor_weights: Dict[str, float] = field(default_factory=lambda: {
        "hypothesis_relevance": 0.40,
        "confidence": 0.30,
        "attack_surface_breadth": 0.20,
        "historical_yield": 0.10,
    })
    # Minimum relevance threshold for inclusion
    min_relevance_threshold: float = 0.0


@dataclass(frozen=True)
class EvidenceAwareConfig:
    """Configuration for evidence-aware discovery."""
    enabled: bool = True
    confidence_boost: float = 0.15
    # Minimum observations required for corroboration
    min_corroborating_evidence: int = 1
    # Enable inference from evidence patterns
    infer_from_patterns: bool = True


@dataclass(frozen=True)
class PerformanceConfig:
    """Configuration for performance optimization."""
    # Pre-compile regex patterns
    precompile_patterns: bool = True
    # Stream processing threshold (bytes)
    stream_threshold_bytes: int = 102400  # 100KB
    # Maximum parameters per operation (hard limit)
    max_parameters_per_operation: int = 100
    # Early termination when limit reached
    early_termination: bool = True
    # LRU cache size for normalization
    normalization_cache_size: int = 256


@dataclass(frozen=True)
class ParallelismConfig:
    """Configuration for safe parallelism."""
    enabled: bool = True
    max_workers: int = 4
    max_workers_cap: int = 8
    # Timeout per source extraction task
    source_timeout_seconds: float = 5.0
    # Overall timeout for parallel batch
    batch_timeout_seconds: float = 30.0


@dataclass(frozen=True)
class DiscoveryConfig:
    """Master configuration for the discovery pipeline."""
    source_extractors: Dict[str, SourceExtractorConfig] = field(default_factory=lambda: {
        "html": SourceExtractorConfig(),
        "openapi": SourceExtractorConfig(),
        "javascript": SourceExtractorConfig(),
        "http_body": SourceExtractorConfig(),
    })
    normalization: NormalizationConfig = field(default_factory=NormalizationConfig)
    deduplication: DeduplicationConfig = field(default_factory=DeduplicationConfig)
    confidence_scoring: ConfidenceScoringConfig = field(default_factory=ConfidenceScoringConfig)
    prioritization: PrioritizationConfig = field(default_factory=PrioritizationConfig)
    evidence_aware: EvidenceAwareConfig = field(default_factory=EvidenceAwareConfig)
    performance: PerformanceConfig = field(default_factory=PerformanceConfig)
    parallelism: ParallelismConfig = field(default_factory=ParallelismConfig)

    @classmethod
    def default(cls) -> "DiscoveryConfig":
        """Get default configuration."""
        return cls()

    @classmethod
    def minimal(cls) -> "DiscoveryConfig":
        """Get minimal configuration (for testing/constrained environments)."""
        return cls(
            source_extractors={
                "html": SourceExtractorConfig(enabled=True, max_parameters_per_source=20),
                "openapi": SourceExtractorConfig(enabled=False),
                "javascript": SourceExtractorConfig(enabled=False),
                "http_body": SourceExtractorConfig(enabled=True, max_parameters_per_source=20),
            },
            performance=PerformanceConfig(max_parameters_per_operation=50),
            parallelism=ParallelismConfig(enabled=False),
        )


# Global default configuration instance
DEFAULT_DISCOVERY_CONFIG = DiscoveryConfig.default()
MINIMAL_DISCOVERY_CONFIG = DiscoveryConfig.minimal()