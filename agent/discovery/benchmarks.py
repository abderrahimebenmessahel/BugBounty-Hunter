"""Quality Benchmarks for BugBounty-Hunter Discovery Intelligence Layer.

Provides benchmarking and quality measurement for the discovery pipeline.
"""

from __future__ import annotations

import time
import statistics
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any, Callable
from collections import defaultdict

from agent.discovery.config import BenchmarkConfig, DEFAULT_DISCOVERY_CONFIG
from agent.discovery.deduplicator import DeduplicatedParameter
from agent.discovery.confidence_scorer import ConfidenceBreakdown
from agent.parameter_artifact import DiscoveredParameter, ParameterDiscoveryResult


# ============================================================================
# Data Classes
# ============================================================================

@dataclass
class DiscoveryBenchmarkResult:
    """Result of a discovery benchmark run."""
    # Timing
    total_time_ms: float
    extraction_time_ms: float
    normalization_time_ms: float
    deduplication_time_ms: float
    confidence_scoring_time_ms: float
    prioritization_time_ms: float
    
    # Counts
    input_sources: int
    raw_parameters_found: int
    normalized_parameters: int
    deduplicated_parameters: int
    final_parameters: int
    
    # Quality metrics
    avg_confidence: float
    confidence_distribution: Dict[str, int]  # buckets
    source_diversity: float  # 0-1, how many sources contributed
    location_coverage: Dict[str, int]
    
    # Performance
    params_per_second: float
    
    # Deduplication stats
    duplicates_removed: int
    merge_operations: int
    
    def to_dict(self) -> dict:
        return {
            "total_time_ms": self.total_time_ms,
            "extraction_time_ms": self.extraction_time_ms,
            "normalization_time_ms": self.normalization_time_ms,
            "deduplication_time_ms": self.deduplication_time_ms,
            "confidence_scoring_time_ms": self.confidence_scoring_time_ms,
            "prioritization_time_ms": self.prioritization_time_ms,
            "input_sources": self.input_sources,
            "raw_parameters_found": self.raw_parameters_found,
            "normalized_parameters": self.normalized_parameters,
            "deduplicated_parameters": self.deduplicated_parameters,
            "final_parameters": self.final_parameters,
            "avg_confidence": self.avg_confidence,
            "confidence_distribution": self.confidence_distribution,
            "source_diversity": self.source_diversity,
            "location_coverage": self.location_coverage,
            "params_per_second": self.params_per_second,
            "duplicates_removed": self.duplicates_removed,
            "merge_operations": self.merge_operations,
        }


@dataclass
class DiscoveryQualityReport:
    """Quality report for a discovery operation."""
    # Recall metrics (requires ground truth)
    recall: Optional[float] = None
    precision: Optional[float] = None
    f1_score: Optional[float] = None
    
    # Coverage metrics
    source_coverage: Dict[str, float] = field(default_factory=dict)  # source -> fraction of params
    location_coverage: Dict[str, float] = field(default_factory=dict)
    parameter_name_diversity: float = 0.0  # unique names / total params
    
    # Confidence calibration
    confidence_calibration: Dict[str, float] = field(default_factory=dict)  # bin -> actual positive rate
    
    # Provenance completeness
    provenance_complete: float = 0.0  # fraction with full provenance
    
    # Recommendations
    recommendations: List[str] = field(default_factory=list)
    
    def to_dict(self) -> dict:
        return {
            "recall": self.recall,
            "precision": self.precision,
            "f1_score": self.f1_score,
            "source_coverage": self.source_coverage,
            "location_coverage": self.location_coverage,
            "parameter_name_diversity": self.parameter_name_diversity,
            "confidence_calibration": self.confidence_calibration,
            "provenance_complete": self.provenance_complete,
            "recommendations": self.recommendations,
        }


# ============================================================================
# Benchmark Runner
# ============================================================================

class DiscoveryBenchmarks:
    """Run benchmarks on the discovery pipeline."""
    
    def __init__(self, config: Optional[BenchmarkConfig] = None):
        self.config = config or DEFAULT_DISCOVERY_CONFIG.benchmarks
    
    def run_benchmark(
        self,
        extract_fn: Callable,
        normalize_fn: Callable,
        deduplicate_fn: Callable,
        score_fn: Callable,
        prioritize_fn: Optional[Callable] = None,
        test_inputs: List[Dict[str, Any]] = None,
    ) -> DiscoveryBenchmarkResult:
        """Run a full benchmark of the discovery pipeline."""
        
        if test_inputs is None:
            test_inputs = self.config.sample_test_inputs
        
        # Track timing
        timing = defaultdict(float)
        
        all_raw_params = []
        all_normalized = []
        
        # Time extraction
        start = time.perf_counter()
        for test_input in test_inputs:
            raw_params = extract_fn(test_input)
            all_raw_params.extend(raw_params)
        timing["extraction"] = (time.perf_counter() - start) * 1000
        
        # Time normalization
        start = time.perf_counter()
        for param in all_raw_params:
            normalized = normalize_fn(param)
            all_normalized.append(normalized)
        timing["normalization"] = (time.perf_counter() - start) * 1000
        
        # Time deduplication
        start = time.perf_counter()
        deduplicated = deduplicate_fn(all_normalized)
        timing["deduplication"] = (time.perf_counter() - start) * 1000
        
        # Time confidence scoring
        start = time.perf_counter()
        confidence_scores = score_fn(deduplicated)
        timing["confidence_scoring"] = (time.perf_counter() - start) * 1000
        
        # Time prioritization (optional)
        timing["prioritization"] = 0.0
        if prioritize_fn:
            start = time.perf_counter()
            prioritized = prioritize_fn(deduplicated, confidence_scores)
            timing["prioritization"] = (time.perf_counter() - start) * 1000
        else:
            prioritized = deduplicated
        
        total_time = sum(timing.values())
        
        # Calculate quality metrics
        avg_confidence = statistics.mean([c.final_confidence for _, c in confidence_scores]) if confidence_scores else 0.0
        
        # Confidence distribution
        conf_dist = defaultdict(int)
        for _, cb in confidence_scores:
            if cb.final_confidence >= 0.8:
                conf_dist["high"] += 1
            elif cb.final_confidence >= 0.5:
                conf_dist["medium"] += 1
            else:
                conf_dist["low"] += 1
        
        # Source diversity
        sources = set()
        for param in prioritized:
            for src in param.primary.discovery_source:
                if hasattr(src, 'value'):
                    sources.add(src.value)
                else:
                    sources.add(str(src))
        source_diversity = len(sources) / 5.0  # 5 possible sources max
        
        # Location coverage
        loc_cov = defaultdict(int)
        for param in prioritized:
            loc = param.primary.location.value if hasattr(param.primary.location, 'value') else str(param.primary.location)
            loc_cov[loc] += 1
        
        # Deduplication stats
        duplicates_removed = len(all_normalized) - len(deduplicated)
        
        return DiscoveryBenchmarkResult(
            total_time_ms=total_time,
            extraction_time_ms=timing["extraction"],
            normalization_time_ms=timing["normalization"],
            deduplication_time_ms=timing["deduplication"],
            confidence_scoring_time_ms=timing["confidence_scoring"],
            prioritization_time_ms=timing["prioritization"],
            input_sources=len(test_inputs),
            raw_parameters_found=len(all_raw_params),
            normalized_parameters=len(all_normalized),
            deduplicated_parameters=len(deduplicated),
            final_parameters=len(prioritized),
            avg_confidence=avg_confidence,
            confidence_distribution=dict(conf_dist),
            source_diversity=min(1.0, source_diversity),
            location_coverage=dict(loc_cov),
            params_per_second=(len(prioritized) / (total_time / 1000)) if total_time > 0 else 0,
            duplicates_removed=duplicates_removed,
            merge_operations=0,  # Would need tracking in deduplicator
        )
    
    def evaluate_quality(
        self,
        discovered: List[DiscoveredParameter],
        ground_truth: Optional[List[DiscoveredParameter]] = None,
    ) -> DiscoveryQualityReport:
        """Evaluate quality of discovered parameters against ground truth."""
        report = DiscoveryQualityReport()
        
        if ground_truth:
            # Calculate recall, precision, F1
            disc_names = {p.parameter_name.lower() for p in discovered}
            truth_names = {p.parameter_name.lower() for p in ground_truth}
            
            if truth_names:
                tp = len(disc_names & truth_names)
                fp = len(disc_names - truth_names)
                fn = len(truth_names - disc_names)
                
                precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
                recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
                f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
                
                report.precision = precision
                report.recall = recall
                report.f1_score = f1
        
        # Source coverage
        if discovered:
            source_counts = defaultdict(int)
            for p in discovered:
                source_counts[p.discovery_source.value] += 1
            total = len(discovered)
            for source, count in source_counts.items():
                report.source_coverage[source] = count / total
        
        # Location coverage
        if discovered:
            loc_counts = defaultdict(int)
            for p in discovered:
                loc_counts[p.location.value] += 1
            total = len(discovered)
            for loc, count in loc_counts.items():
                report.location_coverage[loc] = count / total
        
        # Parameter name diversity
        if discovered:
            unique_names = len(set(p.parameter_name.lower() for p in discovered))
            report.parameter_name_diversity = unique_names / len(discovered)
        
        # Provenance completeness
        if discovered:
            complete = sum(1 for p in discovered if p.source_evidence_id and p.source_url and p.discovery_rationale)
            report.provenance_complete = complete / len(discovered)
        
        # Recommendations
        if report.recall is not None and report.recall < 0.7:
            report.recommendations.append("Low recall: consider adding more extraction sources or lowering confidence thresholds")
        if report.precision is not None and report.precision < 0.5:
            report.recommendations.append("Low precision: consider stricter filtering or higher confidence thresholds")
        if report.provenance_complete < 0.9:
            report.recommendations.append("Incomplete provenance: ensure all discovery paths populate provenance fields")
        if report.source_coverage.get("html_form", 0) < 0.1:
            report.recommendations.append("Low HTML form coverage: verify HTML evidence is being collected")
        if report.source_coverage.get("openapi_spec", 0) < 0.05:
            report.recommendations.append("Low OpenAPI coverage: check for OpenAPI specs in evidence")
        
        return report
    
    def check_performance_thresholds(
        self,
        result: DiscoveryBenchmarkResult,
    ) -> List[str]:
        """Check if performance meets thresholds, return violations."""
        violations = []
        
        if result.total_time_ms > self.config.max_total_time_ms:
            violations.append(f"Total time {result.total_time_ms:.0f}ms exceeds threshold {self.config.max_total_time_ms}ms")
        
        if result.extraction_time_ms > self.config.max_extraction_time_ms:
            violations.append(f"Extraction time {result.extraction_time_ms:.0f}ms exceeds threshold {self.config.max_extraction_time_ms}ms")
        
        if result.params_per_second < self.config.min_params_per_second:
            violations.append(f"Throughput {result.params_per_second:.0f} params/s below threshold {self.config.min_params_per_second}")
        
        return violations
    
    def check_quality_thresholds(
        self,
        report: DiscoveryQualityReport,
    ) -> List[str]:
        """Check if quality meets thresholds, return violations."""
        violations = []
        
        if report.recall is not None and report.recall < self.config.min_recall:
            violations.append(f"Recall {report.recall:.2f} below threshold {self.config.min_recall}")
        
        if report.precision is not None and report.precision < self.config.min_precision:
            violations.append(f"Precision {report.precision:.2f} below threshold {self.config.min_precision}")
        
        if report.provenance_complete < self.config.min_provenance_complete:
            violations.append(f"Provenance completeness {report.provenance_complete:.2f} below threshold {self.config.min_provenance_complete}")
        
        return violations


# ============================================================================
# Synthetic Test Data Generators
# ============================================================================

def generate_synthetic_html_forms(count: int = 10) -> List[Dict[str, Any]]:
    """Generate synthetic HTML forms for benchmarking."""
    import random
    form_names = ["search", "login", "register", "contact", "feedback", "checkout", "filter", "settings", "profile", "upload"]
    inputs = ["q", "query", "search", "email", "password", "username", "name", "message", "subject", "category", "sort", "filter", "page", "limit"]
    
    tests = []
    for i in range(count):
        num_forms = random.randint(1, 3)
        forms_html = ""
        for _ in range(num_forms):
            action = f"/api/{random.choice(form_names)}"
            method = random.choice(["GET", "POST"])
            num_inputs = random.randint(1, 5)
            form_fields = ""
            for _ in range(num_inputs):
                field = random.choice(inputs)
                form_fields += f'<input name="{field}" type="text">'
            forms_html += f'<form action="{action}" method="{method}">{form_fields}</form>'
        
        tests.append({"html": forms_html})
    
    return tests


def generate_synthetic_openapi(count: int = 5) -> List[Dict[str, Any]]:
    """Generate synthetic OpenAPI specs for benchmarking."""
    import random
    paths = ["/users", "/products", "/orders", "/search", "/reports", "/settings"]
    params = ["id", "name", "email", "status", "page", "limit", "sort", "filter", "category", "date_from", "date_to"]
    
    tests = []
    for _ in range(count):
        spec = {
            "openapi": "3.0.0",
            "servers": [{"url": "https://api.example.com/v1"}],
            "paths": {}
        }
        for _ in range(random.randint(3, 8)):
            path = random.choice(paths) + "/{" + random.choice(["id", "slug"]) + "}"
            methods = {}
            for method in random.sample(["get", "post", "put", "delete"], random.randint(1, 3)):
                method_params = []
                for _ in range(random.randint(0, 4)):
                    param = random.choice(params)
                    param_in = random.choice(["query", "path", "header"])
                    method_params.append({"name": param, "in": param_in, "schema": {"type": "string"}})
                methods[method] = {"parameters": method_params}
            spec["paths"][path] = methods
        tests.append({"openapi": spec})
    
    return tests


def generate_synthetic_javascript(count: int = 5) -> List[Dict[str, Any]]:
    """Generate synthetic JavaScript for benchmarking."""
    import random
    patterns = [
        "fetch('/api/search?q=' + query)",
        "new URLSearchParams({q: searchTerm, page: pageNum})",
        "axios.get('/api/users', {params: {id: userId}})",
        "$.ajax({url: '/api/data', data: {filter: activeFilter}})",
    ]
    
    tests = []
    for _ in range(count):
        num_patterns = random.randint(2, 5)
        js = "\n".join(random.choices(patterns, k=num_patterns))
        tests.append({"javascript": js})
    
    return tests


def generate_synthetic_http_bodies(count: int = 5) -> List[Dict[str, Any]]:
    """Generate synthetic HTTP response bodies for benchmarking."""
    import random
    bodies = [
        '{"results": [{"id": 1, "name": "test"}], "next": "/api/items?page=2&limit=10"}',
        '<a href="/search?q=term&sort=name">Link</a>',
        'window.location = "/dashboard?user=123&token=abc"',
        '{"data": {"items": [], "meta": {"page": 1, "per_page": 20}}}',
    ]
    
    tests = []
    for _ in range(count):
        tests.append({"http_body": random.choice(bodies)})
    
    return tests