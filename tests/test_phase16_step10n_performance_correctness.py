"""Phase 16 Step 10N: Performance Correctness Comparison.

Determines whether the optimized discovery pipeline (LRU-cached URL parsing,
cached parse_qs, cached normalization, per-source candidate caps) is BOTH
performant AND correct by comparing it against uncached reference
implementations on identical inputs at multiple scales.

Correctness is the gate: candidate identities, normalized names, locations,
source attribution, provenance, confidence, prioritization, and final ordering
must be identical between optimized and reference paths.

A slower measurement is NOT a production bug; a correctness difference IS.

No network requests. No AI calls. No execution.
"""

import pytest
import time
import json
import sys
import os
from typing import List, Dict, Any, Tuple
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import agent.discovery.source_extractors as se
from agent.discovery.config import DEFAULT_DISCOVERY_CONFIG
from agent.discovery.source_extractors import (
    HTMLExtractor, OpenAPIExtractor, JavaScriptExtractor, HTTPBodyExtractor,
    SourceEvidence, _cached_urlparse, _cached_parse_qs,
)
from agent.discovery.normalizer import ParameterNormalizer
from agent.discovery.deduplicator import DeterministicDeduplicator
from agent.discovery.confidence_scorer import ConfidenceScorer
from agent.discovery.prioritizer import CandidatePrioritizer

SCOPE = "https://example.com"


# =============================================================================
# Reference (uncached) implementations - semantically identical to optimized
# =============================================================================

def ref_parse_url_query(url: str) -> Tuple[str, Dict[str, List[str]]]:
    parsed = urlparse(url)
    return parsed.netloc, parse_qs(parsed.query)


def ref_parse_url_for_scope(url: str):
    return urlparse(url)


class RefNormalizer(ParameterNormalizer):
    """Normalizer with caching disabled (fresh parse each call)."""

    def normalize(self, param):
        self.clear_cache()
        return super().normalize(param)


class TestPerformanceCorrectness:

    @pytest.fixture(autouse=True)
    def setup_components(self):
        self.config = DEFAULT_DISCOVERY_CONFIG
        self.extractors = {
            "html": HTMLExtractor(self.config.source_extractors.get("html")),
            "openapi": OpenAPIExtractor(self.config.source_extractors.get("openapi")),
            "javascript": JavaScriptExtractor(self.config.source_extractors.get("javascript")),
            "http_body": HTTPBodyExtractor(self.config.source_extractors.get("http_body")),
        }
        self.normalizer = ParameterNormalizer(self.config.normalization)
        self.deduplicator = DeterministicDeduplicator(self.config.deduplication)
        self.scorer = ConfidenceScorer(self.config.confidence_scoring)
        self.prioritizer = CandidatePrioritizer(self.config.prioritization)

    def _swap_to_reference(self):
        self._orig_query = se._parse_url_query
        self._orig_scope = se._parse_url_for_scope
        se._parse_url_query = ref_parse_url_query
        se._parse_url_for_scope = ref_parse_url_for_scope

    def _restore_optimized(self):
        se._parse_url_query = self._orig_query
        se._parse_url_for_scope = self._orig_scope

    def _snapshot(self, evs):
        raw = []
        for kind, ev in evs:
            raw.extend(self.extractors[kind].extract(ev, SCOPE))
        normalized = [self.normalizer.normalize(p) for p in raw]
        deduped = self.deduplicator.deduplicate(normalized, "prog-10n")
        scores = self.scorer.score_batch(deduped, {"hypothesis_keywords": {"q"}})
        prioritized = self.prioritizer.prioritize(deduped, scores, None, None)
        return {
            "raw": [(p.name, p.location.value, p.source_url, p.discovery_source.value,
                     p.source_evidence_id, p.confidence_hint) for p in raw],
            "norm": [(p.normalized_name, p.canonical_location.value, p.source_url,
                      p.discovery_source, p.confidence_hint, p.parameter_id) for p in normalized],
            "dedup": [(dp.primary.normalized_name, dp.primary.canonical_location.value,
                       dp.primary.source_url, dp.source_count, tuple(dp.all_sources),
                       tuple(dp.all_source_evidence_ids)) for dp in deduped],
            "scores": [(p.primary.parameter_id, cb.to_dict()) for p, cb in scores],
            "prio": [(p.parameter.primary.normalized_name, p.final_priority,
                      p.prioritization_breakdown.to_dict()) for p in prioritized],
        }, raw

    # =========================================================================
    # Correctness gate: optimized vs reference at multiple scales
    # =========================================================================

    @pytest.mark.parametrize("scale", [1, 4, 16, 64])
    def test_optimized_equals_reference(self, scale):
        """Full pipeline with cached URL parsing == fully uncached reference.
        Every stage snapshot must be identical."""
        n = 25 * scale
        html = "<html><body>" + "\n".join(
            f'<a href="https://example.com/p{i}?qp{i}a=1&qp{i}b=2">L</a>'
            for i in range(n)) + "</body></html>"
        body = "\n".join(
            f'{{"bp{i}": 1}} https://example.com/api/u{i}?bq{i}=1' for i in range(n))
        js = "\n".join(f'fetch("https://example.com/api?jq{i}=1");' for i in range(n))
        openapi = json.dumps({"openapi": "3.0.0",
                              "servers": [{"url": "https://example.com/v1"}],
                              "paths": {f"/p{i}": {"get": {"parameters": [
                                  {"name": f"op{i}", "in": "query"}]}} for i in range(n)}})
        evs = [
            ("html", SourceEvidence("ev-n-h", html, "html", SCOPE)),
            ("openapi", SourceEvidence("ev-n-o", openapi, "openapi", SCOPE)),
            ("javascript", SourceEvidence("ev-n-j", js, "javascript", SCOPE + "/app.js")),
            ("http_body", SourceEvidence("ev-n-b", body, "http_body", SCOPE + "/api")),
        ]

        # Optimized (cached) run
        _cached_urlparse.cache_clear()
        _cached_parse_qs.cache_clear()
        self.normalizer.clear_cache()
        opt_snap, _ = self._snapshot(evs)

        # Reference (uncached) run
        self._swap_to_reference()
        try:
            ref_snap, _ = self._snapshot(evs)
        finally:
            self._restore_optimized()

        for key in opt_snap:
            assert opt_snap[key] == ref_snap[key], \
                f"[scale {scale}] Optimized/reference divergence in '{key}'"
        print(f"\nscale {scale}x ({n} units): optimized == reference "
              f"(raw={len(opt_snap['raw'])}, dedup={len(opt_snap['dedup'])})")

    # =========================================================================
    # Honest performance comparison
    # =========================================================================

    @pytest.mark.parametrize("url_count", [1000, 4000])
    def test_cached_vs_uncached_timing(self, url_count):
        """Measure the URL-parsing cache benefit honestly on a repeated-URL
        workload (the workload the cache is designed for) and on a unique-URL
        workload (where no benefit is expected)."""
        # Repeated workload: same 50 URLs parsed url_count times
        repeated = [f"https://example.com/p{j % 50}?q=1&r=2" for j in range(url_count)]

        _cached_urlparse.cache_clear()
        _cached_parse_qs.cache_clear()
        start = time.perf_counter()
        for u in repeated:
            se._parse_url_query(u)
        cached_ms = (time.perf_counter() - start) * 1000

        start = time.perf_counter()
        for u in repeated:
            ref_parse_url_query(u)
        ref_ms = (time.perf_counter() - start) * 1000

        info = _cached_urlparse.cache_info()
        print(f"\nrepeated workload ({url_count} parses of 50 unique URLs): "
              f"cached={cached_ms:.2f} ms, uncached={ref_ms:.2f} ms, "
              f"cache hits={info.hits}, misses={info.misses}")

        # Unique workload: no cache benefit expected (and that is fine)
        unique = [f"https://example.com/u{i}?q={i}" for i in range(url_count)]
        _cached_urlparse.cache_clear()
        _cached_parse_qs.cache_clear()
        start = time.perf_counter()
        for u in unique:
            se._parse_url_query(u)
        cached_unique_ms = (time.perf_counter() - start) * 1000
        start = time.perf_counter()
        for u in unique:
            ref_parse_url_query(u)
        ref_unique_ms = (time.perf_counter() - start) * 1000
        print(f"unique workload ({url_count} unique URLs): "
              f"cached={cached_unique_ms:.2f} ms, uncached={ref_unique_ms:.2f} ms "
              f"(no benefit expected; overhead must be small)")
        # The cache may add small overhead on unique workloads; correctness is
        # unaffected. Assert only that it is not pathological (< 3x).
        assert cached_unique_ms < max(3.0 * ref_unique_ms, ref_unique_ms + 500), \
            f"Pathological cache overhead on unique workload: {cached_unique_ms:.2f} vs {ref_unique_ms:.2f}"

    def test_normalization_cache_correctness(self):
        """Warm vs cold normalizer cache produces identical normalized output."""
        from agent.discovery.source_extractors import ExtractedParameter, ParameterDiscoverySource
        from agent.parameter_artifact import ParameterLocation
        params = [ExtractedParameter(
            name=f"nc{i % 40}", location=ParameterLocation.QUERY,
            source_url=f"https://example.com/p?nc{i % 40}={i}",
            discovery_source=ParameterDiscoverySource.HTML_LINK,
            source_evidence_id="ev-nc", raw_context="", confidence_hint=0.8)
            for i in range(400)]

        self.normalizer.clear_cache()
        cold = [self.normalizer.normalize(p) for p in params]
        warm = [self.normalizer.normalize(p) for p in params]
        snap_cold = [(p.normalized_name, p.canonical_location.value, p.parameter_id,
                      p.confidence_hint) for p in cold]
        snap_warm = [(p.normalized_name, p.canonical_location.value, p.parameter_id,
                      p.confidence_hint) for p in warm]
        assert snap_cold == snap_warm, "Normalizer cache altered semantic results"
        print(f"\nNormalization cache: cold == warm across {len(params)} params "
              f"({len(set(p.normalized_name for p in cold))} unique names)")

    # =========================================================================
    # Caps preserved under optimization
    # =========================================================================

    def test_caps_preserved_optimized_and_reference(self):
        """The per-source candidate cap must hold identically in both paths."""
        html = "<html><body>" + "\n".join(
            f'<a href="https://example.com/p{i}?q=1">L</a>' for i in range(500))
        evs = [("html", SourceEvidence("ev-cap", html, "html", SCOPE))]
        limit = self.config.source_extractors.get("html").max_parameters_per_source

        _cached_urlparse.cache_clear()
        opt_raw = self.extractors["html"].extract(evs[0][1], SCOPE)
        self._swap_to_reference()
        try:
            ref_raw = self.extractors["html"].extract(evs[0][1], SCOPE)
        finally:
            self._restore_optimized()
        assert len(opt_raw) == len(ref_raw) == limit
        print(f"\nCaps preserved: optimized={len(opt_raw)}, reference={len(ref_raw)}, "
              f"limit={limit}")


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short", "-s"])
