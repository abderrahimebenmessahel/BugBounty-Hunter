"""Phase 16 Step 10J: Duplicate-Heavy Scalability Adversarial Validation.

Stresses the complete discovery pipeline with extreme duplicate-heavy inputs:
same parameter repeated hundreds to thousands of times, within one source and
across all four sources, at scale points 1x-32x and beyond.

Verifies: duplicates do not inflate confidence, duplicate evidence does not
count as independent evidence, provenance survives merges (bounded by
max_merged_sources=5), source_count semantics, determinism, distinct-parameter
integrity, candidate caps, and bounded downstream work.

No network requests. No AI calls. No execution.
"""

import pytest
import time
import sys
import os
import socket
import tracemalloc
from typing import List, Dict, Any, Tuple
from collections import defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from agent.discovery.config import DEFAULT_DISCOVERY_CONFIG
from agent.discovery.source_extractors import (
    HTMLExtractor, OpenAPIExtractor, JavaScriptExtractor, HTTPBodyExtractor,
    SourceEvidence, _cached_urlparse, _cached_parse_qs,
)
from agent.discovery.normalizer import ParameterNormalizer
from agent.discovery.deduplicator import DeterministicDeduplicator
from agent.discovery.confidence_scorer import ConfidenceScorer
from agent.discovery.prioritizer import CandidatePrioritizer
from agent.parameter_artifact import ParameterLocation
from agent.vulnerability_hypothesis import VulnerabilityHypothesis
from agent.vulnerability_intelligence import VulnerabilityCategory


# =============================================================================
# Deterministic duplicate-heavy fixtures
# =============================================================================

def html_with_repeated_param(repetitions: int, param: str = "dupq") -> str:
    """One HTML document repeating the same query param `repetitions` times."""
    links = [f'<a href="https://example.com/p?{param}=v{i}&uq{i}=1">L{i}</a>'
             for i in range(repetitions)]
    return "<html><body>" + "\n".join(links) + "</body></html>"


def multi_source_param_evidence() -> List[Tuple[str, SourceEvidence]]:
    """The same parameter name in all four discovery sources (different extractors)."""
    html = ('<form action="https://example.com/a" method="GET">'
            '<input name="sharedparam" type="text"></form>')
    openapi = ('{"openapi": "3.0.0", "servers": [{"url": "https://example.com/v1"}],'
               ' "paths": {"/shared": {"get": {"parameters": ['
               '{"name": "sharedparam", "in": "query", "schema": {"type": "string"}}]}}}}')
    javascript = 'fetch("https://example.com/api?sharedparam=1");'
    http_body = 'see https://example.com/api/shared?sharedparam=2'
    return [
        ("html", SourceEvidence("ev-html", html, "html", "https://example.com")),
        ("openapi", SourceEvidence("ev-openapi", openapi, "openapi", "https://example.com")),
        ("javascript", SourceEvidence("ev-js", javascript, "javascript", "https://example.com/app.js")),
        ("http_body", SourceEvidence("ev-body", http_body, "http_body", "https://example.com/api")),
    ]


SIMILAR_NAMES = ["user_id", "user_id2", "id", "identifier", "token", "access_token"]


def html_with_similar_names() -> str:
    """Similar-but-distinct names that must never merge."""
    inputs = "".join(f'<input name="{n}" type="text">' for n in SIMILAR_NAMES)
    return f'<form action="https://example.com/s" method="GET">{inputs}</form>'


# =============================================================================
# Test class
# =============================================================================

class TestDuplicateHeavyScalability:

    @pytest.fixture(autouse=True)
    def setup_components(self):
        self.config = DEFAULT_DISCOVERY_CONFIG
        self.html_extractor = HTMLExtractor(self.config.source_extractors.get("html"))
        self.openapi_extractor = OpenAPIExtractor(self.config.source_extractors.get("openapi"))
        self.js_extractor = JavaScriptExtractor(self.config.source_extractors.get("javascript"))
        self.http_extractor = HTTPBodyExtractor(self.config.source_extractors.get("http_body"))
        self.normalizer = ParameterNormalizer(self.config.normalization)
        self.deduplicator = DeterministicDeduplicator(self.config.deduplication)
        self.confidence_scorer = ConfidenceScorer(self.config.confidence_scoring)
        self.prioritizer = CandidatePrioritizer(self.config.prioritization)
        self.max_merged_sources = self.config.deduplication.max_merged_sources
        self.html_limit = self.config.source_extractors.get("html").max_parameters_per_source

        self.hypothesis = VulnerabilityHypothesis(
            hypothesis_id="hyp-10j", program_id="prog-10j",
            category=VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR,
            title="Dup Heavy", description="test", confidence=0.75,
            supporting_evidence=["https://example.com/"], candidate_references=[],
            pattern_references=[], correlated_finding_references=[])

    def _clear_caches(self):
        _cached_urlparse.cache_clear()
        _cached_parse_qs.cache_clear()
        self.normalizer.clear_cache()

    def _normalize_extracted(self, extracted) -> List:
        return [self.normalizer.normalize(p) for p in extracted]

    # =========================================================================
    # 1. Same parameter repeated inside one source (extraction-level caps)
    # =========================================================================

    @pytest.mark.parametrize("repetitions", [100, 1000, 5000])
    def test_same_param_repeated_single_source(self, repetitions):
        """Thousands of identical declarations in one HTML evidence: extraction
        capped per source; dedup collapses; confidence NOT inflated."""
        self._clear_caches()
        html = html_with_repeated_param(repetitions)
        evidence = SourceEvidence("ev-dup", html, "html", "https://example.com")
        raw = self.html_extractor.extract(evidence, "https://example.com")
        assert len(raw) <= self.html_limit, \
            f"Per-source cap violated: {len(raw)} > {self.html_limit}"

        normalized = self._normalize_extracted(raw)
        deduped = self.deduplicator.deduplicate(normalized, "prog-10j")

        # dupq repeats every iteration -> exactly one merged group for dupq.
        # Each link yields 2 params (dupq + uq{i}); cap 50 -> 25 links extracted.
        dupq = [dp for dp in deduped if dp.primary.normalized_name == "dupq"]
        assert len(dupq) == 1, "Repeated param must collapse to one dedup group"
        dp = dupq[0]
        expected_dupq_merges = min(repetitions, self.html_limit // 2)
        assert dp.source_count == expected_dupq_merges, \
            f"source_count should equal merged copies: {dp.source_count} != {expected_dupq_merges}"
        # Provenance lists bounded by max_merged_sources (by-design boundedness)
        assert len(dp.all_sources) <= self.max_merged_sources
        assert len(dp.all_source_evidence_ids) <= self.max_merged_sources
        assert len(dp.all_raw_contexts) <= self.max_merged_sources
        assert all(e == "ev-dup" for e in dp.all_source_evidence_ids)

        # Confidence: duplicates are NOT independent evidence
        evidence_context = {"hypothesis_keywords": {"q", "id"}}
        scores = self.confidence_scorer.score_batch(deduped, evidence_context)
        for _, cb in scores:
            assert cb.cross_validation <= 1.0
            assert 0.0 <= cb.final_confidence <= 1.0
        dupq_score = next(cb.final_confidence for p, cb in scores
                          if p.primary.normalized_name == "dupq")
        # Same-source duplicates: source_types set has size 1 -> cross_validation 0
        dupq_breakdown = next(cb for p, cb in scores
                              if p.primary.normalized_name == "dupq")
        assert dupq_breakdown.cross_validation == 0.0, \
            "Same-source duplicates must not produce cross-validation bonus"
        print(f"\n{repetitions} reps: raw={len(raw)} (cap {self.html_limit}), "
              f"dedup={len(deduped)}, dupq source_count={dp.source_count}, "
              f"provenance<={self.max_merged_sources}, confidence={dupq_score:.3f}, cross=0.0")

    # =========================================================================
    # 2-4. Pipeline-level duplicate explosion (replicated normalized params)
    # =========================================================================

    @pytest.mark.parametrize("dup_factor", [1, 2, 4, 8, 16, 32, 100, 500])
    def test_duplicate_explosion_pipeline(self, dup_factor):
        """Replicated normalized params (established benchmark methodology):
        dedup collapses to the unique set; latency scales with input; confidence
        invariant to duplicate count; deterministic across cold runs."""
        base_html = html_with_repeated_param(10)
        evidence = SourceEvidence("ev-pipe", base_html, "html", "https://example.com")
        self._clear_caches()
        raw = self.html_extractor.extract(evidence, "https://example.com")
        base_normalized = self._normalize_extracted(raw)
        unique_count = len({(p.normalized_name, p.canonical_location.value,
                             self._domain(p.source_url)) for p in base_normalized})

        replicated = base_normalized * dup_factor
        start = time.perf_counter()
        deduped = self.deduplicator.deduplicate(replicated, "prog-10j")
        dedup_ms = (time.perf_counter() - start) * 1000

        assert len(deduped) == unique_count, \
            f"Duplicates must collapse to unique set: {len(deduped)} != {unique_count}"

        # Confidence invariance: 1 copy vs dup_factor copies -> identical breakdown
        evidence_context = {"hypothesis_keywords": {"dupq", "id"}}
        scores_many = self.confidence_scorer.score_batch(deduped, evidence_context)
        single = self.deduplicator.deduplicate(base_normalized, "prog-10j")
        scores_one = self.confidence_scorer.score_batch(single, evidence_context)
        by_name_many = {p.primary.normalized_name: cb.to_dict() for p, cb in scores_many}
        by_name_one = {p.primary.normalized_name: cb.to_dict() for p, cb in scores_one}
        for name in by_name_one:
            assert by_name_many[name] == by_name_one[name], \
                f"Confidence changed with duplicate count for '{name}'"

        # source_count must scale exactly: compute per-name base merge counts at
        # factor 1, then expect base * dup_factor. Provenance lists bounded.
        single = self.deduplicator.deduplicate(base_normalized, "prog-10j")
        base_counts = {dp.primary.normalized_name: dp.source_count for dp in single}
        for dp in deduped:
            name = dp.primary.normalized_name
            assert dp.source_count == base_counts[name] * dup_factor, \
                f"source_count for '{name}': {dp.source_count} != {base_counts[name]}*{dup_factor}"
            assert len(dp.all_sources) <= self.max_merged_sources

        # Deterministic ordering: sorted by (name, location, domain)
        keys = [(dp.primary.normalized_name, dp.primary.canonical_location.value)
                for dp in deduped]
        assert keys == sorted(keys)
        print(f"\ndup_factor {dup_factor}: in={len(replicated)}, dedup={len(deduped)} "
              f"in {dedup_ms:.2f} ms; confidence identical to single-copy")

    def _domain(self, url: str) -> str:
        from agent.discovery.source_extractors import _parse_url_for_scope
        return _parse_url_for_scope(url).netloc

    def test_duplicate_explosion_10k_stress(self):
        """10,000 duplicated normalized params: bounded time, exact collapse."""
        base_html = html_with_repeated_param(10)
        evidence = SourceEvidence("ev-10k", base_html, "html", "https://example.com")
        self._clear_caches()
        base_normalized = self._normalize_extracted(
            self.html_extractor.extract(evidence, "https://example.com"))
        replicated = base_normalized * 1000  # 10K-scale depending on base size

        tracemalloc.start()
        start = time.perf_counter()
        deduped = self.deduplicator.deduplicate(replicated, "prog-10j")
        elapsed = (time.perf_counter() - start) * 1000
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        unique_count = len({(p.normalized_name, p.canonical_location.value,
                             self._domain(p.source_url)) for p in base_normalized})
        assert len(deduped) == unique_count
        assert elapsed < 10000, f"10K dedup took {elapsed:.0f} ms"
        print(f"\n10K stress: in={len(replicated)} -> dedup={len(deduped)} "
              f"in {elapsed:.2f} ms, peak mem {peak/1024:.0f} KB")

    # =========================================================================
    # 5-6. Cross-source duplicates + genuine diversity mixed with massive dups
    # =========================================================================

    def test_cross_source_duplicates_and_diversity(self):
        """Same param in all 4 sources, each massively duplicated: cross-source
        diversity recognized via unique types; duplicates add nothing."""
        self._clear_caches()
        extracted = []
        for kind, ev in multi_source_param_evidence():
            if kind == "html":
                extracted.extend(self.html_extractor.extract(ev, "https://example.com"))
            elif kind == "openapi":
                extracted.extend(self.openapi_extractor.extract(ev, "https://example.com"))
            elif kind == "javascript":
                extracted.extend(self.js_extractor.extract(ev, "https://example.com"))
            elif kind == "http_body":
                extracted.extend(self.http_extractor.extract(ev, "https://example.com"))

        normalized = self._normalize_extracted(extracted)
        # Massive same-source duplication on top of genuine diversity
        normalized = normalized + normalized * 200

        deduped = self.deduplicator.deduplicate(normalized, "prog-10j")
        shared = [dp for dp in deduped if dp.primary.normalized_name == "sharedparam"
                  and dp.primary.canonical_location == ParameterLocation.QUERY]
        assert shared, "sharedparam QUERY group missing"
        dp = shared[0]
        types_in_provenance = set(dp.all_sources)
        assert len(types_in_provenance) >= 2, \
            f"Cross-source diversity must survive merges: {dp.all_sources}"

        evidence_context = {"hypothesis_keywords": {"sharedparam"}}
        scores = self.confidence_scorer.score_batch(deduped, evidence_context)
        cb = next(cb for p, cb in scores
                  if p.primary.normalized_name == "sharedparam"
                  and p.primary.canonical_location == ParameterLocation.QUERY)
        # Bounded bonus despite 200x duplication
        assert cb.cross_validation <= 0.4 + 1e-9, \
            f"Cross-validation bonus must stay bounded: {cb.cross_validation}"
        assert 0.0 <= cb.final_confidence <= 1.0
        # Same confidence as the same diversity WITHOUT the duplication
        deduped_nodup = self.deduplicator.deduplicate(
            self._normalize_extracted(extracted), "prog-10j")
        scores_nodup = self.confidence_scorer.score_batch(deduped_nodup, evidence_context)
        cb_nodup = next(cb for p, cb in scores_nodup
                        if p.primary.normalized_name == "sharedparam"
                        and p.primary.canonical_location == ParameterLocation.QUERY)
        assert cb.to_dict() == cb_nodup.to_dict(), \
            "Massive duplication must not change confidence vs genuine diversity"
        print(f"\nCross-source: source_count={dp.source_count}, types={types_in_provenance}, "
              f"cross={cb.cross_validation:.2f}, confidence={cb.final_confidence:.3f} "
              f"(identical with/without 200x duplication)")

    # =========================================================================
    # 7-9. Distinct entities must not merge
    # =========================================================================

    def test_different_locations_remain_distinct(self):
        """Same param name in QUERY and FORM stays two groups."""
        html = ('<a href="https://example.com/x?duploc=1">a</a>'
                '<form action="https://example.com/y" method="POST">'
                '<input name="duploc" type="text"></form>')
        evidence = SourceEvidence("ev-loc", html, "html", "https://example.com")
        self._clear_caches()
        normalized = self._normalize_extracted(
            self.html_extractor.extract(evidence, "https://example.com"))
        deduped = self.deduplicator.deduplicate(normalized, "prog-10j")
        duploc = [dp for dp in deduped if dp.primary.normalized_name == "duploc"]
        locations = {dp.primary.canonical_location for dp in duploc}
        assert len(duploc) == 2 and locations == {ParameterLocation.QUERY, ParameterLocation.FORM}, \
            f"Different locations must remain distinct: {locations}"

    def test_different_domains_remain_distinct(self):
        """Same param name+location on two domains stays two groups."""
        html = ('<a href="https://example.com/a?dom=1">a</a>'
                '<a href="https://other.com/b?dom=2">b</a>')
        evidence = SourceEvidence("ev-dom", html, "html", "https://example.com")
        self._clear_caches()
        normalized = self._normalize_extracted(
            self.html_extractor.extract(evidence, "https://example.com"))
        deduped = self.deduplicator.deduplicate(normalized, "prog-10j")
        doms = [dp for dp in deduped if dp.primary.normalized_name == "dom"]
        domains = {self._domain(dp.primary.source_url) for dp in doms}
        assert len(doms) == 2 and domains == {"example.com", "other.com"}, \
            f"Different domains must remain distinct: {domains}"

    def test_similar_but_distinct_names(self):
        """user_id / user_id2 / id / identifier / token / access_token all distinct."""
        html = html_with_similar_names()
        evidence = SourceEvidence("ev-sim", html, "html", "https://example.com")
        self._clear_caches()
        normalized = self._normalize_extracted(
            self.html_extractor.extract(evidence, "https://example.com"))
        deduped = self.deduplicator.deduplicate(normalized, "prog-10j")
        names = {dp.primary.normalized_name for dp in deduped}
        for n in SIMILAR_NAMES:
            assert n in names, f"Similar-but-distinct name lost: {n}"
        assert len(names) == len(SIMILAR_NAMES), \
            f"Distinct names falsely merged: {names}"
        # And with heavy duplication they still stay distinct
        deduped_dups = self.deduplicator.deduplicate(normalized * 100, "prog-10j")
        names_dups = {dp.primary.normalized_name for dp in deduped_dups}
        assert names_dups == names, "Duplication must not merge distinct names"

    # =========================================================================
    # Determinism (3 cold runs at major scales) + prioritization determinism
    # =========================================================================

    @pytest.mark.parametrize("dup_factor", [1, 32, 500])
    def test_determinism_cold_runs(self, dup_factor):
        base_html = html_with_repeated_param(10)
        evidence = SourceEvidence("ev-det", base_html, "html", "https://example.com")
        first = None
        for run in range(3):
            self._clear_caches()
            raw = self.html_extractor.extract(evidence, "https://example.com")
            normalized = self._normalize_extracted(raw) * dup_factor
            deduped = self.deduplicator.deduplicate(normalized, "prog-10j")
            evidence_context = {"hypothesis_keywords": {"dupq", "uq"}}
            scores = self.confidence_scorer.score_batch(deduped, evidence_context)
            prioritized = self.prioritizer.prioritize(deduped, scores, self.hypothesis, None)
            snapshot = {
                "dedup": [(dp.primary.normalized_name, dp.primary.canonical_location.value,
                           dp.source_count, tuple(dp.all_sources)) for dp in deduped],
                "scores": [(p.primary.parameter_id, cb.to_dict()) for p, cb in scores],
                "prio": [(p.parameter.primary.normalized_name, p.final_priority,
                          p.prioritization_breakdown.to_dict()) for p in prioritized],
            }
            if run == 0:
                first = snapshot
            else:
                for key in snapshot:
                    assert snapshot[key] == first[key], \
                        f"Nondeterminism in '{key}' run {run} (dup_factor={dup_factor})"

    def test_zero_network(self):
        html = html_with_repeated_param(200)
        evidence = SourceEvidence("ev-net", html, "html", "https://example.com")
        original_socket = socket.socket
        calls = []

        def tracking(*a, **k):
            calls.append((a, k))
            return original_socket(*a, **k)

        socket.socket = tracking
        try:
            self._clear_caches()
            raw = self.html_extractor.extract(evidence, "https://example.com")
            deduped = self.deduplicator.deduplicate(self._normalize_extracted(raw), "prog-10j")
            self.confidence_scorer.score_batch(deduped, {"hypothesis_keywords": {"q"}})
            assert not calls, f"Network calls detected: {calls}"
        finally:
            socket.socket = original_socket
        print("\nZero network verified across duplicate-heavy pipeline")


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short", "-s"])
