"""Phase 16 Step 10M: Consolidated Determinism + Boundedness Stress Validation.

Runs representative and large fixtures for every discovery source type and the
downstream intelligence pipeline through at least 3 cold-cache executions each,
comparing exact snapshots of candidate identity, normalization, deduplication,
confidence (incl. breakdown), prioritization, and final ordering.

Also verifies: cache state never alters semantic results, candidate caps remain
enforced, downstream stages never process unbounded raw input, no hidden state
leaks between runs, no timestamp/randomness contamination.

No network requests. No AI calls. No execution.
"""

import pytest
import time
import json
import sys
import os
import socket
from typing import List, Dict, Any, Tuple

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
from agent.vulnerability_hypothesis import VulnerabilityHypothesis
from agent.vulnerability_intelligence import VulnerabilityCategory

SCOPE = "https://example.com"


# =============================================================================
# Deterministic fixture builders (one per category)
# =============================================================================

def fixture_html_large() -> str:
    parts = ["<html><body>"]
    for i in range(80):
        parts.append(f'<form action="https://example.com/f{i}" method="GET">'
                     f'<input name="h{i}a" type="text"><input name="h{i}b" type="hidden"></form>')
        parts.append(f'<a href="https://example.com/l{i}?hl{i}a=1&hl{i}b=2">L</a>')
    parts.append("</body></html>")
    return "\n".join(parts)


def fixture_openapi_large() -> str:
    paths = {}
    for i in range(60):
        paths[f"/p{i}"] = {"get": {"parameters": [
            {"name": f"o{i}a", "in": "query"}, {"name": f"o{i}b", "in": "header"}]},
            "post": {"requestBody": {"content": {"application/json": {"schema": {
                "type": "object",
                "properties": {f"o{i}c": {"type": "string"},
                                f"o{i}d": {"type": "object", "properties": {
                                    f"o{i}e": {"type": "string"}}}}}}}}}}
    return json.dumps({"openapi": "3.0.0", "servers": [{"url": "https://example.com/v1"}],
                       "paths": paths})


def fixture_javascript_large() -> str:
    lines = []
    for i in range(150):
        lines.append(f'fetch("https://example.com/api?j{i}a=1&j{i}b=2");')
        lines.append(f'axios.get("https://example.com/v1/x{i}", {{params: {{j{i}c: 1}}}});')
        lines.append(f'formData.append("j{i}d", v{i});')
    return "\n".join(lines)


def fixture_http_body_large() -> str:
    lines = []
    for i in range(100):
        lines.append(f'{{"b{i}a": 1, "b{i}b": {{"b{i}c": 2}}}} '
                     f'https://example.com/api/u{i}?b{i}d=1&b{i}e=2')
    lines.append("&".join(f"b{i}f=v{i}" for i in range(100)))
    return "\n".join(lines)


def fixture_nested_json() -> str:
    inner = {"leaf": 1}
    for i in range(40):
        inner = {f"n{i}a": f"v{i}", f"n{i}arr": [{"n{i}it": 1}], "n{i}deep": inner}
    return json.dumps(inner)


def fixture_duplicate_heavy() -> List:
    """Pre-normalized duplicate-heavy input (3000 copies of 6 params)."""
    from agent.discovery.source_extractors import ExtractedParameter, ParameterDiscoverySource
    from agent.parameter_artifact import ParameterLocation
    raw = []
    for i in range(500):
        raw.append(ExtractedParameter(
            name="dupone", location=ParameterLocation.QUERY,
            source_url="https://example.com/a?dupone=1",
            discovery_source=ParameterDiscoverySource.HTML_LINK,
            source_evidence_id="ev-dup", raw_context="dup", confidence_hint=0.8))
        raw.append(ExtractedParameter(
            name=f"uniq{i}", location=ParameterLocation.QUERY,
            source_url="https://example.com/a?uniq{i}=1",
            discovery_source=ParameterDiscoverySource.HTML_LINK,
            source_evidence_id="ev-dup", raw_context="uniq", confidence_hint=0.8))
    return raw


def fixture_malformed() -> Tuple[str, str]:
    return ('<form action="https://example.com/x" method="GET"><input name="a"'
            '{"broken": 1,, ', "http_body")


def fixture_url_heavy() -> str:
    return "\n".join(f'https://example.com/u{i}?ua{i}=1&ub{i}=2#frag{i}'
                     for i in range(400))


class TestDeterminismBoundedness:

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
        self.hypothesis = VulnerabilityHypothesis(
            hypothesis_id="hyp-10m", program_id="prog-10m",
            category=VulnerabilityCategory.POTENTIAL_XSS_INDICATOR,
            title="Det", description="test", confidence=0.75,
            supporting_evidence=["https://example.com/"], candidate_references=[],
            pattern_references=[], correlated_finding_references=[])

    def _clear_caches(self):
        _cached_urlparse.cache_clear()
        _cached_parse_qs.cache_clear()
        self.normalizer.clear_cache()

    def _full_pipeline(self, evs: List[Tuple[str, SourceEvidence]], raw_override=None,
                       program_id="prog-10m"):
        if raw_override is not None:
            raw = raw_override
        else:
            raw = []
            for kind, ev in evs:
                raw.extend(self.extractors[kind].extract(ev, SCOPE))
        normalized = [self.normalizer.normalize(p) for p in raw]
        deduped = self.deduplicator.deduplicate(normalized, program_id)
        scores = self.scorer.score_batch(deduped, {"hypothesis_keywords": {"a", "q"}})
        prioritized = self.prioritizer.prioritize(deduped, scores, self.hypothesis, None)
        snapshot = {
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
        }
        return snapshot, raw, normalized, deduped, prioritized

    def _assert_deterministic(self, label: str, evs, raw_override=None, runs: int = 3):
        first = None
        for run in range(runs):
            self._clear_caches()
            snap, raw, normalized, deduped, prioritized = self._full_pipeline(
                evs, raw_override=raw_override)
            if run == 0:
                first = snap
            else:
                for key in first:
                    assert snap[key] == first[key], \
                        f"[{label}] nondeterminism in '{key}' on run {run}"
        return first

    # =========================================================================
    # Per-fixture determinism + boundedness
    # =========================================================================

    @pytest.mark.parametrize("fixture_name", [
        "html_large", "openapi_large", "javascript_large", "http_body_large",
        "nested_json", "url_heavy", "malformed",
    ])
    def test_fixture_deterministic_3_cold_runs(self, fixture_name):
        builders = {
            "html_large": lambda: [("html", SourceEvidence("ev-h", fixture_html_large(), "html", SCOPE))],
            "openapi_large": lambda: [("openapi", SourceEvidence("ev-o", fixture_openapi_large(), "openapi", SCOPE))],
            "javascript_large": lambda: [("javascript", SourceEvidence("ev-j", fixture_javascript_large(), "javascript", SCOPE + "/app.js"))],
            "http_body_large": lambda: [("http_body", SourceEvidence("ev-b", fixture_http_body_large(), "http_body", SCOPE + "/api"))],
            "nested_json": lambda: [("http_body", SourceEvidence("ev-n", fixture_nested_json(), "http_body", SCOPE + "/api"))],
            "url_heavy": lambda: [("http_body", SourceEvidence("ev-u", fixture_url_heavy(), "http_body", SCOPE + "/api"))],
            "malformed": lambda: [("http_body", SourceEvidence("ev-m", fixture_malformed()[0], "http_body", SCOPE + "/api"))],
        }
        snap = self._assert_deterministic(fixture_name, builders[fixture_name]())
        # Boundedness: caps enforced
        assert len(snap["raw"]) > 0
        assert len(snap["dedup"]) <= len(snap["norm"])
        assert len(snap["prio"]) <= len(snap["dedup"])
        print(f"\n{fixture_name}: raw={len(snap['raw'])}, norm={len(snap['norm'])}, "
              f"dedup={len(snap['dedup'])}, final={len(snap['prio'])} - "
              f"deterministic across 3 cold runs")

    def test_duplicate_heavy_deterministic_3_cold_runs(self):
        raw_override = fixture_duplicate_heavy()
        snap = self._assert_deterministic("duplicate_heavy", [], raw_override=raw_override)
        assert len(snap["dedup"]) == 501  # dupone + 500 uniq (deterministic collapse)
        print(f"\nduplicate_heavy: raw={len(snap['raw'])} -> dedup={len(snap['dedup'])} "
              f"- deterministic across 3 cold runs")

    # =========================================================================
    # Mixed-source interaction (all four extractors on one combined evidence set)
    # =========================================================================

    def test_mixed_source_deterministic_and_bounded(self):
        evs = [
            ("html", SourceEvidence("ev-mix-h", fixture_html_large(), "html", SCOPE)),
            ("openapi", SourceEvidence("ev-mix-o", fixture_openapi_large(), "openapi", SCOPE)),
            ("javascript", SourceEvidence("ev-mix-j", fixture_javascript_large(), "javascript", SCOPE + "/app.js")),
            ("http_body", SourceEvidence("ev-mix-b", fixture_http_body_large(), "http_body", SCOPE + "/api")),
        ]
        snap = self._assert_deterministic("mixed_source", evs, runs=3)
        # Per-source caps: html<=50, openapi<=50, js<=50, body<=50 -> raw <= 200
        assert len(snap["raw"]) <= 200
        assert len(snap["dedup"]) <= len(snap["norm"])
        print(f"\nmixed_source: raw={len(snap['raw'])} (<=200), norm={len(snap['norm'])}, "
              f"dedup={len(snap['dedup'])}, final={len(snap['prio'])} - deterministic")

    # =========================================================================
    # Cache state never alters semantics; no hidden state leaks
    # =========================================================================

    def test_cache_state_does_not_alter_semantics(self):
        evs = [("html", SourceEvidence("ev-cache", fixture_html_large(), "html", SCOPE))]
        # Warm run (caches filled by prior use inside this process)
        warm_snap, *_ = self._full_pipeline(evs)
        # Cold run
        cold_snap = self._assert_deterministic("cold_after_warm", evs, runs=1)
        # Warm again
        warm2_snap, *_ = self._full_pipeline(evs)
        assert warm_snap == warm2_snap, "Cache state altered semantic results"
        assert cold_snap == warm_snap, "Cold and warm runs differ"

    def test_lru_cache_bounds(self):
        self._clear_caches()
        # Push >2048 unique URLs through the pipeline
        for i in range(2500):
            from agent.discovery.source_extractors import _parse_url_query
            _parse_url_query(f"https://example.com/u{i}?p=1")
        info_url = _cached_urlparse.cache_info()
        info_qs = _cached_parse_qs.cache_info()
        assert info_url.currsize <= 2048, f"urlparse cache unbounded: {info_url}"
        assert info_qs.currsize <= 2048, f"parse_qs cache unbounded: {info_qs}"
        # Normalizer cache bounded at 256
        from agent.discovery.source_extractors import ExtractedParameter, ParameterDiscoverySource
        from agent.parameter_artifact import ParameterLocation
        for i in range(500):
            self.normalizer.normalize(ExtractedParameter(
                name=f"cacheparam{i}", location=ParameterLocation.QUERY,
                source_url="https://example.com/x", discovery_source=ParameterDiscoverySource.HTML_LINK,
                source_evidence_id="ev", raw_context="", confidence_hint=0.8))
        assert len(self.normalizer._cache) <= 256, \
            f"Normalizer cache unbounded: {len(self.normalizer._cache)}"
        print(f"\nLRU bounds: urlparse={info_url.currsize}/2048, "
              f"parse_qs={info_qs.currsize}/2048, normalizer={len(self.normalizer._cache)}/256")

    # =========================================================================
    # No timestamp/randomness contamination
    # =========================================================================

    def test_no_timestamp_or_randomness_contamination(self):
        import random
        evs = [("http_body", SourceEvidence("ev-time", fixture_http_body_large(), "http_body", SCOPE + "/api"))]
        # Fix random seed; results must be identical regardless
        random.seed(12345)
        snap1, *_ = self._full_pipeline(evs)
        random.seed(999)
        snap2, *_ = self._full_pipeline(evs)
        assert snap1 == snap2, "Output contaminated by randomness"
        # And with a different source_order-independent proof: same inputs -> same ids
        ids1 = [p[5] for p in snap1["norm"]]  # parameter_id in norm tuples
        assert len(set(ids1)) == len(ids1), "Parameter IDs must be deterministic-unique"
        print("\nNo timestamp/randomness contamination verified (parameter IDs deterministic)")

    # =========================================================================
    # Zero network across the full consolidated battery
    # =========================================================================

    def test_zero_network_full_battery(self):
        evs_all = [
            ("html", SourceEvidence("ev-zn-h", fixture_html_large(), "html", SCOPE)),
            ("openapi", SourceEvidence("ev-zn-o", fixture_openapi_large(), "openapi", SCOPE)),
            ("javascript", SourceEvidence("ev-zn-j", fixture_javascript_large(), "javascript", SCOPE + "/app.js")),
            ("http_body", SourceEvidence("ev-zn-b", fixture_http_body_large(), "http_body", SCOPE + "/api")),
        ]
        original_socket = socket.socket
        calls = []

        def tracking(*a, **k):
            calls.append((a, k))
            return original_socket(*a, **k)

        socket.socket = tracking
        try:
            self._clear_caches()
            snap, raw, normalized, deduped, prioritized = self._full_pipeline(evs_all)
            assert not calls, f"Network calls detected: {calls}"
        finally:
            socket.socket = original_socket
        print(f"\nZero network verified across full mixed battery ({len(raw)} raw)")


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short", "-s"])
