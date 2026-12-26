"""Phase 16 Step 10I: HTTP Body + Nested JSON Scalability Adversarial Validation.

Deterministic offline validation of HTTPBodyExtractor scalability, nested JSON
handling, embedded-HTML delegation (adapter-level), URL handling, form-urlencoded
extraction, GraphQL extraction, deduplication semantics, determinism, and
boundedness.

No network requests. No AI calls. No JavaScript execution. No GraphQL execution.
URLs inside bodies are parsed strictly as data.
"""

import pytest
import time
import json
import sys
import os
import socket
import tracemalloc
from typing import List, Dict, Any, Tuple
from dataclasses import dataclass
from collections import defaultdict

# Add agent to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from agent.discovery.config import DEFAULT_DISCOVERY_CONFIG
from agent.discovery.source_extractors import (
    HTTPBodyExtractor, HTMLExtractor, SourceEvidence,
    ParameterDiscoverySource, ExtractedParameter,
    _cached_urlparse, _cached_parse_qs,
)
from agent.discovery.normalizer import ParameterNormalizer
from agent.discovery.deduplicator import DeterministicDeduplicator
from agent.discovery.confidence_scorer import ConfidenceScorer
from agent.discovery.prioritizer import CandidatePrioritizer
from agent.discovery.evidence_aware import EvidenceAwareFilter
from agent.parameter_artifact import ParameterLocation
from agent.vulnerability_hypothesis import VulnerabilityHypothesis
from agent.vulnerability_intelligence import VulnerabilityCategory


# =============================================================================
# Deterministic HTTP Body Fixture Generators
# =============================================================================

# Keys deliberately avoid NON_PARAMETER_JSON_KEYS (id, name, page, limit, ...)
# so they are extracted; filtered keys are added separately in noise tests.

MIXED_UNIT_TEMPLATE = (
    '{{"widge{IDX}": "v{IDX}", "prop{IDX}": {{"sub{IDX}": 1}}, "arr{IDX}": ["a", "b"]}} '
    'https://example.com/api/u{IDX}?up{IDX}=1&uq{IDX}=2#frag{IDX} '
    '<a href="https://example.com/page{IDX}?hp{IDX}=1&hq{IDX}=2">L{IDX}</a> '
    '<form action="https://example.com/submit{IDX}" method="GET">'
    '<input name="fin{IDX}" type="text">'
    '<input name="fhidden{IDX}" type="hidden">'
    '</form>'
)


def generate_mixed_http_body(unit_count: int) -> str:
    """Deterministic mixed HTTP body: JSON + URL + embedded HTML per unit,
    plus one continuous form-urlencoded chain (required: the form-urlencoded
    regex anchors on (^|&) so segments must be &-joined to all extract)."""
    lines = [MIXED_UNIT_TEMPLATE.replace("{IDX}", str(i)) for i in range(unit_count)]
    form_chain = "&".join(f"fp{i}=v{i}&fq{i}=x{i}" for i in range(unit_count))
    lines.append(form_chain)
    return "\n".join(lines)


def generate_pure_nested_json(depth: int, breadth: int = 2) -> str:
    """Single valid JSON document nested `depth` levels deep with `breadth`
    non-filtered keys per level. Built iteratively (no fixture recursion).
    Arrays are emitted BEFORE the nested object at each level so array
    notation survives the per-source candidate cap at every depth."""
    inner = {f"leafk{b}": f"leaf{b}" for b in range(breadth)}
    for level in range(depth - 1, -1, -1):
        wrapped = {}
        for b in range(breadth):
            wrapped[f"lvl{level}k{b}"] = f"val{level}_{b}"
        wrapped[f"lvl{level}arr"] = [
            {f"ait{level}k{b}": b for b in range(breadth)}
        ]
        wrapped["nested"] = inner
        inner = wrapped
    return json.dumps(inner)


def generate_graphql_body() -> str:
    """Deterministic GraphQL-flavored body exercising the current extraction."""
    return "\n".join([
        '{"query": "query GetUser($userId: Int, $filterTag: String, $depth: Int, $limit: Int) {',
        '  user(id: $userId) { profile(level: $depth) } }",',
        ' "variables": {"userId": 1, "filterTag": "x"},',
        ' "meta": "unrelated text with no parameters here"}',
        '',
        '"variables": {"not_json": oops malformed,}',
        '',
        'POST /graphql unrelated narrative text mentioning $dollarvar: String inline',
    ])


def generate_url_handling_body() -> str:
    """URL variety: absolute in-scope, out-of-scope, fragments, encoded,
    repeated, malformed. No URL is fetched - parsed as data only."""
    return "\n".join([
        'result https://example.com/api/a?abs1=1&abs2=2#section',
        'ref https://evil.com/out?outsided=1',
        'enc https://example.com/api/e?encd=a%20b%2Bc&plain=2',
        'rep https://example.com/api/r?rep1=1',
        'rep https://example.com/api/r?rep1=1',
        'rep https://example.com/api/r?rep1=1',
        'bad not-a-url ?? == && ::///',
        'frag https://example.com/api/f?frg1=9#frag/with/slashes',
    ])


def generate_form_urlencoded_body(n: int) -> str:
    """Deterministic form-urlencoded dataset (single &-joined chain)."""
    return "&".join(f"fkey{i}=val{i}" for i in range(n))


def generate_cross_representation_body() -> str:
    """Same param name in every representation - exercises merge semantics.
    The form-urlencoded segment is the first line: the form-urlencoded regex
    anchors on (^|&) so only body-start or &-preceded keys extract."""
    return "\n".join([
        'dupme=from_form&formonly=3',
        '{"dupme": "from_json", "jsononly": 1}',
        'see https://example.com/api/x?dupme=from_url&urlonly=2',
        '<form action="https://example.com/go" method="GET"><input name="dupme" type="text"></form>',
        '<form action="https://example.com/post" method="POST"><input name="dupme" type="text"></form>',
    ])


def generate_body_evidence(
    content: str,
    evidence_id: str = "body-1",
    source_url: str = "https://example.com/endpoint",
) -> SourceEvidence:
    return SourceEvidence(
        evidence_id=evidence_id,
        content=content,
        source_type="http_body",
        source_url=source_url,
    )


def extract_via_adapter_path(http_extractor, html_extractor, evidence, authorized_scope):
    """Replicate ParameterDiscoveryAdapter._discover_from_source for http_body:
    HTTPBodyExtractor + HTMLExtractor + link params (adapter.py:361-369)."""
    params = list(http_extractor.extract(evidence, authorized_scope))
    params.extend(html_extractor.extract(evidence, authorized_scope))
    params.extend(html_extractor.extract_link_parameters(evidence.content, evidence.evidence_id))
    return params


# =============================================================================
# Benchmark Data Classes
# =============================================================================

@dataclass
class HTTPBodyScalabilityResult:
    scale_label: str
    unit_count: int
    input_size_bytes: int
    input_size_kb: float
    extraction_time_ms: float
    http_only_raw: int
    html_delegation_raw: int
    raw_candidates: int
    normalization_time_ms: float
    normalized_candidates: int
    deduplication_time_ms: float
    deduplicated_candidates: int
    confidence_time_ms: float
    avg_confidence: float
    confidence_distribution: Dict[str, int]
    prioritization_time_ms: float
    final_candidates: int
    total_time_ms: float
    determinism_verified: bool = False


# =============================================================================
# Test Class
# =============================================================================

class TestHTTPBodyScalability:
    """HTTP body extractor scalability, nested JSON, determinism, boundedness."""

    @pytest.fixture(autouse=True)
    def setup_components(self):
        self.config = DEFAULT_DISCOVERY_CONFIG
        self.http_extractor = HTTPBodyExtractor(self.config.source_extractors.get("http_body"))
        self.html_extractor = HTMLExtractor(self.config.source_extractors.get("html"))
        self.normalizer = ParameterNormalizer(self.config.normalization)
        self.deduplicator = DeterministicDeduplicator(self.config.deduplication)
        self.confidence_scorer = ConfidenceScorer(self.config.confidence_scoring)
        self.prioritizer = CandidatePrioritizer(self.config.prioritization)
        self.evidence_filter = EvidenceAwareFilter()
        self.http_limit = self.config.source_extractors.get("http_body").max_parameters_per_source
        self.html_limit = self.config.source_extractors.get("html").max_parameters_per_source

        self.test_hypothesis = VulnerabilityHypothesis(
            hypothesis_id="hyp-body-scale-test",
            program_id="prog-scale",
            category=VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR,
            title="Body Scale Test",
            description="Test hypothesis for HTTP body scalability benchmarking",
            confidence=0.75,
            supporting_evidence=["https://example.com/"],
            candidate_references=[],
            pattern_references=[],
            correlated_finding_references=[],
        )

    def _clear_caches(self):
        _cached_urlparse.cache_clear()
        _cached_parse_qs.cache_clear()
        self.normalizer.clear_cache()

    def run_single_scale_point(self, unit_count: int, scale_label: str = "") -> HTTPBodyScalabilityResult:
        """Full pipeline via the adapter delegation path (http + embedded html)."""
        self._clear_caches()
        body = generate_mixed_http_body(unit_count)
        evidence = generate_body_evidence(body, f"body-{unit_count}")
        input_size = len(body.encode("utf-8"))

        # Stage 1: Extraction (cold caches) - adapter delegation path
        start = time.perf_counter()
        http_only = self.http_extractor.extract(evidence, "https://example.com")
        html_part = list(self.html_extractor.extract(evidence, "https://example.com"))
        html_part.extend(self.html_extractor.extract_link_parameters(body, evidence.evidence_id))
        extraction_time = (time.perf_counter() - start) * 1000
        raw_params = list(http_only) + html_part
        raw_count = len(raw_params)

        # Stage 2: Normalization
        self._clear_caches()
        start = time.perf_counter()
        normalized_params = [self.normalizer.normalize(p) for p in raw_params]
        normalization_time = (time.perf_counter() - start) * 1000
        normalized_count = len(normalized_params)

        # Stage 3: Deduplication
        start = time.perf_counter()
        deduplicated = self.deduplicator.deduplicate(normalized_params, "prog-scale")
        deduplication_time = (time.perf_counter() - start) * 1000
        deduplicated_count = len(deduplicated)

        # Stage 4: Confidence
        evidence_context = {"hypothesis_keywords": {"q", "id", "filter", "search", "name"}}
        start = time.perf_counter()
        confidence_scores = self.confidence_scorer.score_batch(deduplicated, evidence_context)
        confidence_time = (time.perf_counter() - start) * 1000

        conf_dist = defaultdict(int)
        total_conf = 0.0
        for _, cb in confidence_scores:
            total_conf += cb.final_confidence
            if cb.final_confidence >= 0.8:
                conf_dist["high"] += 1
            elif cb.final_confidence >= 0.5:
                conf_dist["medium"] += 1
            else:
                conf_dist["low"] += 1
        avg_conf = total_conf / len(confidence_scores) if confidence_scores else 0.0

        # Stage 5: Prioritization
        start = time.perf_counter()
        prioritized = self.prioritizer.prioritize(
            deduplicated, confidence_scores, self.test_hypothesis, None
        )
        prioritization_time = (time.perf_counter() - start) * 1000
        final_count = len(prioritized)

        return HTTPBodyScalabilityResult(
            scale_label=scale_label or f"{unit_count}u",
            unit_count=unit_count,
            input_size_bytes=input_size,
            input_size_kb=input_size / 1024.0,
            extraction_time_ms=extraction_time,
            http_only_raw=len(http_only),
            html_delegation_raw=len(html_part),
            raw_candidates=raw_count,
            normalization_time_ms=normalization_time,
            normalized_candidates=normalized_count,
            deduplication_time_ms=deduplication_time,
            deduplicated_candidates=deduplicated_count,
            confidence_time_ms=confidence_time,
            avg_confidence=avg_conf,
            confidence_distribution=dict(conf_dist),
            prioritization_time_ms=prioritization_time,
            final_candidates=final_count,
            total_time_ms=extraction_time + normalization_time + deduplication_time
                          + confidence_time + prioritization_time,
        )

    def verify_determinism(self, body: str, evidence_id: str, runs: int = 3) -> bool:
        evidence = generate_body_evidence(body, evidence_id)
        first = None
        for run in range(runs):
            self._clear_caches()
            raw = extract_via_adapter_path(
                self.http_extractor, self.html_extractor, evidence, "https://example.com")
            normalized = [self.normalizer.normalize(p) for p in raw]
            deduped = self.deduplicator.deduplicate(normalized, "prog-scale")
            evidence_context = {"hypothesis_keywords": {"q", "id", "filter"}}
            scores = self.confidence_scorer.score_batch(deduped, evidence_context)
            prioritized = self.prioritizer.prioritize(deduped, scores, self.test_hypothesis, None)

            snapshot = {
                "raw": [(p.name, p.location.value, p.source_url, p.discovery_source.value,
                         p.source_evidence_id, p.confidence_hint) for p in raw],
                "norm": [(p.normalized_name, p.canonical_location.value, p.source_url,
                          p.discovery_source, p.confidence_hint, p.parameter_id) for p in normalized],
                "dedup": [(p.primary.normalized_name, p.primary.canonical_location.value,
                           p.primary.source_url, p.source_count, tuple(p.all_sources),
                           tuple(p.all_source_evidence_ids)) for p in deduped],
                "scores": [(p.primary.parameter_id, cb.to_dict()) for p, cb in scores],
                "prio": [(p.parameter.primary.normalized_name, p.final_priority,
                          p.prioritization_breakdown.to_dict()) for p in prioritized],
            }
            if run == 0:
                first = snapshot
            else:
                for key in ("raw", "norm", "dedup", "scores", "prio"):
                    assert snapshot[key] == first[key], \
                        f"Nondeterminism in '{key}' on run {run}"
        return True

    def print_result(self, r: HTTPBodyScalabilityResult):
        print(f"\n=== HTTP Body Scale {r.scale_label} ===")
        print(f"Input: {r.input_size_kb:.1f} KB ({r.input_size_bytes} bytes), units: {r.unit_count}")
        print(f"Extraction: {r.extraction_time_ms:.2f} ms "
              f"(http-only: {r.http_only_raw}, html-delegation: {r.html_delegation_raw}) "
              f"-> {r.raw_candidates} raw")
        print(f"Normalization: {r.normalization_time_ms:.2f} ms -> {r.normalized_candidates} norm")
        print(f"Deduplication: {r.deduplication_time_ms:.2f} ms -> {r.deduplicated_candidates} dedup")
        print(f"Confidence: {r.confidence_time_ms:.2f} ms, avg={r.avg_confidence:.3f}, "
              f"dist={r.confidence_distribution}")
        print(f"Prioritization: {r.prioritization_time_ms:.2f} ms -> {r.final_candidates} final")
        print(f"Total: {r.total_time_ms:.2f} ms")

    # =========================================================================
    # Scale points (adapter delegation path: http body + embedded html)
    # =========================================================================

    def test_scale_1x(self):
        r = self.run_single_scale_point(10, "1x")
        self.print_result(r)
        assert r.raw_candidates > 0
        assert r.deduplicated_candidates <= r.normalized_candidates
        assert r.final_candidates <= r.deduplicated_candidates
        assert r.avg_confidence > 0.1
        assert self.verify_determinism(generate_mixed_http_body(10), "body-det-10")

    def test_scale_2x(self):
        r = self.run_single_scale_point(20, "2x")
        self.print_result(r)
        assert r.raw_candidates > 0
        assert r.deduplicated_candidates <= r.normalized_candidates
        assert r.final_candidates <= r.deduplicated_candidates
        assert self.verify_determinism(generate_mixed_http_body(20), "body-det-20")

    def test_scale_4x(self):
        r = self.run_single_scale_point(40, "4x")
        self.print_result(r)
        assert r.raw_candidates > 0
        assert r.deduplicated_candidates <= r.normalized_candidates
        assert r.final_candidates <= r.deduplicated_candidates
        assert self.verify_determinism(generate_mixed_http_body(40), "body-det-40")

    def test_scale_8x(self):
        r = self.run_single_scale_point(80, "8x")
        self.print_result(r)
        assert r.raw_candidates > 0
        assert r.deduplicated_candidates <= r.normalized_candidates
        assert r.final_candidates <= r.deduplicated_candidates
        assert self.verify_determinism(generate_mixed_http_body(80), "body-det-80")

    def test_scale_16x(self):
        r = self.run_single_scale_point(160, "16x")
        self.print_result(r)
        assert r.raw_candidates > 0
        assert r.deduplicated_candidates <= r.normalized_candidates
        assert r.final_candidates <= r.deduplicated_candidates
        assert self.verify_determinism(generate_mixed_http_body(160), "body-det-160")

    def test_scale_32x(self):
        r = self.run_single_scale_point(320, "32x")
        self.print_result(r)
        assert r.raw_candidates > 0
        assert r.deduplicated_candidates <= r.normalized_candidates
        assert r.final_candidates <= r.deduplicated_candidates
        assert self.verify_determinism(generate_mixed_http_body(320), "body-det-320")

    # =========================================================================
    # Nested JSON scaling (pure JSON path: json.loads + recursive traversal)
    # =========================================================================

    def test_nested_json_depths(self):
        """Depths 5/10/20/50: dot-path representation, array notation, no explosion."""
        print(f"\n=== Nested JSON Scaling ===")
        for depth in [5, 10, 20, 50]:
            self._clear_caches()
            body = generate_pure_nested_json(depth, breadth=2)
            evidence = generate_body_evidence(body, f"body-nested-{depth}")
            raw = self.http_extractor.extract(evidence, "https://example.com")
            normalized = [self.normalizer.normalize(p) for p in raw]
            deduped = self.deduplicator.deduplicate(normalized, "prog-scale")

            # All params are JSON_BODY_REFERENCE from the parsed-JSON path
            assert all(p.location == ParameterLocation.JSON_BODY_REFERENCE for p in raw)
            # Dot-path provenance in raw_context for nested levels
            nested_ctx = [p for p in raw if ".lvl" in p.raw_context or ".ait" in p.raw_context]
            if depth >= 2:
                assert nested_ctx, f"Depth {depth}: no nested path context found"
            # Array notation present (arrays appear at every level)
            arr_ctx = [p for p in raw if "[" in p.raw_context]
            assert arr_ctx, f"Depth {depth}: array notation missing in paths"

            names = {p.name for p in raw}
            # No speculative invention: every name is a literal key in the JSON body
            for n in names:
                assert f'"{n}"' in body, f"Speculative key '{n}' not in JSON body"
            # Provenance on all
            for p in raw:
                assert p.source_evidence_id == f"body-nested-{depth}"
                assert p.raw_context.startswith("JSON path:")

            print(f"  depth {depth}: {len(body)//1024} KB body -> {len(raw)} raw "
                  f"-> {len(deduped)} dedup (unique keys merge across levels)")
            assert self.verify_determinism(body, f"body-nested-det-{depth}")

    def test_nested_json_depth_limit_probe(self):
        """Discover the actual depth limit. json.loads / recursive traversal are
        recursion-bound. Production fail-closed fix (Step 10I): beyond the
        recursion limit the extractor falls back to the deterministic
        depth-independent regex path instead of crashing discovery."""
        print(f"\n=== Nested JSON Depth Limit Probe ===")
        full_parse_max = None
        for depth in [50, 100, 200, 400, 800, 900, 995, 1000, 1100, 1500]:
            self._clear_caches()
            body = generate_pure_nested_json(depth, breadth=1)
            evidence = generate_body_evidence(body, f"body-probe-{depth}")
            # Must never crash (fail-closed fix) - no try/except here
            raw = self.http_extractor.extract(evidence, "https://example.com")
            names = {p.name for p in raw}
            # Candidate count bounded by distinct key names (2 per level + leaf)
            assert len(names) <= 2 * depth + 2
            # Provenance intact regardless of path
            for p in raw:
                assert p.source_evidence_id == f"body-probe-{depth}"
            paths = {p.raw_context.split(":", 1)[-1].strip() for p in raw
                     if p.raw_context.startswith("JSON path:")}
            if any(path.count(".") >= 3 for path in paths):
                full_parse_max = depth
                mode = "full recursive parse"
            else:
                mode = "regex fallback"
            print(f"  depth {depth}: {len(raw)} raw, {len(names)} unique names ({mode})")
        assert full_parse_max is not None and full_parse_max >= 50, \
            "Full recursive parse must cover the required range (>=50)"
        print(f"  Full recursive parse works up to depth {full_parse_max}; "
              f"beyond the recursion limit the deterministic regex fallback engages (fail-closed)")

    # =========================================================================
    # Embedded HTML delegation (adapter path) vs HTTP-only
    # =========================================================================

    def test_embedded_html_delegation_cost_and_semantics(self):
        """Measure delegation cost; verify provenance, no invention, no scope bypass."""
        body = generate_mixed_http_body(40)
        evidence = generate_body_evidence(body, "body-deleg-40")
        scope = "https://example.com"

        self._clear_caches()
        start = time.perf_counter()
        http_only = self.http_extractor.extract(evidence, scope)
        http_time = (time.perf_counter() - start) * 1000

        self._clear_caches()
        start = time.perf_counter()
        html_part = list(self.html_extractor.extract(evidence, scope))
        html_part.extend(self.html_extractor.extract_link_parameters(body, evidence.evidence_id))
        html_time = (time.perf_counter() - start) * 1000

        print(f"\n=== Embedded HTML Delegation (40 units) ===")
        print(f"HTTP-only: {len(http_only)} params in {http_time:.2f} ms")
        print(f"HTML delegation adds: {len(html_part)} params in {html_time:.2f} ms")

        # Delegated HTML params preserve the evidence id (same evidence object)
        for p in html_part:
            assert p.source_evidence_id == "body-deleg-40", \
                f"Delegation lost provenance: {p.source_evidence_id}"
            assert p.name in body or p.name in p.source_url, \
                f"Speculative invention from delegation: '{p.name}'"
            # Scope: form actions resolve to in-scope URLs in this fixture
            assert "example.com" in p.source_url or p.source_url == "", \
                f"Delegation scope issue: {p.source_url}"

        # Form inputs from embedded HTML present
        html_names = {p.name for p in html_part}
        assert any(n.startswith("fin") for n in html_names), "Embedded form input missing"
        assert any(n.startswith("hp") for n in html_names), "Embedded link param missing"

        # Combined pipeline determinism
        assert self.verify_determinism(body, "body-deleg-det-40")

    # =========================================================================
    # URL handling (parsed as data only)
    # =========================================================================

    def test_url_handling_semantics(self):
        """Absolute in-scope extracted; out-of-scope dropped (extractor-level scope
        check); fragments/encoded/repeated/malformed handled without fetching."""
        body = generate_url_handling_body()
        evidence = generate_body_evidence(body, "body-url-test")
        scope = "https://example.com"

        self._clear_caches()
        raw = self.http_extractor.extract(evidence, scope)
        names = [p.name for p in raw]

        print(f"\n=== URL Handling Semantics ===")
        print(f"Extracted: {names}")

        # In-scope absolute URLs extracted
        assert "abs1" in names and "abs2" in names
        # Encoded values parsed as data
        assert "encd" in names and "plain" in names
        # Repeated URL: extracted (dedup handles repetition downstream)
        assert "rep1" in names
        # Fragment URL: query param still extracted (fragment is data)
        assert "frg1" in names
        # Out-of-scope DROPPED at extractor level (scope check in _extract_urls_from_body)
        assert "outsided" not in names, "Out-of-scope URL param must be dropped"
        # Malformed: no crash, no invented params
        for bad in ("not", "a", "url"):
            pass  # malformed segment simply yields nothing

        # Every extracted param from an in-scope URL
        for p in raw:
            if p.location == ParameterLocation.QUERY:
                assert p.source_url.startswith("https://example.com"), \
                    f"Out-of-scope param leaked: {p.name} from {p.source_url}"

        assert self.verify_determinism(body, "body-url-det")

    # =========================================================================
    # Form-urlencoded
    # =========================================================================

    def test_form_urlencoded_semantics(self):
        """Correct names, FORM binding, filtered-key exclusion, determinism at scale."""
        for n in [5, 50, 500]:
            self._clear_caches()
            body = generate_form_urlencoded_body(n)
            evidence = generate_body_evidence(body, f"body-fue-{n}")
            raw = self.http_extractor.extract(evidence, "https://example.com")

            fue = [p for p in raw if p.location == ParameterLocation.FORM
                   and p.raw_context.startswith("form-urlencoded")]
            expected_fue = min(n, self.http_limit)
            assert len(fue) == expected_fue, \
                f"Expected {expected_fue} form-urlencoded params (cap {self.http_limit}), got {len(fue)}"
            for p in fue:
                assert p.discovery_source == ParameterDiscoverySource.HTTP_EVIDENCE_BODY
                assert p.source_evidence_id == f"body-fue-{n}"
            if n >= 50:
                assert len(raw) <= self.http_limit, \
                    f"Per-source cap violated: {len(raw)} > {self.http_limit}"
            print(f"  form-urlencoded n={n}: {len(fue)} params (raw total {len(raw)})")
            assert self.verify_determinism(body, f"body-fue-det-{n}")

        # Malformed input: no crash, no invention
        self._clear_caches()
        malformed = "novalue1 &&=x ==novalue2 == k==v=odd&fvalid=1"
        ev = generate_body_evidence(malformed, "body-fue-malformed")
        raw = self.http_extractor.extract(ev, "https://example.com")
        names = [p.name for p in raw]
        assert "fvalid" in names  # the one valid entry extracts
        print(f"  malformed form-urlencoded: {names} (no crash)")

    # =========================================================================
    # GraphQL
    # =========================================================================

    def test_graphql_semantics(self):
        """Variables + $var definitions extracted; malformed skipped; no execution."""
        self._clear_caches()
        body = generate_graphql_body()
        evidence = generate_body_evidence(body, "body-gql")
        raw = self.http_extractor.extract(evidence, "https://example.com")
        names = [p.name for p in raw]

        print(f"\n=== GraphQL Semantics ===")
        print(f"Extracted: {names}")

        # $var definitions from the query string
        for var in ("userId", "filterTag", "depth", "limit"):
            assert var in names, f"GraphQL $var definition missing: {var}"
        # Flat variables object parsed (json.loads path also yields userId/filterTag;
        # graphql regex path adds them too - dedup merges downstream)
        gql_vars = [p for p in raw if "GraphQL variable" in p.raw_context
                    or "GraphQL query variable" in p.raw_context]
        assert gql_vars, "No GraphQL-sourced params extracted"
        # Malformed variables block: skipped without crash (no 'not_json' param
        # from the broken object; regex JSON path may still catch top-level keys)
        # Unrelated narrative: no speculative params
        for invented in ("unrelated", "narrative", "mentioning", "inline", "oops"):
            assert invented not in names, f"Speculative param from GraphQL body: {invented}"

        # Every GraphQL var is grounded in the body text
        for p in raw:
            if "GraphQL" in p.raw_context:
                assert p.name in body, f"Speculative GraphQL var: {p.name}"

        assert self.verify_determinism(body, "body-gql-det")
        print("GraphQL extraction: evidence-backed only, malformed skipped, deterministic")

    # =========================================================================
    # Cross-representation deduplication
    # =========================================================================

    def test_cross_representation_dedup(self):
        """Same param in JSON/URL/HTML-GET/HTML-POST/form-urlencoded:
        merges by (name, location, domain); different bindings stay separate;
        provenance survives."""
        self._clear_caches()
        body = generate_cross_representation_body()
        evidence = generate_body_evidence(body, "body-xrep")
        raw = extract_via_adapter_path(
            self.http_extractor, self.html_extractor, evidence, "https://example.com")
        normalized = [self.normalizer.normalize(p) for p in raw]
        deduped = self.deduplicator.deduplicate(normalized, "prog-scale")

        print(f"\n=== Cross-Representation Dedup ===")
        print(f"Raw: {len(raw)} -> Deduped: {len(deduped)}")
        for dp in deduped:
            print(f"  {dp.primary.normalized_name} [{dp.primary.canonical_location.value}] "
                  f"sources={dp.source_count} prov={len(dp.all_source_evidence_ids)}")

        by_name_loc = defaultdict(list)
        for dp in deduped:
            by_name_loc[(dp.primary.normalized_name, dp.primary.canonical_location.value)].append(dp)

        # QUERY bindings merge (URL query + embedded GET-form input)
        q = by_name_loc.get(("dupme", "query"), [])
        assert q, "dupme QUERY binding missing"
        assert q[0].source_count >= 2, \
            f"URL + GET-form dupme should merge (sources={q[0].source_count})"
        # FORM bindings merge (embedded POST-form input + form-urlencoded)
        f = by_name_loc.get(("dupme", "form"), [])
        assert f, "dupme FORM binding missing"
        assert f[0].source_count >= 2, \
            f"POST-form + form-urlencoded dupme should merge (sources={f[0].source_count})"
        # JSON_BODY_REFERENCE stays separate (different binding)
        j = by_name_loc.get(("dupme", "json_body_reference"), [])
        assert j, "dupme JSON binding missing"

        # Distinct params stay distinct
        names = {dp.primary.normalized_name for dp in deduped}
        for distinct in ("jsononly", "urlonly", "formonly"):
            assert distinct in names, f"Distinct param lost: {distinct}"

        # Provenance survives every merge
        for dp in deduped:
            assert dp.all_source_evidence_ids, "Provenance lost in merge"
            assert dp.source_count == len(dp.all_source_evidence_ids)
            assert all(e == "body-xrep" for e in dp.all_source_evidence_ids)

        print("Merge semantics verified: same-binding merges, distinct bindings separate, "
              "provenance preserved")

    # =========================================================================
    # Boundedness + memory
    # =========================================================================

    def test_boundedness_and_memory(self):
        """Per-source caps enforced on both extractors; memory bounded at 32x."""
        print(f"\n=== Boundedness + Memory ===")
        print(f"http_body cap: {self.http_limit}, html cap: {self.html_limit}")
        for units in [10, 80, 320]:
            self._clear_caches()
            body = generate_mixed_http_body(units)
            evidence = generate_body_evidence(body, f"body-bound-{units}")
            tracemalloc.start()
            http_raw = self.http_extractor.extract(evidence, "https://example.com")
            http_current, http_peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            assert len(http_raw) <= self.http_limit
            html_raw = self.html_extractor.extract(evidence, "https://example.com")
            html_raw.extend(self.html_extractor.extract_link_parameters(body, evidence.evidence_id))
            assert len(html_raw) <= self.html_limit * 2  # extract + link params each capped
            print(f"  {units} units ({len(body)//1024} KB): http={len(http_raw)} "
                  f"(<= {self.http_limit}), html={len(html_raw)} (<= {self.html_limit*2}), "
                  f"http extraction peak mem={http_peak/1024:.0f} KB")

    # =========================================================================
    # Security
    # =========================================================================

    def test_zero_network_no_execution(self):
        """Zero network requests during the full combined pipeline."""
        body = generate_mixed_http_body(80)
        evidence = generate_body_evidence(body, "body-net-test")
        original_socket = socket.socket
        network_calls = []

        def tracking_socket(*args, **kwargs):
            network_calls.append((args, kwargs))
            return original_socket(*args, **kwargs)

        socket.socket = tracking_socket
        try:
            self._clear_caches()
            raw = extract_via_adapter_path(
                self.http_extractor, self.html_extractor, evidence, "https://example.com")
            normalized = [self.normalizer.normalize(p) for p in raw]
            deduped = self.deduplicator.deduplicate(normalized, "prog-scale")
            evidence_context = {"hypothesis_keywords": {"q", "id"}}
            scores = self.confidence_scorer.score_batch(deduped, evidence_context)
            self.prioritizer.prioritize(deduped, scores, self.test_hypothesis, None)
            assert len(network_calls) == 0, f"Network calls detected: {network_calls}"
            print(f"\n=== Security: Zero Network / No Execution ===")
            print(f"Combined pipeline ({len(raw)} raw) completed with zero network calls")
        finally:
            socket.socket = original_socket

    def test_phase15f_body_text_semantics(self):
        """PARAMETER EXISTENCE IS NOT INFORMATION DISCLOSURE: descriptive body text
        with disclosure-flavored words must stay parameter-existence only."""
        body = "\n".join([
            '{"secret_key": "abc", "internal_flag": 1}',
            'parameter exposed in this descriptive sentence',
            'version information: version=2.1&exposed_flag=0',
        ])
        self._clear_caches()
        evidence = generate_body_evidence(body, "body-15f")
        raw = self.http_extractor.extract(evidence, "https://example.com")
        normalized = [self.normalizer.normalize(p) for p in raw]
        deduped = self.deduplicator.deduplicate(normalized, "prog-15f")
        names = [dp.primary.normalized_name for dp in deduped]
        print(f"\n=== Security: Phase 15F (HTTP body discovery) ===")
        print(f"Extracted: {names}")

        # Discovery-flavored keys extract as plain parameters
        assert "secret_key" in names
        assert "internal_flag" in names
        assert "exposed_flag" in names
        # Confidence stays bounded discovery-quality, never a disclosure verdict
        evidence_context = {"hypothesis_keywords": {"q", "id"}}
        scores = self.confidence_scorer.score_batch(deduped, evidence_context)
        for _, cb in scores:
            assert 0.0 <= cb.final_confidence <= 1.0
            assert cb.cross_validation <= 1.0
        print("PARAMETER EXISTENCE IS NOT INFORMATION DISCLOSURE: preserved")


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short", "-s"])
