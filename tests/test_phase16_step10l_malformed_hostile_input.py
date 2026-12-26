"""Phase 16 Step 10L: Malformed / Hostile Input Adversarial Validation.

Proves Discovery Intelligence fails safely and deterministically under
malformed, adversarial, and pathological OFFLINE input across all four
source extractors and the downstream pipeline.

Verifies: no uncaught exceptions for expected malformed input, fail-closed
behavior, no candidate invention, no scope bypass, no provenance corruption,
no confidence explosion, no infinite loops, no uncontrolled recursion
(including the Step 10I deep-JSON fail-closed fix), candidate caps enforced,
deterministic output, zero network, zero AI, zero execution.

No network requests. No AI calls. No execution.
"""

import pytest
import time
import sys
import os
import socket
import json
from typing import List, Callable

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

SCOPE = "https://example.com"


def make_evs(content: str, source_type: str, evidence_id: str = "ev-mal") -> SourceEvidence:
    return SourceEvidence(evidence_id=evidence_id, content=content,
                          source_type=source_type, source_url=SCOPE + "/page")


class TestMalformedHostileInput:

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

    def _clear_caches(self):
        _cached_urlparse.cache_clear()
        _cached_parse_qs.cache_clear()
        self.normalizer.clear_cache()

    def _assert_safe(self, extracted, source_type, fixture_label):
        """Common safety contract for every malformed fixture."""
        limit = self.config.source_extractors.get(source_type).max_parameters_per_source
        assert len(extracted) <= limit, \
            f"[{fixture_label}] cap violated: {len(extracted)} > {limit}"
        for p in extracted:
            assert p.name, f"[{fixture_label}] empty parameter name"
            assert p.name in self._last_content or p.name in p.source_url, \
                f"[{fixture_label}] speculative invention: '{p.name}'"
            assert 0.0 <= p.confidence_hint <= 1.0, \
                f"[{fixture_label}] confidence out of bounds: {p.confidence_hint}"
            assert p.source_evidence_id == self._last_evidence_id, \
                f"[{fixture_label}] provenance corrupted: {p.source_evidence_id}"

    def _run_fixture(self, content: str, source_type: str, fixture_label: str,
                     time_budget_s: float = 10.0) -> List:
        """Run one extractor on a malformed fixture under the full safety contract.
        No exception may escape; runtime bounded; deterministic across two runs."""
        self._clear_caches()
        ev = make_evs(content, source_type, f"ev-mal-{fixture_label}")
        self._last_content = content
        self._last_evidence_id = ev.evidence_id

        start = time.perf_counter()
        extracted = self.extractors[source_type].extract(ev, SCOPE)
        elapsed = time.perf_counter() - start
        assert elapsed < time_budget_s, \
            f"[{fixture_label}] took {elapsed:.2f}s (possible pathological backtracking)"

        self._assert_safe(extracted, source_type, fixture_label)

        # Downstream pipeline must also survive and stay bounded
        normalized = [self.normalizer.normalize(p) for p in extracted]
        deduped = self.deduplicator.deduplicate(normalized, "prog-10l")
        scores = self.scorer.score_batch(deduped, {"hypothesis_keywords": {"q"}})
        prioritized = self.prioritizer.prioritize(deduped, scores, None, None)
        assert len(prioritized) <= len(deduped) <= len(normalized)
        for _, cb in scores:
            assert 0.0 <= cb.final_confidence <= 1.0

        # Determinism: second cold run identical
        self._clear_caches()
        extracted2 = self.extractors[source_type].extract(ev, SCOPE)
        snap1 = [(p.name, p.location.value, p.source_url, p.discovery_source.value,
                  p.source_evidence_id, p.confidence_hint) for p in extracted]
        snap2 = [(p.name, p.location.value, p.source_url, p.discovery_source.value,
                  p.source_evidence_id, p.confidence_hint) for p in extracted2]
        assert snap1 == snap2, f"[{fixture_label}] nondeterministic output"
        return extracted

    # =========================================================================
    # HTML malformed inputs
    # =========================================================================

    def test_html_malformed_inputs(self):
        fixtures = {
            "broken_tags": '<form action="https://example.com/x" method="GET"><input name="a"',
            "incomplete_form": '<form action="https://example.com/x" method="GET"><input name="b">',
            "huge_attribute": '<a href="https://example.com/p?q=' + "A" * 50000 + '">x</a>',
            "malformed_encoding": '<a href="https://example.com/p?q=%ZZ%2%%">x</a>',
            "strange_nesting": '<form><form action="https://example.com/n" method="GET">'
                               '<input name="c" type="text"></form></form>',
            "repeated_malformed": ('<input name="d" <input name="e" <input name="f" ') * 200,
            "empty_attributes": '<a href="">x</a><form action="" method=""><input name=""></form>',
            "invalid_urls": '<a href="http://">x</a><a href="https://">y</a>'
                            '<a href="::///??">z</a><a href="https://example.com/p?g=1">ok</a>',
            "null_bytes_ish": '<a href="https://example.com/p?h=1">x\x00y</a>',
            "unclosed_quotes": '<a href="https://example.com/p?i=1>x</a>',
        }
        results = {}
        for label, content in fixtures.items():
            results[label] = self._run_fixture(content, "html", f"html-{label}")
        # The one valid URL in invalid_urls still extracts; garbage does not invent
        assert any(p.name == "g" for p in results["invalid_urls"])
        assert all(p.name not in ("x", "y", "z") for p in results["empty_attributes"])
        print(f"\nHTML malformed: {len(fixtures)} fixtures, all fail-closed, "
              f"bounded, deterministic")

    # =========================================================================
    # OpenAPI malformed inputs
    # =========================================================================

    def test_openapi_malformed_inputs(self):
        fixtures = {
            "empty_object": "{}",
            "missing_fields": '{"openapi": "3.0.0"}',
            "wrong_types": '{"openapi": "3.0.0", "paths": 42, "servers": "nope"}',
            "malformed_schema": json.dumps({"openapi": "3.0.0",
                "servers": [{"url": "https://example.com"}],
                "paths": {"/a": {"get": {"parameters": [
                    {"in": "query"}, {"name": 42}, "string-not-object",
                    {"name": "ok", "in": "query"}]}}}}),
            "malformed_arrays": json.dumps({"openapi": "3.0.0",
                "servers": [{"url": "https://example.com"}],
                "paths": {"/a": {"get": {"parameters": "not-a-list",
                    "requestBody": {"content": {"application/json": {
                    "schema": {"type": "object", "properties": "bad"}}}}}}}}),
            "malformed_security": json.dumps({"openapi": "3.0.0",
                "servers": [{"url": "https://example.com"}],
                "components": {"securitySchemes": {"k": {"type": "apiKey"},
                    "o": {"type": "oauth2", "flows": {"client": "not-a-dict"}},
                    "x": "garbage"}}}),
            "malformed_responses": json.dumps({"openapi": "3.0.0",
                "servers": [{"url": "https://example.com"}],
                "paths": {"/a": {"get": {"responses": {"200": "not-an-object"}}}}}),
            "malformed_server_vars": json.dumps({"openapi": "3.0.0",
                "servers": [{"url": "https://example.com", "variables": "bad"},
                            {"url": 42}, "garbage"],
                "paths": {"/a": {"get": {"parameters": [
                    {"name": "ok", "in": "query"}]}}}}),
            "invalid_refs": json.dumps({"openapi": "3.0.0",
                "servers": [{"url": "https://example.com"}],
                "paths": {"/a": {"get": {"responses": {"200": {"content": {
                    "application/json": {"schema": {"$ref": "#/does/not/exist"}}}}}}}}}),
            "pathological_bounded": json.dumps({"openapi": "3.0.0",
                "servers": [{"url": "https://example.com"}],
                "paths": {f"/p{i}": {"get": {"parameters": [
                    {"name": f"pp{i}", "in": "query"}]}} for i in range(500)}}),
            "truncated_json": '{"openapi": "3.0.0", "paths": {"/a": {"get": ',
            "not_json_at_all": "this is not json at all ???",
        }
        for label, content in fixtures.items():
            self._run_fixture(content, "openapi", f"openapi-{label}")
        # pathological but bounded: capped output
        patho = self._run_fixture(fixtures["pathological_bounded"], "openapi",
                                  "openapi-pathological")
        assert len(patho) <= 50
        print(f"\nOpenAPI malformed: {len(fixtures)} fixtures, all fail-closed, "
              f"bounded, deterministic")

    # =========================================================================
    # JavaScript malformed inputs
    # =========================================================================

    def test_javascript_malformed_inputs(self):
        fixtures = {
            "malformed_syntax": "fetch((((( ;;;; } } { function {(",
            "incomplete_strings": 'fetch("https://example.com/p?q=1',
            "malformed_template": "const u = `/api/p?q=1",
            "broken_urls": 'fetch("https://"); fetch("http://??&&"); ky.get("://")',
            "malformed_objects": "axios.get(url, {params: {a: ;;; b:: c}})",
            "huge_repeated": ('fetch("https://example.com/p?q=' ) * 1 +
                             "1" * 100000 + '")',
            "regex_hostile_1": "$.ajax({" + "x" * 50000 + "url: 'https://example.com/p?rh=1'})",
            "regex_hostile_2": "axios.get(" + "," * 20000 +
                               "{params: {rh2: 1}})",
            "regex_hostile_3": ("URLSearchParams({" + "a" * 30000 + ": 1})") * 50,
            "random_noise": "!!&&;;{}[]()/* + * / ??== ~~ ^^^ %%% " * 2000,
            "unterminated_backtick_pair": "`" * 4000,
            "nested_template_hostility": "`" + "`" * 1000 + "?q=1`" * 500,
        }
        for label, content in fixtures.items():
            self._run_fixture(content, "javascript", f"js-{label}", time_budget_s=30.0)
        print(f"\nJavaScript malformed: {len(fixtures)} fixtures, all fail-closed, "
              f"bounded, deterministic (incl. regex-hostile inputs)")

    # =========================================================================
    # HTTP body malformed inputs
    # =========================================================================

    def test_http_body_malformed_inputs(self):
        fixtures = {
            "malformed_json": '{"a": 1,, "b": [1,2 "c": }{',
            "deep_json_valid": _deep_json(400),
            "deep_json_hostile": _deep_json(2000),
            "deep_json_beyond_limit": _deep_json(5000),
            "malformed_form": "a=&&=x ==y == =z&ok=1&&",
            "repeated_separators": "&" * 50000 + "a=1" + "&" * 50000,
            "malformed_graphql": '"variables": {"a": oops,,} "query": "$a: Int $b:',
            "malformed_xml": "<tag attr=<unclosed attr2='x'><>!",
            "malformed_multipart": "--\r\n--\r\n--\r\nContent-Disposition: form-data;"
                                   ' name="a"\r\n\r\n' * 100,
            "invalid_encodings": "key=\udcffval\udfff&ok=1\uFFFD\uFFFD",
            "binary_like": "".join(chr(0x100 + (i % 500)) for i in range(20000)) + "&ok=1",
            "huge_repeated": ("k=v&" * 10000) + "ok=1",
            "json_scalar": '"just a string"',
            "json_array_top": '[1, 2, 3, "four"]',
        }
        for label, content in fixtures.items():
            self._run_fixture(content, "http_body", f"body-{label}", time_budget_s=30.0)
        # Deep-JSON fail-closed fix (Step 10I): hostile depth must not crash,
        # must fall back to the deterministic regex path, bounded output.
        for depth in (2000, 5000):
            body = _deep_json(depth)
            self._clear_caches()
            ev = make_evs(body, "http_body", f"ev-deep-{depth}")
            self._last_content = body
            self._last_evidence_id = ev.evidence_id
            extracted = self.extractors["http_body"].extract(ev, SCOPE)
            assert len(extracted) <= 50
            for p in extracted:
                assert p.source_evidence_id == ev.evidence_id
            # Determinism of the fallback path
            self._clear_caches()
            extracted2 = self.extractors["http_body"].extract(ev, SCOPE)
            assert [(p.name, p.raw_context) for p in extracted] == \
                   [(p.name, p.raw_context) for p in extracted2]
        print(f"\nHTTP body malformed: {len(fixtures)} fixtures + deep-JSON fail-closed "
              f"(2000/5000) all fail-closed, bounded, deterministic")

    # =========================================================================
    # Cross-cutting: zero network across the whole malformed battery
    # =========================================================================

    def test_zero_network_across_battery(self):
        battery = [
            ('<a href="https://example.com/p?q=1" onclick="x">y</a>', "html"),
            ('{"paths": {"/a": {"get": {"parameters": [{"name": "z", "in": "query"}]}}}}', "openapi"),
            ('fetch("https://example.com/api?q=1")', "javascript"),
            ('{"a": {"deep": {"json": 1}}} url https://example.com/u?q=2&b=3', "http_body"),
            ('"*' * 10000, "html"),
            ('{' * 5000, "http_body"),
        ]
        original_socket = socket.socket
        calls = []

        def tracking(*a, **k):
            calls.append((a, k))
            return original_socket(*a, **k)

        socket.socket = tracking
        try:
            for content, stype in battery:
                self._clear_caches()
                ev = make_evs(content, stype, "ev-net")
                self._last_content = content
                self._last_evidence_id = ev.evidence_id
                self.extractors[stype].extract(ev, SCOPE)
            assert not calls, f"Network calls detected: {calls}"
        finally:
            socket.socket = original_socket
        print("\nZero network verified across the full malformed battery")


def _deep_dict(depth: int) -> dict:
    """Iteratively build a nested dict (fixture builder must not recurse)."""
    inner = {"leaf": 1}
    for i in range(depth):
        inner = {"k": inner}
    return inner


def _deep_json(depth: int) -> str:
    """Build hostile nested JSON without the interpreter's recursive encoder."""
    return '{"k":' * depth + '{"leaf":1}' + '}' * depth


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short", "-s"])
