"""Regression test: query parameters with empty values must be retained.

Reproduces a defect found during the functional-page query-parameter
experiment: the pagination parameter ``page`` appears twice in retained
evidence (in the request URL and in the response body's canonical link
``<link rel="canonical" href="https://help.nextcloud.com/latest?page=" />``),
yet the deterministic extractor reported zero QUERY parameters for the page.

Root cause: ``parse_qs`` defaults to ``keep_blank_values=False``, so a query
string of ``page=`` or ``page`` parses to an empty dict and the parameter is
silently discarded despite being structurally present in the evidence.

Deterministic offline test. No network requests. No AI calls.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agent.discovery.source_extractors import (
    HTMLExtractor,
    SourceEvidence,
    SourceExtractorConfig,
    _parse_url_query,
)


def _extractor() -> HTMLExtractor:
    return HTMLExtractor(SourceExtractorConfig())


def _evidence(evidence_id: str, html: str) -> SourceEvidence:
    # Faithful to ParameterDiscoveryAdapter._discover_from_source, which sets
    # source_url to the authorized scope summary (a bare hostname).
    return SourceEvidence(
        evidence_id=evidence_id,
        source_type="http_body",
        content=html,
        source_url="help.nextcloud.com",
    )


# =============================================================================
# Unit level: the shared query parser must not drop blank-valued keys
# =============================================================================

@pytest.mark.parametrize(
    "query",
    [
        "page=",          # canonical-link form: key present, value empty
        "page",           # bare key form: request-URL form ?page
        "page=&sort=",    # multiple blank keys
        "page=1&q=",      # mixed populated and blank
    ],
)
def test_parse_url_query_retains_blank_query_keys(query: str):
    """A blank value is still a real parameter occurrence."""
    _, params = _parse_url_query(f"https://example.com/latest?{query}")
    assert "page" in params, f"blank-valued key lost from query {query!r}"


def test_parse_url_query_still_reports_populated_keys():
    _, params = _parse_url_query("https://example.com/search?q=test&page=2")
    assert params["q"] == ["test"]
    assert params["page"] == ["2"]


def test_parse_url_query_drops_empty_parameter_name():
    """An empty name (``?=``) is not a parameter; a bare ``?`` is none either."""
    _, params = _parse_url_query("https://example.com/path?=")
    assert params == {}
    _, params = _parse_url_query("https://example.com/path?")
    assert params == {}
    # A genuine key with a blank value survives next to the empty-name case.
    _, params = _parse_url_query("https://example.com/path?a=&page=")
    assert params == {"a": [""], "page": [""]}


# =============================================================================
# Integration level: HTML link extraction must surface the canonical parameter
# =============================================================================

def _html_with_canonical_link() -> str:
    """Minimal body mirroring the retained Nextcloud evidence shape."""
    return (
        '<!DOCTYPE html>\n<html lang="en">\n  <head>\n'
        '    <meta charset="utf-8">\n'
        '    <link rel="canonical" href="https://help.nextcloud.com/latest?page=" />\n'
        '  </head>\n  <body></body>\n</html>'
    )


def test_html_extractor_discovers_blank_valued_query_parameter():
    html = _html_with_canonical_link()
    extractor = _extractor()
    evidence = _evidence("ev-canonical-link", html)
    params = extractor.extract(evidence, authorized_scope="help.nextcloud.com")

    query_params = [p for p in params if p.location.value == "query"]
    names = {p.name for p in query_params}
    assert "page" in names, (
        "page is structurally grounded in the canonical link but was dropped; "
        f"discovered query params: {sorted(names)}"
    )


def test_html_extractor_blank_and_populated_coexist():
    html = (
        '<link rel="canonical" href="https://help.nextcloud.com/latest?page=" />\n'
        '<a href="https://help.nextcloud.com/search?q=nextcloud&page=3">search</a>\n'
        '<link href="/stylesheets/base.css?__ws=help.nextcloud.com" media="screen" />'
    )
    extractor = _extractor()
    evidence = _evidence("ev-mixed", html)
    params = extractor.extract(evidence, authorized_scope="help.nextcloud.com")
    names = {p.name for p in params if p.location.value == "query"}
    assert {"page", "q", "__ws"}.issubset(names)


def test_blank_query_parameter_is_deterministic_across_runs():
    html = _html_with_canonical_link()
    extractor = _extractor()
    evidence = _evidence("ev-det", html)
    first = [p.name for p in extractor.extract(evidence, "help.nextcloud.com")]
    second = [p.name for p in extractor.extract(evidence, "help.nextcloud.com")]
    assert first == second
    assert "page" in first
