"""Regression test: HTMLExtractor scope check must not match a bare hostname vacuously.

Reproduces a fail-open defect in ``HTMLExtractor._is_in_scope``. A bare
hostname scope such as ``help.nextcloud.com`` parses with an empty ``netloc``
(urlparse puts the host in ``path``), so the previous ``netloc == netloc``
comparison became ``'' == ''`` for any two bare hostnames -- an out-of-scope
host matched an unrelated scope and its parameters were extracted and
attributed to the wrong program.

The same comparison also failed closed in the other direction: a full URL
(``https://help.nextcloud.com/latest``) never matched a bare-hostname scope
because the schemes differed (``https`` vs ``""``), silently discarding all
parameters for any caller that passed a real URL.

Deterministic offline test. No network requests. No AI calls.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agent.discovery.source_extractors import HTMLExtractor, SourceExtractorConfig


@pytest.fixture
def extractor() -> HTMLExtractor:
    return HTMLExtractor(SourceExtractorConfig())


@pytest.mark.parametrize(
    "url, scope, expected",
    [
        # In-scope, both forms must match.
        ("help.nextcloud.com", "help.nextcloud.com", True),
        ("https://help.nextcloud.com/latest", "help.nextcloud.com", True),
        ("https://help.nextcloud.com/latest", "https://help.nextcloud.com", True),
        # Out-of-scope host must be rejected -- the fail-open case.
        ("help.nextcloud.com", "other.example.com", False),
        ("https://help.nextcloud.com/latest", "other.example.com", False),
        ("https://evil.com/latest", "help.nextcloud.com", False),
        # Scheme mismatch between two full URLs must still reject.
        ("http://help.nextcloud.com/latest", "https://help.nextcloud.com", False),
    ],
)
def test_is_in_scope_host_comparison(extractor, url, scope, expected):
    assert extractor._is_in_scope(url, scope) is expected


def test_empty_scope_is_unrestricted(extractor):
    """No scope means no restriction (existing contract preserved)."""
    assert extractor._is_in_scope("https://anything.example.com/x", "") is True


def test_out_of_scope_host_parameters_are_not_extracted(extractor):
    """Parameters from an out-of-scope host must not be attributed."""
    html = (
        '<link rel="canonical" href="https://help.nextcloud.com/latest?page=" />\n'
        '<a href="https://help.nextcloud.com/search?q=x">s</a>'
    )
    from agent.discovery.source_extractors import SourceEvidence

    evidence = SourceEvidence(
        evidence_id="ev-oos",
        source_type="http_body",
        content=html,
        source_url="help.nextcloud.com",
    )
    params = extractor.extract(evidence, authorized_scope="other.example.com")
    assert params == [], "out-of-scope host produced parameters (fail-open)"


def test_in_scope_host_parameters_are_extracted(extractor):
    from agent.discovery.source_extractors import SourceEvidence

    html = '<link rel="canonical" href="https://help.nextcloud.com/latest?page=" />'
    evidence = SourceEvidence(
        evidence_id="ev-is",
        source_type="http_body",
        content=html,
        source_url="help.nextcloud.com",
    )
    params = extractor.extract(evidence, authorized_scope="help.nextcloud.com")
    assert any(p.name == "page" for p in params), "in-scope parameters were dropped"
