"""Structured input discovery: reject mis-extractions, do not fabricate URLs.

The live Booking.com campaign's evidence correlation produced
``t.eventProcessor.apply(t,e):t.queue.push(e) }`` and
``n.parentNode:r.body).insertBefore(t,n)}`` as candidate parameters -- every
fragment of minified JavaScript became a research candidate.  The same pass
also produced ``amp;search`` and a base64-looking ``?_static/`` path, and
``url_surface_candidates`` returned ``{}`` for every asset, which is the
direct reason the SSRF ``fetch_input`` question was parked.

What this file locks in:

* a parameter name must be well-formed for its location;
* a name from a non-declaring source (a JavaScript constant) is refused, so
  the campaign does not test its own extractor;
* URL-consuming parameters are only produced when the retained evidence
  shows an actual URL-valued input;
* nothing is fabricated: no URL, hostname, parameter or value is invented
  when the evidence does not name it.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.evidence_input_correlation import (  # noqa: E402
    _is_well_formed_parameter_name)


# -- 1. shape -----------------------------------------------------------------

def test_a_javascript_fragment_is_not_a_parameter_name() -> None:
    """The exact failure from the live campaign.

    The shape test refuses the fragments that carry source punctuation; the
    identifier-shaped JS variable is refused by the provenance test below
    (``test_only_declaring_sources_are_accepted``), because shape alone cannot
    tell ``search`` from ``t.initiatorVersion``.
    """
    for fragment in (
        "t.eventProcessor.apply(t,e):t.queue.push(e) }",
        "n.parentNode:r.body).insertBefore(t,n)}",
        "?-eJzTLy/QTc7PK0nNK9EvyUjNTS3WL8/",
        "?x=1",
        "https://evil.example/",
        "filter[name",                             # unbalanced brackets
        "]a[b[c[",
    ):
        assert not _is_well_formed_parameter_name(fragment), fragment


def test_a_declared_parameter_name_is_accepted() -> None:
    for name in ("search", "p0", "utm_source", "nonce", "lang",
                 "filter[name]", "items[0]", "callback-url", "a.b.c"):
        assert _is_well_formed_parameter_name(name), name


def test_an_oversized_name_is_refused() -> None:
    assert not _is_well_formed_parameter_name("a" * 65)


# -- 2. provenance ------------------------------------------------------------

def test_only_declaring_sources_are_accepted() -> None:
    """A JavaScript constant is a local variable, not a parameter."""
    declaring = ("html_link", "http_body", "html_form")
    non_declaring = ("javascript_static", "json_body_reference")
    for source in declaring:
        assert _is_well_formed_parameter_name("t.initiatorVersion",
                                               discovery_source=source), source
    for source in non_declaring:
        assert not _is_well_formed_parameter_name("t.initiatorVersion",
                                                   discovery_source=source), \
            source
    # An empty source is not filtered (a link's own query string carries no
    # discovery_source), but a shape failure still refuses.
    assert _is_well_formed_parameter_name("search", discovery_source="")
    assert not _is_well_formed_parameter_name("a b", discovery_source="")


def test_a_real_parameter_from_a_declaring_source_survives() -> None:
    assert _is_well_formed_parameter_name(
        "search", discovery_source="html_link")


# -- 3. no fabrication --------------------------------------------------------

def test_a_url_is_never_invented() -> None:
    """An empty asset set yields no URL candidates, not an invented one."""
    from agent.evidence_input_correlation import url_surface_candidates
    import tempfile
    with tempfile.TemporaryDirectory() as raw:
        result = url_surface_candidates(data_dir=Path(raw),
                                        program_id="1078", assets=[])
        assert result == {}, result


def test_a_missing_studio_directory_yields_nothing() -> None:
    from agent.evidence_input_correlation import url_surface_candidates
    import tempfile
    with tempfile.TemporaryDirectory() as raw:
        result = url_surface_candidates(data_dir=Path(raw) / "nowhere",
                                        program_id="1078",
                                        assets=["account.example.com"])
        assert result == {}, result


def test_a_correlation_over_a_real_asset_with_no_evidence_yields_nothing() -> None:
    """No retained evidence means no candidates -- not invented ones."""
    from agent.evidence_input_correlation import correlate_evidence_inputs
    import tempfile
    with tempfile.TemporaryDirectory() as raw:
        result = correlate_evidence_inputs(
            data_dir=Path(raw), program_id="1078",
            assets=["account.example.com"])
        assert result == {}, result
