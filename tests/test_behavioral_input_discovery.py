"""Behavioral input discovery from retained derived response facts.

Priority 3 of the 2026-11-02 mission: input discovery beyond
parameter-order permutations.  The campaign's retained evidence is
deliberately body-free -- only derived facts are persisted -- so this
module derives meaningful inputs from what those facts DO name:
the application behavior a response reveals (redirect target, CSRF form,
access decision, structured error, payload shape, document structure),
and the query key and path the retained observation itself carries.

The honest boundary: every candidate names the observation it came from
and what the SECOND observation would test.  A candidate is never a
finding -- it is a justified next request, bounded by the capability's
own ceiling and every gate the campaign already runs.  A response that
names no behavior justifies nothing.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Sequence

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.behavioral_input_discovery import (  # noqa: E402
    BehavioralCandidate, _baseline_value, _candidates_from_observation,
    discover_behavioral_inputs)


def _observation(**overrides: Any) -> Dict[str, Any]:
    base = {
        "schema_version": "bbh-response-observation-v1",
        "asset": "example.com",
        "program_id": "prog-behavioral",
        "capability_id": "controlled_duplicate_parameter_observation",
        "target_url": "https://example.com/next?to=https%3A%2F%2Felsewhere"
                      ".example&mode=list",
        "status_code": 302,
        "content_type": "text/html; charset=utf-8",
        "body_length": 64,
        "body_digest": "a" * 64,
        "structural_markers": ["redirect_target", "html_document"],
        "observation_digest": "robs-0000000000000001",
    }
    base.update(overrides)
    return base


def _tree(tmp: Path, records: Sequence[Mapping[str, Any]]) -> None:
    studio = tmp / "campaign_studio"
    for index, record in enumerate(records):
        root = studio / ("root-%02d" % index) / "response_observations"
        root.mkdir(parents=True, exist_ok=True)
        (root / ("%02d.json" % index)).write_text(
            json.dumps(dict(record)), encoding="utf-8")


def test_the_baseline_value_is_read_from_the_observations_own_url() -> None:
    assert _baseline_value("https://example.com/?search=notes&x=1",
                           "search") == "notes"
    assert _baseline_value("https://example.com/?search=notes",
                           "mode") == ""
    assert _baseline_value("https://example.com/", "search") == ""


def test_a_redirect_marker_names_an_open_redirect_candidate() -> None:
    candidates = _candidates_from_observation(_observation())
    classes = {c.behavior_class for c in candidates}
    assert "open_redirect" in classes
    redirect = next(c for c in candidates
                    if c.behavior_class == "open_redirect")
    # The redirect marker paired with the URL-valued key the observation
    # itself passed is the SSRF/redirect surface, named by the evidence.
    assert redirect.query_key == "to"
    assert redirect.baseline_value == "https://elsewhere.example"
    assert redirect.status_code == 302
    assert redirect.observation_id == "robs-0000000000000001"
    assert "different destination" in \
        redirect.what_the_second_observation_tests


def test_a_csrf_marker_names_a_csrf_binding_candidate() -> None:
    candidates = _candidates_from_observation(
        _observation(structural_markers=["csrf_form"],
                     target_url="https://example.com/submit?form=contact"))
    assert {c.behavior_class for c in candidates} == {"csrf_binding"}
    assert candidates[0].query_key == "form"


def test_an_access_denied_marker_names_an_authorization_candidate() -> None:
    candidates = _candidates_from_observation(
        _observation(structural_markers=["access_denied"],
                     status_code=403,
                     target_url="https://example.com/admin?id=7"))
    assert {c.behavior_class for c in candidates} == \
        {"authorization_binding"}
    assert candidates[0].baseline_value == "7"


def test_a_queryless_target_names_no_input() -> None:
    """A response that carries no query key names a path but no input:
    claiming an input discovery there would be a fabrication."""
    assert _candidates_from_observation(
        _observation(target_url="https://example.com/robots.txt")) == []


def test_a_marker_the_vocabulary_does_not_cover_names_nothing() -> None:
    assert _candidates_from_observation(
        _observation(structural_markers=["plain_text"])) == []


def test_the_discovery_reads_the_durable_observations() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _tree(tmp, [_observation()])
        found = discover_behavioral_inputs(
            data_dir=tmp, program_id="prog-behavioral",
            assets=("example.com",))
        assert set(found) == {"example.com"}
        classes = {c["behavior_class"] for c in found["example.com"]}
        assert classes == {"open_redirect", "reflection"}
        # Deduplicated on (path, key, class): each of the two keys the
        # observation's own URL passed names each of the two behaviors
        # exactly once, and no (key, class) pair repeats.
        keys = {(c["query_key"], c["behavior_class"])
                for c in found["example.com"]}
        assert len(keys) == len(found["example.com"])
        assert keys == {("to", "open_redirect"),
                        ("to", "reflection"),
                        ("mode", "open_redirect"),
                        ("mode", "reflection")}
        for candidate in found["example.com"]:
            assert candidate["asset"] == "example.com"
            assert candidate["source_digest"] == "robs-0000000000000001"


def test_the_discovery_is_scoped_to_its_program_and_assets() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _tree(tmp, [
            _observation(),
            _observation(asset="other.example",
                         program_id="prog-somewhere-else"),
        ])
        found = discover_behavioral_inputs(
            data_dir=tmp, program_id="prog-behavioral",
            assets=("example.com",))
        assert set(found) == {"example.com"}
        assert discover_behavioral_inputs(
            data_dir=tmp, program_id="prog-behavioral",
            assets=("nothing.example",)) == {}


def test_the_discovery_is_deterministic() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _tree(tmp, [_observation(),
                    _observation(target_url="https://example.com/a?b=1"),
                    _observation(target_url="https://example.com/z?b=1")])
        first = discover_behavioral_inputs(
            data_dir=tmp, program_id="prog-behavioral",
            assets=("example.com",))
        second = discover_behavioral_inputs(
            data_dir=tmp, program_id="prog-behavioral",
            assets=("example.com",))
        assert first == second
        assert json.dumps(first, sort_keys=True) == \
            json.dumps(second, sort_keys=True)


def test_the_discovery_never_invents_a_body() -> None:
    """The candidate carries no body content: the retained evidence is
    body-free by design and the discovery adds no body of its own."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _tree(tmp, [_observation()])
        found = discover_behavioral_inputs(
            data_dir=tmp, program_id="prog-behavioral",
            assets=("example.com",))
        serialized = json.dumps(found)
        for forbidden in ("body", "<html", "password", "secret",
                          "token="):
            assert forbidden not in serialized


def test_a_waf_challenge_response_derives_no_follow_up() -> None:
    """A security control's response is not the application's behaviour.

    The live Netlify campaign derived an ``open_redirect`` follow-up from a
    401 WAF-challenge page's own redirect target.  That invents an attack
    surface the application never showed: the redirect belongs to the
    challenge, not to the endpoint.  Such a response now derives nothing.
    """
    from agent.behavioral_input_discovery import (
        _candidates_from_observation)
    challenge = dict(_observation(markers=["redirect_target",
                                           "html_document"]))
    challenge["response_classification"] = (
        "waf_challenge (HTTP 401: recognized WAF/challenge response, "
        "not analyzing as vulnerabilities)")
    assert _candidates_from_observation(challenge) == []
    rate_limited = dict(_observation(markers=["html_document"]))
    rate_limited["response_classification"] = (
        "rate_limited (HTTP 429: the server asked us to back off)")
    assert _candidates_from_observation(rate_limited) == []


def test_an_application_response_still_derives() -> None:
    """The control filter must not suppress the application's own
    responses -- that is the surface the follow-up exists for."""
    from agent.behavioral_input_discovery import (
        _candidates_from_observation)
    application = _observation(markers=["redirect_target",
                                        "html_document"])
    application["response_classification"] = (
        "redirect (HTTP 302: redirect response)")
    candidates = _candidates_from_observation(application)
    assert candidates
    assert any(c.behavior_class == "open_redirect" for c in candidates)
    success = _observation(markers=["html_document", "json_payload"],
                           status=200)
    assert _candidates_from_observation(success)
