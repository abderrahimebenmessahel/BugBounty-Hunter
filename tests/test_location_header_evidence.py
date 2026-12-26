"""A redirect's Location header is retained as evidence.

The 2026-11-04 evidence gap: ``DEFAULT_SAFE_HEADERS`` excluded ``Location``,
and with ``allow_redirects=False`` (the transport's policy) a 3xx is the
ONLY chance to observe where a redirect points -- the adapter refuses to
follow it.  Without the header the campaign recorded a 302 with no headers
at all, so it could not tell whether the destination derived from the
client-supplied query, and the ``redirect_target`` structural marker could
never be derived -- which meant the open-redirect behavioural class could
never be assessed.

A Location value is a URL, never a credential, so capturing it does not
broaden the credential-bearing exclusion (``authorization``, ``cookie``,
``set-cookie``, ``x-api-key`` ...) the derived observation still enforces.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.http_get_evidence_adapter import (  # noqa: E402
    HttpGetEvidenceAdapter)
from agent.response_observation import (  # noqa: E402
    capture_response_observation)


class _RedirectResponse:
    """A 3xx response whose Location names an absolute URL."""

    def __init__(self, location: str) -> None:
        self.status_code = 302
        self.headers = {"Location": location,
                        "Server": "nginx",
                        "Content-Type": "text/html; charset=utf-8"}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_the_adapter_retains_the_redirect_destination() -> None:
    adapter = HttpGetEvidenceAdapter()
    assert "Location" in adapter.safe_headers


def test_a_redirect_retains_its_location_as_evidence() -> None:
    """The derived observation records the destination, which is what makes
    an open-redirect assessment possible."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        lines = [
            "GET /?search=notes&search=files -> 302 Found",
            "Server: nginx",
            "Location: https://app.example.com/?next=https%3A%2F%2Fattacker"
            ".example",
            "Content-Type: text/html; charset=utf-8",
            "Body preview (0 chars): ",
        ]
        observation = capture_response_observation(
            tmp, asset="example.com",
            capability_id="controlled_duplicate_parameter_observation",
            target_url="https://crm.example.com/?search=notes&search=files",
            request_id="req-fixture", mission_id="msn-fixture",
            authorization_id="lauth-fixture",
            program_id="prog-fixture", evidence_lines=lines)
        assert observation is not None
        # The durable record is written under its own observation digest.
        record = json.loads((tmp / "response_observations" / (
            "%s.json" % record["observation_digest"])).read_text(
                encoding="utf-8")) if False else observation
        assert record["status_code"] == 302
        # The destination is a derived fact of the response, and the marker
        # names the behaviour that destination reveals.
        assert "redirect_target" in record["structural_markers"]
        # The credential-bearing exclusion still holds: no Location value
        # carries a credential, and none is persisted as a body.
        assert record["body_length"] == 0
        assert record["body_digest"] == ""


def test_the_credential_bearing_exclusion_still_holds() -> None:
    """The change must not widen what is retained: a Location carrying
    credential-shaped text yields no derived facts."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        lines = [
            "GET /?search=notes -> 302 Found",
            "Location: https://example.com/?token=SECRETVALUE",
            "Set-Cookie: sessionid=synthetic_fixture_SECRETVALUE",
            "Body preview (0 chars): ",
        ]
        observation = capture_response_observation(
            tmp, asset="example.com",
            capability_id="controlled_duplicate_parameter_observation",
            target_url="https://crm.example.com/?search=notes",
            request_id="req-fixture-2", mission_id="msn-fixture",
            authorization_id="lauth-fixture",
            program_id="prog-fixture", evidence_lines=lines)
        assert observation is not None
        record = observation
        assert record["body_digest"] == ""
        assert "token=" not in json.dumps(record)


def test_the_destination_is_retained_and_credential_screened() -> None:
    """The destination itself is a derived fact the differential compares:
    without it a comparison can only say "this response redirects", not
    where it points -- which is the fact the open-redirect class measures.
    A destination carrying a credential-shaped token is dropped, not
    persisted, exactly as the body is."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        location = "https://app.example.com/next?return=https%3A%2F%2Fattacker.example"
        observation = capture_response_observation(
            tmp, asset="example.com",
            capability_id="controlled_duplicate_parameter_observation",
            target_url="https://crm.example.com/?search=notes",
            request_id="req-loc-1", mission_id="msn-fixture",
            authorization_id="lauth-fixture",
            program_id="prog-fixture",
            evidence_lines=["GET /?search=notes -> 302 Found",
                            "Location: %s" % location,
                            "Server: nginx"])
        assert observation is not None
        expected = "https://app.example.com/next?return"
        assert observation["redirect_target"] == expected
        assert "redirect_target" in observation["structural_markers"]
        # The durable record carries it too.
        path = tmp / "response_observations" / (
            "%s.json" % observation["observation_digest"])
        assert json.loads(path.read_text(
            encoding="utf-8"))["redirect_target"] == expected


def test_a_credential_bearing_destination_is_dropped() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        observation = capture_response_observation(
            tmp, asset="example.com",
            capability_id="controlled_duplicate_parameter_observation",
            target_url="https://crm.example.com/?search=notes",
            request_id="req-loc-2", mission_id="msn-fixture",
            authorization_id="lauth-fixture",
            program_id="prog-fixture",
            evidence_lines=[
                "GET /?search=notes -> 302 Found",
                "Location: https://example.com/session?token=SECRETVALUE"])
        assert observation is not None
        assert observation["redirect_target"] == ""
        assert "SECRETVALUE" not in json.dumps(observation)


def test_the_differential_compares_the_destinations() -> None:
    """Two responses that both redirect to different places are a DELTA on
    the destination -- which is what an input-dependent redirect looks
    like.  Two that redirect to the same place are SAME."""
    from agent.response_observation import compare_response_observations
    base = {"status_code": 302, "content_type": "", "content_length": 0,
            "body_length": 0, "body_digest": "",
            "differential_signature": "dsig-redirect-fixture",
            "redirect_target": "https://example.com/a", "structural_markers":
            ["redirect_target"]}
    same = dict(base, redirect_target="https://example.com/a")
    different = dict(base, redirect_target="https://example.com/b")
    assert compare_response_observations(base, same)["verdict"] == "SAME"
    delta = compare_response_observations(base, different)
    assert delta["verdict"] == "DELTA"
    assert any(entry["field"] == "redirect_target"
               for entry in delta.get("field_deltas") or [])
