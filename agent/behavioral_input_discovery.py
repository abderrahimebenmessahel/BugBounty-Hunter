"""Behavioral input discovery from retained derived response facts.

The campaign's retained evidence is deliberately body-free: the durable
response observation records only *derived* facts -- status, content
type, content/body length, body digest, structural markers, the server
header, the exact target.  That is the correct safety design (a raw body
is never persisted), but it means input discovery cannot mine bodies
that no longer exist.

This module derives meaningful inputs from what the derived facts DO
name, which is more than parameter-order permutations ever did:

* **the application behavior a response reveals** -- a redirect target's
  location, a login or CSRF form's presence, a JSON payload's shape
  (through the marker set), an access-denied or not-found envelope, the
  server product -- each is an application *behavior* worth observing
  again with a different, justified input;
* **the endpoint surface a marker implies** -- a ``csrf_form`` marker
  names a path that validates a token, so a second observation on that
  path can test whether the token is bound to the session; a
  ``redirect_target`` marker names a path whose destination is derived
  from something, so a second observation can test whether the input
  reaches it;
* **the query key and path the retained observation carries** -- the
  anchor itself.  A second request on the same key and path with a
  *different* value observes the same behavior for a different input,
  which is what the capability's own ceiling permits.

Everything here is deterministic and offline: no request is issued, no
value is invented, and every derived candidate names the observation it
came from.  A response that names no behavior justifies nothing, and the
caller records that honestly rather than manufacturing an input.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence

__all__ = ["BehavioralCandidate", "discover_behavioral_inputs"]


#: The structural marker → the behavior it reveals about the endpoint.
#: A marker is a statement about what the response IS; the behavior is
#: what the application DOES with a request at that path.  Each entry is
#: a hypothesis the second observation would test, never a claim that
#: the behavior exists -- the first observation showed the shape, and
#: the second observation tests whether it depends on the input.
_BEHAVIORS: Dict[str, Dict[str, str]] = {
    "redirect_target": {
        "behavior": "the endpoint derives a redirect destination from "
                    "the request",
        "what_the_second_observation_tests":
            "whether a different query value on the same key reaches a "
            "different destination (an open-redirect candidate), or the "
            "same one (a fixed destination, honestly recorded)",
        "class": "open_redirect",
    },
    "csrf_form": {
        "behavior": "the endpoint serves a state-changing form guarded "
                    "by a token",
        "what_the_second_observation_tests":
            "whether the token is bound to the requesting session or "
            "issued per-request without validation",
        "class": "csrf_binding",
    },
    "access_denied": {
        "behavior": "the endpoint enforces an authorization decision "
                    "before the response is produced",
        "what_the_second_observation_tests":
            "whether the decision is bound to the requesting identity "
            "or accepts any well-formed request",
        "class": "authorization_binding",
    },
    "error_envelope": {
        "behavior": "the endpoint reports a structured internal error",
        "what_the_second_observation_tests":
            "whether the error discloses internal detail (a stack, a "
            "key, a host) that changes with the input",
        "class": "error_disclosure",
    },
    "json_payload": {
        "behavior": "the endpoint answers with a structured JSON "
                    "payload",
        "what_the_second_observation_tests":
            "whether a different value on the same key changes the "
            "payload's shape or selects a different record set",
        "class": "parameter_binding",
    },
    "html_document": {
        "behavior": "the endpoint answers with an HTML document",
        "what_the_second_observation_tests":
            "whether a different value on the same key is reflected in "
            "the document's structure or content",
        "class": "reflection",
    },
}


@dataclass(frozen=True)
class BehavioralCandidate:
    """One evidence-named behavioral follow-up, with its provenance."""

    asset: str
    capability_id: str
    target_path: str
    query_key: str
    baseline_value: str
    behavior: str
    behavior_class: str
    what_the_second_observation_tests: str
    observation_id: str
    source_digest: str
    status_code: int

    def to_dict(self) -> Dict[str, Any]:
        return {"asset": self.asset,
                "capability_id": self.capability_id,
                "target_path": self.target_path,
                "query_key": self.query_key,
                "baseline_value": self.baseline_value,
                "behavior": self.behavior,
                "behavior_class": self.behavior_class,
                "what_the_second_observation_tests":
                    self.what_the_second_observation_tests,
                "observation_id": self.observation_id,
                "source_digest": self.source_digest,
                "status_code": self.status_code}


def _baseline_value(target_url: str, query_key: str) -> str:
    """The value the retained observation carried, read from its own URL.

    The retained observation names the exact target it authorized; the
    first occurrence's value is the baseline the second observation
    would change.  A key that carries no value names nothing.
    """
    from urllib.parse import parse_qs, urlsplit

    try:
        query = urlsplit(target_url).query
    except ValueError:
        return ""
    values = parse_qs(query, keep_blank_values=True).get(query_key) or []
    return str(values[0]) if values else ""


#: Response classifications that are the SECURITY CONTROL speaking, not
#: the application answering.  A WAF challenge page's redirect target and a
#: rate-limit page's body are not the endpoint's behaviour, so deriving a
#: behavioural follow-up from them would invent an attack surface the
#: application never showed.  The live Netlify campaign produced exactly
#: that: an ``open_redirect`` follow-up derived from a 401 challenge
#: page's own redirect.
_CONTROL_CLASSIFICATIONS = frozenset({
    "waf_challenge", "rate_limited", "transport_error_control",
})
_CONTROL_MARKERS = ("waf", "challenge", "captcha", "rate limit",
                    "rate-limit", "bot management", "cloudflare")


def _is_control_response(observation: Mapping[str, Any]) -> bool:
    """True when the response came from a security control, not the app."""
    classification = str(observation.get("response_classification",
                                         "") or "").lower()
    if any(name in classification for name in _CONTROL_CLASSIFICATIONS):
        return True
    return any(marker in classification
               for marker in _CONTROL_MARKERS)


def _candidates_from_observation(observation: Mapping[str, Any]
                                 ) -> List[BehavioralCandidate]:
    """The behavioral candidates one retained observation names."""
    asset = str(observation.get("asset", ""))
    markers = [str(m) for m in observation.get("structural_markers", []) or []]
    if not asset or not markers:
        return []
    if _is_control_response(observation):
        return []
    target_url = str(observation.get("target_url", ""))
    from urllib.parse import parse_qs, urlsplit

    try:
        parts = urlsplit(target_url)
    except ValueError:
        return []
    keys = [k for k in parse_qs(parts.query, keep_blank_values=True)]
    path = parts.path or "/"
    if not keys:
        # No query key: the observation names a path but no input.  A
        # behavior class that does not depend on an input (an access
        # decision) is still observable, but naming it as an *input*
        # discovery would be a fabrication.
        return []
    source_digest = str(observation.get("observation_digest", ""))
    status_code = int(observation.get("status_code", 0) or 0)
    out: List[BehavioralCandidate] = []
    for marker in markers:
        spec = _BEHAVIORS.get(marker)
        if spec is None:
            continue
        for key in keys:
            out.append(BehavioralCandidate(
                asset=asset,
                capability_id=str(observation.get("capability_id", "")),
                target_path=path,
                query_key=key,
                baseline_value=_baseline_value(target_url, key),
                behavior=spec["behavior"],
                behavior_class=spec["class"],
                what_the_second_observation_tests=(
                    spec["what_the_second_observation_tests"]),
                observation_id=str(observation.get("observation_digest",
                                                    "")),
                source_digest=source_digest,
                status_code=status_code))
    return out


def discover_behavioral_inputs(*, data_dir: Path, program_id: str,
                               assets: Sequence[str]
                               ) -> Dict[str, List[Dict[str, Any]]]:
    """The behavioral follow-up candidates the retained evidence names.

    Reads the durable response observations (the derived facts, never a
    body) under every prepared root in the campaign studio, and returns
    per asset the behavioral candidates each one names, deduplicated on
    (target path, query key, behavior class) so the same behavior seen
    by two observations is named once.

    Deterministic: the studio directories are scanned in sorted order
    and each asset's candidates are sorted, so the same evidence always
    yields the same derivation.  Offline: no request is issued here.
    """
    studio = Path(data_dir) / "campaign_studio"
    if not studio.is_dir():
        return {}
    asset_set = {str(a) for a in assets}
    found: Dict[str, Dict[tuple, Dict[str, Any]]] = {}
    for root in sorted(studio.iterdir()):
        observation_dir = root / "response_observations"
        if not observation_dir.is_dir():
            continue
        for record_file in sorted(observation_dir.glob("*.json")):
            try:
                observation = json.loads(record_file.read_text(
                    encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(observation, dict):
                continue
            if program_id and \
                    str(observation.get("program_id", "")) != program_id:
                continue
            if str(observation.get("asset", "")) not in asset_set:
                continue
            for candidate in _candidates_from_observation(observation):
                key = (candidate.target_path, candidate.query_key,
                       candidate.behavior_class)
                found.setdefault(candidate.asset, {}).setdefault(
                    key, candidate.to_dict())
    return {asset: [found[asset][k] for k in sorted(found[asset])]
            for asset in sorted(found)}
