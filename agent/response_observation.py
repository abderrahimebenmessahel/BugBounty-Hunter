"""Bounded response observations: durable capture and differential comparison.

Priority 1 of the security-testing phase.  The live runner's durable record is
header-bounded by design (the bounded body carrier is released after the
retention pass), which leaves an executed response without any durable
artifact a *differential* comparison could use.  This module closes that gap
without weakening the existing safety property:

* it persists only **derived** facts -- status, content type, content length,
  the classification, the response body's length and digest, and a small
  structural marker set.  The raw body, cookies, credentials and
  authorization material are never written (the capture drops any line whose
  header name is credential-bearing before deriving);
* every record carries the provenance that makes it admissible: program,
  mission, authorization, request, target and capability;
* a *differential signature* makes two observations of the same capability on
  the same canonical target comparable, and the comparison returns an honest
  verdict (DELTA / SAME / INDETERMINATE) with per-field evidence -- never an
  inferred finding.

Nothing here issues a request, mints authority or widens scope; it is a pure
derivation over evidence the campaign already acquired.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

__all__ = [
    "RESPONSE_OBSERVATION_SCHEMA_VERSION",
    "CredentialBearingHeader",
    "ResponseObservation",
    "capture_response_observation",
    "differential_signature",
    "compare_response_observations",
]

RESPONSE_OBSERVATION_SCHEMA_VERSION = "bbh-response-observation-v1"

#: Header names whose values are credential material: a line naming one of
#: these is dropped before any fact is derived.  Fail-closed by construction.
CREDENTIAL_BEARING_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "set-cookie2", "www-authenticate", "proxy-authenticate",
    "x-api-key", "x-auth-token", "x-csrf-token", "x-session-token",
    "x-amz-security-token", "authentication",
})

#: The structural markers a differential comparison may assert on.  These
#: are presence facts about the body (never the body itself): they let the
#: comparison answer "did the response's character change" without keeping
#: a single byte of the response.
_STRUCTURAL_MARKERS: Tuple[Tuple[str, str], ...] = (
    ("html_document", "<html"),
    ("json_payload", "{"),          # refined below by a JSON parse
    ("error_envelope", "error"),
    ("access_denied", "denied"),
    ("not_found", "not found"),
    ("csrf_form", "csrf"),
    ("redirect_target", "redirect"),
    ("plain_text", "user-agent"),
)

#: Credential-shaped tokens that must never reach a derived marker set.
_CREDENTIAL_TOKEN_MARKERS = ("authorization", "bearer ", "token=", "api_key",
                             "apikey", "set-cookie", "password")


@dataclasses.dataclass(frozen=True)
class ResponseObservation:
    """One derived, durable observation of a single authorized response."""

    asset: str
    capability_id: str
    target_url: str
    request_id: str
    mission_id: str
    authorization_id: str
    program_id: str
    status_code: int
    content_length: int
    body_length: int
    body_digest: str
    response_classification: str
    content_type: str
    server: str
    #: The redirect destination, when the response carried a ``Location``.
    #: A response fact, never a credential: the same credential-bearing
    #: screen the body is subject to applies, so a Location carrying a
    #: token is dropped rather than persisted.  Without it a differential
    #: can only tell that a response redirects -- not WHERE it points, which
    #: is the fact the open-redirect class actually measures.
    structural_markers: Tuple[str, ...]
    differential_signature: str
    observation_digest: str
    #: The redirect destination, when the response carried a ``Location``.
    #: A response fact, never a credential -- the credential-bearing screen
    #: the body is subject to applies, so a Location carrying a token is
    #: dropped rather than persisted.  Without it a differential can only
    #: tell that a response redirects, not WHERE it points, which is the
    #: fact the open-redirect class actually measures.
    redirect_target: str = ""
    #: Digest after replacing per-response CSP nonce values with a constant.
    #: Raw body_digest remains untouched; this second fact prevents a nonce
    #: from masquerading as a principal/behavior differential.  Computed over
    #: the same bounded preview, never by retaining additional body material.
    normalized_body_digest: str = ""
    #: Digest of the exact redirect destination.  The durable destination
    #: itself is credential-safe and query-value-free.
    redirect_target_digest: str = ""
    #: Full SHA-256 over the canonical persisted payload (excluding this field).
    #: Empty only on an in-memory dataclass before capture finalizes its record.
    response_payload_digest: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": RESPONSE_OBSERVATION_SCHEMA_VERSION,
            "asset": self.asset,
            "capability_id": self.capability_id,
            "target_url": self.target_url,
            "request_id": self.request_id,
            "mission_id": self.mission_id,
            "authorization_id": self.authorization_id,
            "program_id": self.program_id,
            "status_code": self.status_code,
            "content_length": self.content_length,
            "body_length": self.body_length,
            "body_digest": self.body_digest,
            "normalized_body_digest": self.normalized_body_digest,
            "response_payload_digest": self.response_payload_digest,
            "response_classification": self.response_classification,
            "content_type": self.content_type,
            "server": self.server,
            "redirect_target": self.redirect_target,
            "redirect_target_digest": self.redirect_target_digest,
            "structural_markers": list(self.structural_markers),
            "differential_signature": self.differential_signature,
            "observation_digest": self.observation_digest,
        }


def _is_credential_bearing_line(line: str) -> bool:
    name = line.split(":", 1)[0].strip().lower()
    return name in CREDENTIAL_BEARING_HEADERS


def _stripped(lines: Sequence[str]) -> List[str]:
    """The evidence lines with credential-bearing entries removed."""
    out = []
    for line in lines:
        text = str(line)
        if _is_credential_bearing_line(text):
            continue
        out.append(text)
    return out


def _parse_facts(lines: Sequence[str]) -> Dict[str, Any]:
    facts: Dict[str, Any] = {
        "status_code": 0,
        "content_length": 0,
        "body_length": 0,
        "body_preview": "",
        "response_classification": "",
        "content_type": "",
        "server": "",
        "redirect_target": "",
        "redirect_target_digest": "",
    }
    for line in lines:
        text = str(line)
        if text.startswith("Location:"):
            value = text.split(":", 1)[1].strip()
            # A Location is a response fact, but a destination can carry a
            # session or token in its query, so the same screen the body is
            # subject to applies: a credential-bearing destination is
            # dropped rather than persisted, exactly as the body is.
            from agent.dynamic_discovery import (
                _SECRETISH_QUERY_KEYS, _sanitize_url)
            from urllib.parse import urlsplit
            try:
                redirect_query = urlsplit(value).query
            except ValueError:
                redirect_query = ""
            secret_key = any(_SECRETISH_QUERY_KEYS.match(
                part.split("=", 1)[0]) for part in redirect_query.split("&")
                if part)
            safe = None if secret_key else (
                _sanitize_url(value) if value else None)
            if safe is not None:
                facts["redirect_target"] = safe
                facts["redirect_target_digest"] = hashlib.sha256(
                    value.encode("utf-8", "replace")).hexdigest()
            continue
        if " -> " in text and text.startswith("GET "):
            head = text.split(" -> ", 1)[1].strip()
            digits = "".join(ch for ch in head if ch.isdigit())
            if digits and facts["status_code"] == 0:
                facts["status_code"] = int(digits[:3])
            continue
        if text.startswith("Content-Length:"):
            digits = "".join(ch for ch in text.split(":", 1)[1]
                             if ch.isdigit())
            if digits:
                facts["content_length"] = int(digits)
            continue
        if text.startswith("Response classification:"):
            facts["response_classification"] = (
                text.split(":", 1)[1].strip())
            continue
        if text.startswith("Content-Type:"):
            facts["content_type"] = text.split(":", 1)[1].strip().lower()
            continue
        if text.startswith("Server:"):
            facts["server"] = text.split(":", 1)[1].strip()
            continue
        if text.startswith("Body preview ("):
            marker = "Body preview ("
            end = text.find(" chars): ")
            if end == -1:
                continue
            digits = "".join(ch for ch in text[len(marker):end]
                             if ch.isdigit())
            facts["body_length"] = int(digits) if digits else 0
            body = text[end + len(" chars): "):]
            lowered = body.lower()
            # Fail-closed: a preview carrying credential-shaped text yields
            # no derived fact at all rather than a partially redacted one.
            if any(marker_token in lowered
                   for marker_token in _CREDENTIAL_TOKEN_MARKERS):
                facts["body_length"] = 0
                facts["body_preview"] = ""
                continue
            facts["body_preview"] = body
            continue
    return facts


def _structural_markers(body: str, header_lines: Sequence[str] = ()
                        ) -> Tuple[str, ...]:
    """The derived presence facts of one response.

    ``header_lines`` are the credential-free header lines the evidence
    carries (never a body, never a credential-bearing line).  A ``Location``
    header is a derived fact about the ENDPOINT, not about the body: with
    ``allow_redirects=False`` the transport refuses to follow a 3xx, so the
    destination is observable exactly once, and a redirect whose body is
    empty would otherwise carry no marker at all -- leaving the
    open-redirect behavioural class underivable.
    """
    lowered = body.lower()
    present: List[str] = []
    for name, needle in _STRUCTURAL_MARKERS:
        if needle == "{":
            if "{".lower() in lowered:
                present.append(name)
            continue
        if needle in lowered:
            present.append(name)
    if any(str(line).strip().lower().startswith("location:")
           for line in header_lines):
        present.append("redirect_target")
    return tuple(present)


#: The binding class each duplicate-key capability measures.  Two
#: capabilities in the same class observe the SAME endpoint behaviour
#: (which occurrence of the key the server binds), so their observations
#: on the same canonical target are comparable.  The class keeps the
#: signature from conflating capabilities that measure different things.
_BINDING_CLASS = {
    "controlled_duplicate_parameter_observation":
        "duplicate_key_binding",
    "controlled_duplicate_binding_differential":
        "duplicate_key_binding",
    "controlled_evidence_parameter_observation":
        "evidence_key_binding",
    "controlled_server_side_fetch_observation":
        "client_supplied_fetch",
    "controlled_reflection_context_observation":
        "reflection_context",
}


def _binding_class(capability_id: str) -> str:
    return _BINDING_CLASS.get(str(capability_id), str(capability_id))


def differential_signature(*, capability_id: str, target_url: str
                           ) -> str:
    """The canonical key two observations must share to be comparable.

    The signature covers the semantic BINDING CLASS the capability
    measures (not the exact capability: two capabilities in one class
    observe the same endpoint behaviour), the query key, and the
    canonical target (scheme, host, path -- the query VALUES are the
    input under test, so they are deliberately excluded).  Two
    observations with the same signature differ only in what the
    different inputs produced, which is what makes their comparison
    meaningful.
    """
    parts = urlsplit(str(target_url))
    canonical = "%s://%s%s" % (parts.scheme, parts.hostname or "",
                               parts.path or "/")
    query = parts.query
    key = query.split("=", 1)[0].split("&", 1)[0] if query else ""
    material = "|".join([_binding_class(capability_id), key, canonical])
    return "dsig-" + hashlib.sha256(
        material.encode("utf-8")).hexdigest()[:24]


_RESPONSE_BINDING_FIELDS: Tuple[str, ...] = (
    "asset", "capability_id", "target_url", "request_id", "mission_id",
    "authorization_id", "program_id", "differential_signature",
    "observation_digest",
)


def _response_payload_digest(record: Mapping[str, Any]) -> str:
    """Full SHA-256 of the exact canonical persisted response payload.

    The digest field itself is excluded to avoid a self-reference.  Capture
    computes this before adding its volatile return-only ``record`` and
    ``persistence`` annotations; the JSON file therefore contains exactly the
    mapping this helper verifies on load.
    """
    payload = {key: value for key, value in record.items()
               if key != "response_payload_digest"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _derive_observation_digest(*, signature: str, request_id: str,
                               authorization_id: str, body_digest: str,
                               status_code: int) -> str:
    material = "|".join([str(signature), str(request_id),
                         str(authorization_id), str(body_digest),
                         str(int(status_code or 0))])
    return "robs-" + hashlib.sha256(
        material.encode("utf-8")).hexdigest()[:20]


def _internally_bound_record(record: Mapping[str, Any], path: Path) -> bool:
    """Validate provenance presence and the two deterministic record bindings."""
    if any(not str(record.get(field, "") or "").strip()
           for field in _RESPONSE_BINDING_FIELDS):
        return False
    observation_digest = str(record.get("observation_digest", ""))
    if path.name != observation_digest + ".json":
        return False
    try:
        status_code = int(record.get("status_code", 0) or 0)
        expected_observation = _derive_observation_digest(
            signature=str(record.get("differential_signature", "")),
            request_id=str(record.get("request_id", "")),
            authorization_id=str(record.get("authorization_id", "")),
            body_digest=str(record.get("body_digest", "")),
            status_code=status_code)
        expected_signature = differential_signature(
            capability_id=str(record.get("capability_id", "")),
            target_url=str(record.get("target_url", "")))
    except (TypeError, ValueError):
        return False
    return (observation_digest == expected_observation
            and str(record.get("differential_signature", "")) ==
            expected_signature)


def capture_response_observation(
        root: Path, *, asset: str, capability_id: str, target_url: str,
        request_id: str, mission_id: str, authorization_id: str,
        program_id: str, evidence_lines: Sequence[str],
        ) -> Optional[Dict[str, Any]]:
    """Derive and persist one bounded response observation.

    Returns the durable record, or None when the evidence carries no
    usable response fact (a refusal with no response).  The raw body is
    never persisted: only its length, digest and structural markers.
    """
    lines = _stripped(evidence_lines)
    if not lines:
        return None
    facts = _parse_facts(lines)
    body = str(facts.get("body_preview") or "")
    # The credential-free header lines, which already had their
    # credential-bearing counterparts dropped by ``_stripped``.  A
    # Location among them is a derived fact about the endpoint.
    header_lines = [str(line) for line in lines
                    if str(line).strip().lower().startswith(
                        ("location:", "server:", "content-type:"))]
    markers = _structural_markers(body, header_lines) if (
        body or header_lines) else ()
    body_digest = (hashlib.sha256(
        body.encode("utf-8", "replace")).hexdigest()
        if body else "")
    # A per-response CSP nonce is transport variation, not a behavioral
    # difference.  Normalize only its value, not arbitrary application data.
    normalized_body = re.sub(
        r"(?i)\bnonce\s*=\s*(?:\"[^\"]*\"|'[^']*'|[A-Za-z0-9+/=._-]+)",
        'nonce="<csp-nonce>"', body)
    normalized_digest = (hashlib.sha256(
        normalized_body.encode("utf-8", "replace")).hexdigest()
        if body else "")
    from agent.secret_redaction import redact_secrets
    from agent.dynamic_discovery import (
        _SECRETISH_QUERY_KEYS, _authority_carries_credentials)
    if _authority_carries_credentials(target_url) or \
            redact_secrets(target_url) != target_url:
        return None
    from urllib.parse import urlsplit
    try:
        query = urlsplit(target_url).query
    except ValueError:
        return None
    if any(_SECRETISH_QUERY_KEYS.match(part.split("=", 1)[0])
           for part in query.split("&") if part):
        return None
    signature = differential_signature(capability_id=capability_id,
                                        target_url=target_url)
    observation = ResponseObservation(
        asset=asset,
        capability_id=capability_id,
        target_url=target_url,
        request_id=str(request_id),
        mission_id=str(mission_id),
        authorization_id=str(authorization_id),
        program_id=str(program_id),
        status_code=int(facts.get("status_code") or 0),
        content_length=int(facts.get("content_length") or 0),
        body_length=int(facts.get("body_length") or 0),
        body_digest=body_digest,
        normalized_body_digest=normalized_digest,
        response_classification=redact_secrets(str(
            facts.get("response_classification") or ""))[:256],
        content_type=redact_secrets(str(facts.get("content_type") or ""))[:256],
        server=redact_secrets(str(facts.get("server") or ""))[:256],
        redirect_target=str(facts.get("redirect_target") or ""),
        redirect_target_digest=str(facts.get("redirect_target_digest") or ""),
        structural_markers=markers,
        differential_signature=signature,
        observation_digest=_derive_observation_digest(
            signature=signature, request_id=str(request_id),
            authorization_id=str(authorization_id), body_digest=body_digest,
            status_code=int(facts.get("status_code") or 0)),
    )
    record = observation.to_dict()
    record["response_payload_digest"] = _response_payload_digest(record)
    out_dir = Path(root) / "response_observations"
    path = out_dir / ("%s.json" % observation.observation_digest)
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        handle, tmp_name = tempfile.mkstemp(
            dir=str(out_dir), prefix=".response-")
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(json.dumps(
                    record, indent=2, sort_keys=True).encode("utf-8"))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp_name, path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise
    except OSError:
        # A volatile in-memory derivation is not durable evidence and must not
        # be handed to chaining or independent reproduction as though it were.
        return None
    record["record"] = str(path)
    record["persistence"] = "durable"
    return record


def load_response_observations(root: Path, *, include_legacy: bool = False
                               ) -> List[Dict[str, Any]]:
    """Load internally valid durable observations, fail-closed on tampering.

    Normal callers receive only records whose full payload digest verifies.
    Genuine pre-digest records may be inspected with ``include_legacy=True``;
    they are then explicitly marked ``legacy_unsigned`` and are never returned
    by the default evidence/recovery path.  Legacy compatibility is therefore
    diagnostic, not a promotion of unsigned history into verified evidence.

    Schema, required provenance fields, the filename/observation-digest binding,
    the deterministic differential signature and the payload digest are all
    checked before a signed record is returned.  The scheduler remains
    responsible for cross-checking those facts against its prepared and issued
    operation records.
    """
    out: List[Dict[str, Any]] = []
    out_dir = Path(root) / "response_observations"
    if not out_dir.is_dir():
        return out
    for path in sorted(out_dir.glob("*.json")):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(record, dict) or str(record.get(
                "schema_version", "")) != RESPONSE_OBSERVATION_SCHEMA_VERSION:
            continue
        if not _internally_bound_record(record, path):
            continue
        if "response_payload_digest" not in record:
            if include_legacy:
                record["response_payload_integrity"] = "legacy_unsigned"
                out.append(record)
            continue
        supplied_digest = str(record.get("response_payload_digest", "") or "")
        if not re.fullmatch(r"[0-9a-f]{64}", supplied_digest):
            continue
        try:
            expected_digest = _response_payload_digest(record)
        except (TypeError, ValueError):
            continue
        if supplied_digest != expected_digest:
            continue
        record["response_payload_integrity"] = "verified"
        out.append(record)
    return out


def group_by_endpoint(records: Sequence[Mapping[str, Any]]
                      ) -> Dict[tuple, List[Dict[str, Any]]]:
    """Group retained observations by (asset, path, query key).

    This is the differential's own grouping: two observations of the SAME
    asset on the SAME path under the SAME query key differ only in what the
    different inputs produced, which is what a comparison answers.  The
    binding class stays in the differential signature and keeps its own
    grouping -- it prevents comparing capabilities that measure DIFFERENT
    endpoint behaviours; it must not prevent comparing the same endpoint's
    responses to different values.
    """
    from urllib.parse import parse_qs, urlsplit

    grouped: Dict[tuple, List[Dict[str, Any]]] = {}
    for record in records:
        target = str(record.get("target_url", ""))
        if not target:
            continue
        try:
            parts = urlsplit(target)
        except ValueError:
            continue
        for key in parse_qs(parts.query, keep_blank_values=True):
            grouped.setdefault((str(record.get("asset", "")),
                                parts.path or "/", key), []).append(dict(
                                    record))
    return grouped


def compare_response_observations(
        baseline: Mapping[str, Any], probe: Mapping[str, Any], *,
        require_signature: bool = True
        ) -> Dict[str, Any]:
    """Compare two observations sharing a differential signature.

    An honest verdict: DELTA when a derived fact differs (with the
    per-field evidence), SAME when every derived fact agrees, and
    INDETERMINATE when either observation lacks the fact the comparison
    needs.  The comparison never infers a vulnerability: the caller
    decides what the delta means, and a delta is not a finding.

    ``require_signature`` is the DEFAULT because the signature is one
    honest way to establish comparability: it bundles the binding class,
    the query key and the canonical target, so two observations that share
    it differ only in what the different inputs produced.  When the caller
    has ALREADY established comparability a different way -- the endpoint
    grouping, which pairs observations of the same asset on the same path
    under the same query key -- the signature check would refuse a pair the
    caller has reason to compare.  A behavioural follow-up runs a different
    capability in a different binding class, so its own result could never
    be compared with its baseline until this second basis existed.
    """
    if not baseline or not probe:
        return {"verdict": "INDETERMINATE",
                "reason": "one of the two observations is absent"}
    if not baseline.get("status_code") or not probe.get(
            "status_code"):
        # An observation with no status code has no derived response
        # identity at all: comparing against it would read absence
        # as a delta, which is not honest.
        return {"verdict": "INDETERMINATE",
                "reason": "one of the two observations has no "
                          "response status; the derived facts cannot "
                          "support a differential"}
    if require_signature:
        left = str(baseline.get("differential_signature", "") or "").strip()
        right = str(probe.get("differential_signature", "") or "").strip()
        if not left or not right:
            return {"verdict": "INDETERMINATE",
                    "reason": "one of the two observations has no nonempty "
                              "differential signature; they are not comparable"}
        if left != right:
            return {"verdict": "INDETERMINATE",
                    "reason": "the two observations do not share a "
                              "differential signature; they are not "
                              "comparable"}
    fields = ("status_code", "content_type", "content_length",
              "redirect_target", "redirect_target_digest",
              "body_length", "body_digest",
              "normalized_body_digest", "response_classification")
    deltas: List[Dict[str, Any]] = []
    for field in fields:
        a = baseline.get(field)
        b = probe.get(field)
        a_missing = a in (None, "", 0)
        b_missing = b in (None, "", 0)
        if a_missing != b_missing:
            return {"verdict": "INDETERMINATE",
                    "reason": "the derived fact %s is present on only one "
                              "observation; absence is not a differential" % field}
        if a_missing and b_missing:
            continue
        if a != b:
            deltas.append({"field": field, "baseline": a,
                           "probe": b})
    raw_markers_left = baseline.get("structural_markers")
    raw_markers_right = probe.get("structural_markers")
    if (raw_markers_left is None) != (raw_markers_right is None):
        return {"verdict": "INDETERMINATE",
                "reason": "structural markers are present on only one "
                          "observation; absence is not a differential"}
    markers_left = set(raw_markers_left or ())
    markers_right = set(raw_markers_right or ())
    marker_delta = sorted(markers_right - markers_left)
    marker_loss = sorted(markers_left - markers_right)
    if deltas or marker_delta or marker_loss:
        return {"verdict": "DELTA",
                "field_deltas": deltas,
                "markers_gained": marker_delta,
                "markers_lost": marker_loss,
                "reason": "the derived facts differ between the two "
                          "authorized responses"}
    return {"verdict": "SAME",
            "reason": "every derived fact agrees between the two "
                      "authorized responses"}
