"""Phase 82: durable, provenance-bound observed-link persistence.

This module closes a specific evidence-persistence gap.  The existing bounded
trusted-evidence pipeline (``ControlledEvidenceExecutor.retain_bounded_input``)
already decomposes ONE in-memory 16 KiB response carrier into a transient
``StructuredBodyObservations`` whose ``.links`` / ``.xhr_references`` are
already-sanitized same-origin ``DiscoveredLink`` objects.  That structural link
set, however, is not durable: ``StructuredBodyObservations.from_dict``
deliberately refuses to reload persisted links (the JSON-only reload contract).
Links observed inside the carrier are therefore extracted transiently and then
lost -- they never become reloadable, provenance-bound records.

Phase 82 adds a thin DURABLE layer strictly DOWNSTREAM of that decomposition:

    EvidenceResult (16 KiB carrier)
      -> retain_bounded_input()            [existing, bounded, trusted]
      -> StructuredBodyObservations        [existing transient structure]
      -> build_observed_link_set()         [THIS module]
      -> ObservedLinkSet / ObservedLinkObservation   [durable, reloadable]
      -> ObservedLinkStore.save/load       [persist -> reload -> validate]

Guarantees (see the module tests for the enumerated invariants):

* It is NOT a transport, crawler, or authorization mechanism.  It performs no
  network access and creates nothing that could be interpreted as permission.
  An observed URL is DATA, never authorization -- ``authorization_implied`` is
  structurally always ``False`` and the model has no decision/authorization
  field.  A future controlled campaign that wishes to use one of these links
  MUST still independently perform current program binding, scope validation,
  the Phase 31 hostname gate, auth-compatibility, safety validation, duplicate
  exclusion, budget, and provenance validation.
* Every observation is bound to its source EvidenceResult identity + durable
  digest, its program, its scope-snapshot fingerprint, its source URL digest,
  and its controlled-request / bounded-plan / mission / authorization identity.
  A tamper-evident ``binding_digest`` covers all of those fields; reload
  recomputes and compares it and fails closed on any mismatch.
* The observed URL is persisted VERBATIM as produced by the existing sanitizer.
  Phase 82 never silently rewrites ``http`` -> ``https`` or mutates the path,
  query, fragment, host, or port.  URLs are re-validated on construction AND on
  reload via the EXISTING ``_sanitize_url`` round-trip, which structurally
  excludes userinfo, backslash, non-http(s) schemes, fragments, stripped-query
  value leakage, and over-long / malformed forms.
* The representation has NO field capable of carrying raw body/HTML, cookies,
  Authorization/Bearer headers, passwords, or secrets.  Reload also rejects any
  attempt to smuggle such fields in.
* Persistence is bounded (``MAX_OBSERVED_LINKS`` with a deterministic
  ``truncated`` indicator) and deterministic (stable ordering, stable identity,
  in-source de-duplication).  Provenance is never collapsed across different
  source EvidenceResults: an ``ObservedLinkSet`` is homogeneous by construction
  and the store is keyed by ``source_result_digest``.

This module lives entirely in the unfrozen evidence/discovery/persistence
layer.  It imports only the pre-existing safe sanitizer helpers and touches no
Phase 31 frozen artifact, no transport, and no existing execution record.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from typing import Any, Optional, Tuple

# Reuse the EXISTING exclusion-based sanitizer and credential detector; Phase 82
# introduces no second URL-safety mechanism.  ``controlled_evidence`` already
# imports ``_sanitize_url`` from this same module, so this is an established,
# non-circular dependency (dynamic_discovery does not import this module).
from agent.dynamic_discovery import _authority_carries_credentials, _sanitize_url

__all__ = [
    "PROVENANCE_VERSION",
    "OBSERVED_LINK_SCHEMA_VERSION",
    "OBSERVED_LINK_SET_SCHEMA_VERSION",
    "MAX_OBSERVED_LINKS",
    "MAX_PROVENANCE_ID_LENGTH",
    "MAX_SERIALIZED_RECORD_BYTES",
    "VALID_LINK_KINDS",
    "ObservedLinkObservation",
    "ObservedLinkSet",
    "build_observed_link_set",
    "ObservedLinkStore",
]

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

PROVENANCE_VERSION = 1
OBSERVED_LINK_SCHEMA_VERSION = "bbh-phase82-observed-link-v1"
OBSERVED_LINK_SET_SCHEMA_VERSION = "bbh-phase82-observed-link-set-v1"

# Bounded durable persistence: at most this many observations per source.
MAX_OBSERVED_LINKS = 256

# Provenance identifiers are opaque strings, but the largest identifier the
# repository's own generators emit is ~90 characters (a test-case-derived
# source_result_id); caller-supplied identifiers are the only unbounded inlet.
# 256 is a deliberate fail-closed ceiling far above every legitimate generated
# value; a persisted identifier beyond it is refused rather than truncated.
MAX_PROVENANCE_ID_LENGTH = 256

# Independent serialized-input ceiling. Character limits do not establish a
# universal escaped-JSON byte bound; even structurally valid records exceeding
# this ceiling are refused on load.
MAX_SERIALIZED_RECORD_BYTES = 4 * 1024 * 1024

# Structural origin of an observation.  This is a CLASSIFICATION of where the
# link was seen; it is NOT and never implies authorization.
VALID_LINK_KINDS = ("html_href", "xhr_reference")

# Keys that would represent raw response material or secrets.  They must never
# appear in a serialized observation/set; reload rejects them defensively.
_FORBIDDEN_KEYS = frozenset({
    "body", "body_prefix", "raw", "raw_body", "raw_json", "html", "text",
    "content", "cookie", "cookies", "set-cookie", "authorization", "auth",
    "bearer", "token", "password", "secret", "credential", "credentials",
    "headers", "response",
})

_HEX_DIGITS = frozenset("0123456789abcdef")


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _is_hex64(value: Any) -> bool:
    """True for a lowercase 64-char hex digest (a sha256 hexdigest)."""
    return (isinstance(value, str) and len(value) == 64
            and all(ch in _HEX_DIGITS for ch in value))


def _require_nonempty_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty string")
    if len(value) > MAX_PROVENANCE_ID_LENGTH:
        raise ValueError(f"{label} exceeds MAX_PROVENANCE_ID_LENGTH")
    return value


def _canonical_digest(payload: dict) -> str:
    """Deterministic sha256 over a canonical JSON serialization."""
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _load_json_object(text: str, context: str) -> dict:
    """Parse persisted JSON, rejecting duplicate object members fail-closed.

    Standard last-value duplicate semantics could let a second spelling of a
    binding-relevant field disagree with the digest that was computed over a
    different record, so ambiguity is refused instead of resolved.
    """
    def reject_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON member '{key}' in {context}")
            result[key] = value
        return result

    return json.loads(text, object_pairs_hook=reject_pairs)


def _reject_forbidden_keys(data: dict, context: str) -> None:
    for key in data:
        if isinstance(key, str) and key.lower() in _FORBIDDEN_KEYS:
            raise ValueError(f"forbidden raw/secret field '{key}' in {context}")


# --------------------------------------------------------------------------- #
# Observation
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class ObservedLinkObservation:
    """One durable, provenance-bound observed link.

    Immutable, deterministic, serializable, and reloadable.  The ``observed_url``
    is stored verbatim as produced by the existing bounded extractor; Phase 82
    performs no scheme/path/query/fragment/host/port mutation.  ``binding_digest``
    (computed if not supplied) covers every provenance field, so any tamper is
    detected on reload.
    """

    observed_url: str
    link_kind: str
    program_id: str
    scope_fingerprint: str
    source_result_id: str
    source_result_digest: str
    source_url_digest: str
    controlled_request_id: str
    bounded_plan_id: str
    mission_id: str
    authorization_id: str
    observation_index: int
    schema_version: str = OBSERVED_LINK_SCHEMA_VERSION
    provenance_version: int = PROVENANCE_VERSION
    binding_digest: str = ""

    # ----- validation & derived binding ----- #

    def __post_init__(self) -> None:
        # Version pins first (a wrong version is a hard reject).
        if self.schema_version != OBSERVED_LINK_SCHEMA_VERSION:
            raise ValueError("observed-link schema version mismatch")
        if (type(self.provenance_version) is not int
                or self.provenance_version != PROVENANCE_VERSION):
            raise ValueError("observed-link provenance version mismatch")

        # Classification.
        if self.link_kind not in VALID_LINK_KINDS:
            raise ValueError(f"invalid link_kind: {self.link_kind!r}")

        # Provenance identity fields.
        _require_nonempty_str(self.program_id, "program_id")
        _require_nonempty_str(self.source_result_id, "source_result_id")
        _require_nonempty_str(self.controlled_request_id, "controlled_request_id")
        _require_nonempty_str(self.bounded_plan_id, "bounded_plan_id")
        _require_nonempty_str(self.mission_id, "mission_id")
        _require_nonempty_str(self.authorization_id, "authorization_id")
        if not _is_hex64(self.scope_fingerprint):
            raise ValueError("scope_fingerprint must be a sha256 hex digest")
        if not _is_hex64(self.source_result_digest):
            raise ValueError("source_result_digest must be a sha256 hex digest")
        if not _is_hex64(self.source_url_digest):
            raise ValueError("source_url_digest must be a sha256 hex digest")

        if not isinstance(self.observation_index, int) or isinstance(
                self.observation_index, bool) or self.observation_index < 0:
            raise ValueError("observation_index must be a non-negative int")

        # URL safety: verbatim round-trip through the EXISTING sanitizer.  This
        # rejects userinfo, backslash, non-http(s) schemes, fragments, stripped
        # query-value leakage, over-long / malformed forms, and any generated /
        # template / synthesized-query shape that would not survive unchanged.
        if not isinstance(self.observed_url, str) or not self.observed_url:
            raise ValueError("observed_url must be a non-empty string")
        if "\\" in self.observed_url:
            raise ValueError("observed_url contains a backslash")
        if _authority_carries_credentials(self.observed_url):
            raise ValueError("observed_url carries userinfo credentials")
        if _sanitize_url(self.observed_url) != self.observed_url:
            raise ValueError("observed_url is not in verbatim safe canonical form")

        # Tamper-evident binding digest.
        expected = self._compute_binding_digest()
        if not self.binding_digest:
            object.__setattr__(self, "binding_digest", expected)
        elif self.binding_digest != expected:
            raise ValueError("observed-link binding digest mismatch (tamper)")

    def _binding_payload(self) -> dict:
        # Every field that provenance depends on participates in the digest.
        return {
            "schema_version": self.schema_version,
            "provenance_version": self.provenance_version,
            "observed_url": self.observed_url,
            "link_kind": self.link_kind,
            "program_id": self.program_id,
            "scope_fingerprint": self.scope_fingerprint,
            "source_result_id": self.source_result_id,
            "source_result_digest": self.source_result_digest,
            "source_url_digest": self.source_url_digest,
            "controlled_request_id": self.controlled_request_id,
            "bounded_plan_id": self.bounded_plan_id,
            "mission_id": self.mission_id,
            "authorization_id": self.authorization_id,
            "observation_index": self.observation_index,
        }

    def _compute_binding_digest(self) -> str:
        return _canonical_digest(self._binding_payload())

    # ----- derived, non-persisted-authority views ----- #

    @property
    def observation_id(self) -> str:
        """Deterministic identity from (source result, index, URL)."""
        raw = f"{self.source_result_id}\x1f{self.observation_index}\x1f{self.observed_url}"
        return "olink-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    @property
    def authorization_implied(self) -> bool:
        """An observed URL is DATA, never authorization.  Always ``False``."""
        return False

    # ----- serialization ----- #

    def to_dict(self) -> dict:
        data = self._binding_payload()
        data["binding_digest"] = self.binding_digest
        data["observation_id"] = self.observation_id
        # Explicit, constant, non-binding marker documenting that persistence of
        # a link never confers permission.
        data["authorization_implied"] = False
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "ObservedLinkObservation":
        if not isinstance(data, dict):
            raise ValueError("observed-link record must be a dict")
        _reject_forbidden_keys(data, "observed-link record")
        # Reload verifies stored integrity metadata; only fresh construction
        # may derive it.  No persisted security/provenance field is repaired.
        if not _is_hex64(data.get("binding_digest")):
            raise ValueError("persisted binding_digest required")
        if data.get("schema_version") != OBSERVED_LINK_SCHEMA_VERSION:
            raise ValueError("persisted observation schema_version invalid")
        if (type(data.get("provenance_version")) is not int
                or data["provenance_version"] != PROVENANCE_VERSION):
            raise ValueError("persisted observation provenance_version invalid")
        if data.get("authorization_implied", False) is not False:
            raise ValueError("authorization_implied must be false")

        obs = cls(
            observed_url=data.get("observed_url", ""),
            link_kind=data.get("link_kind", ""),
            program_id=data.get("program_id", ""),
            scope_fingerprint=data.get("scope_fingerprint", ""),
            source_result_id=data.get("source_result_id", ""),
            source_result_digest=data.get("source_result_digest", ""),
            source_url_digest=data.get("source_url_digest", ""),
            controlled_request_id=data.get("controlled_request_id", ""),
            bounded_plan_id=data.get("bounded_plan_id", ""),
            mission_id=data.get("mission_id", ""),
            authorization_id=data.get("authorization_id", ""),
            observation_index=data.get("observation_index", -1),
            schema_version=data["schema_version"],
            provenance_version=data["provenance_version"],
            binding_digest=data["binding_digest"],
        )
        # Identity must also be internally consistent when it was persisted.
        persisted_id = data.get("observation_id")
        if "observation_id" in data and persisted_id != obs.observation_id:
            raise ValueError("observed-link observation_id mismatch (tamper)")
        return obs


# --------------------------------------------------------------------------- #
# Set
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class ObservedLinkSet:
    """A durable, homogeneous set of observations from ONE source EvidenceResult.

    Every observation shares the set's source binding; provenance is never
    collapsed across different source results.  Ordering is deterministic and
    indices are contiguous.  A ``set_binding_digest`` seals the shared binding,
    the ``truncated`` flag, the count, and the ordered per-observation digests.
    """

    program_id: str
    scope_fingerprint: str
    source_result_id: str
    source_result_digest: str
    source_url_digest: str
    controlled_request_id: str
    bounded_plan_id: str
    mission_id: str
    authorization_id: str
    #: Safe/canonical representation of the request target (query VALUES
    #: stripped, credentials rejected) -- the only form a consumer may handle.
    #: Empty on records written before the verbatim/canonical split; such
    #: records keep the legacy verbatim-digest binding unchanged.
    source_url_canonical: str = ""
    observations: Tuple[ObservedLinkObservation, ...] = ()
    truncated: bool = False
    schema_version: str = OBSERVED_LINK_SET_SCHEMA_VERSION
    provenance_version: int = PROVENANCE_VERSION
    set_binding_digest: str = ""

    def __post_init__(self) -> None:
        if self.schema_version != OBSERVED_LINK_SET_SCHEMA_VERSION:
            raise ValueError("observed-link-set schema version mismatch")
        if (type(self.provenance_version) is not int
                or self.provenance_version != PROVENANCE_VERSION):
            raise ValueError("observed-link-set provenance version mismatch")

        _require_nonempty_str(self.program_id, "program_id")
        _require_nonempty_str(self.source_result_id, "source_result_id")
        _require_nonempty_str(self.controlled_request_id, "controlled_request_id")
        _require_nonempty_str(self.bounded_plan_id, "bounded_plan_id")
        _require_nonempty_str(self.mission_id, "mission_id")
        _require_nonempty_str(self.authorization_id, "authorization_id")
        if not _is_hex64(self.scope_fingerprint):
            raise ValueError("scope_fingerprint must be a sha256 hex digest")
        if not _is_hex64(self.source_result_digest):
            raise ValueError("source_result_digest must be a sha256 hex digest")
        if not _is_hex64(self.source_url_digest):
            raise ValueError("source_url_digest must be a sha256 hex digest")
        # The canonical form is the only representation a consumer may handle,
        # so if a record carries one it must itself be verbatim-safe.  This is
        # a producer-side invariant; a record that fails it is refused rather
        # than repaired on reload.
        if self.source_url_canonical:
            if not isinstance(self.source_url_canonical, str):
                raise ValueError("source_url_canonical must be a string")
            if _sanitize_url(self.source_url_canonical) != self.source_url_canonical:
                raise ValueError(
                    "source_url_canonical must be in verbatim safe canonical form")

        if not isinstance(self.truncated, bool):
            raise ValueError("truncated must be a bool")
        if not isinstance(self.observations, tuple):
            raise ValueError("observations must be a tuple")
        if len(self.observations) > MAX_OBSERVED_LINKS:
            raise ValueError("observed-link set exceeds MAX_OBSERVED_LINKS")

        seen_urls = set()
        for index, obs in enumerate(self.observations):
            if not isinstance(obs, ObservedLinkObservation):
                raise ValueError("observations must be ObservedLinkObservation")
            # Homogeneity: no cross-source contamination inside one set.
            if (obs.program_id != self.program_id
                    or obs.scope_fingerprint != self.scope_fingerprint
                    or obs.source_result_id != self.source_result_id
                    or obs.source_result_digest != self.source_result_digest
                    or obs.source_url_digest != self.source_url_digest
                    or obs.controlled_request_id != self.controlled_request_id
                    or obs.bounded_plan_id != self.bounded_plan_id
                    or obs.mission_id != self.mission_id
                    or obs.authorization_id != self.authorization_id):
                raise ValueError("observation source binding mismatch")
            if obs.observation_index != index:
                raise ValueError("observation indices must be contiguous 0..n-1")
            if obs.observed_url in seen_urls:
                raise ValueError("duplicate observed_url within a set")
            seen_urls.add(obs.observed_url)

        expected = self._compute_set_binding_digest()
        if not self.set_binding_digest:
            object.__setattr__(self, "set_binding_digest", expected)
        elif self.set_binding_digest != expected:
            raise ValueError("observed-link-set binding digest mismatch (tamper)")

    def _set_binding_payload(self) -> dict:
        payload = {
            "schema_version": self.schema_version,
            "provenance_version": self.provenance_version,
            "program_id": self.program_id,
            "scope_fingerprint": self.scope_fingerprint,
            "source_result_id": self.source_result_id,
            "source_result_digest": self.source_result_digest,
            "source_url_digest": self.source_url_digest,
            "controlled_request_id": self.controlled_request_id,
            "bounded_plan_id": self.bounded_plan_id,
            "mission_id": self.mission_id,
            "authorization_id": self.authorization_id,
            "truncated": self.truncated,
            "count": len(self.observations),
            "observation_binding_digests": [o.binding_digest for o in self.observations],
        }
        # Conditional, not unconditional: records persisted before the
        # verbatim/canonical split were sealed without this key, so including it
        # unconditionally (even as "") would change every stored digest and
        # turn a backwards-compatible addition into a mass reload failure.
        if self.source_url_canonical:
            payload["source_url_canonical"] = self.source_url_canonical
        return payload

    def _compute_set_binding_digest(self) -> str:
        return _canonical_digest(self._set_binding_payload())

    @property
    def observed_urls(self) -> Tuple[str, ...]:
        """Ordered observed URLs (input for a future, independently-gated run)."""
        return tuple(o.observed_url for o in self.observations)

    def to_dict(self) -> dict:
        data = {
            "schema_version": self.schema_version,
            "provenance_version": self.provenance_version,
            "program_id": self.program_id,
            "scope_fingerprint": self.scope_fingerprint,
            "source_result_id": self.source_result_id,
            "source_result_digest": self.source_result_digest,
            "source_url_digest": self.source_url_digest,
            "controlled_request_id": self.controlled_request_id,
            "bounded_plan_id": self.bounded_plan_id,
            "mission_id": self.mission_id,
            "authorization_id": self.authorization_id,
            # Emitted only when set, so a pre-split persisted record stays
            # byte-canonical: the strict evidence-record admission compares the
            # stored payload against this round-trip.  An empty key would make
            # every historical record noncanonical without adding any fact.
            "truncated": self.truncated,
            "set_binding_digest": self.set_binding_digest,
            "observations": [o.to_dict() for o in self.observations],
        }
        if self.source_url_canonical:
            data["source_url_canonical"] = self.source_url_canonical
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "ObservedLinkSet":
        if not isinstance(data, dict):
            raise ValueError("observed-link-set record must be a dict")
        _reject_forbidden_keys(data, "observed-link-set record")
        # Reload verifies a stored digest; only fresh construction may create it.
        if not _is_hex64(data.get("set_binding_digest")):
            raise ValueError("persisted set_binding_digest required")
        if data.get("schema_version") != OBSERVED_LINK_SET_SCHEMA_VERSION:
            raise ValueError("persisted set schema_version invalid")
        if (type(data.get("provenance_version")) is not int
                or data["provenance_version"] != PROVENANCE_VERSION):
            raise ValueError("persisted set provenance_version invalid")
        if type(data.get("truncated")) is not bool:
            raise ValueError("persisted truncated must be a bool")
        raw_obs = data.get("observations")
        if not isinstance(raw_obs, list):
            raise ValueError("observations must be a list")
        if len(raw_obs) > MAX_OBSERVED_LINKS:
            raise ValueError("observed-link set exceeds MAX_OBSERVED_LINKS")
        observations = tuple(ObservedLinkObservation.from_dict(item) for item in raw_obs)
        return cls(
            program_id=data.get("program_id", ""),
            scope_fingerprint=data.get("scope_fingerprint", ""),
            source_result_id=data.get("source_result_id", ""),
            source_result_digest=data.get("source_result_digest", ""),
            source_url_digest=data.get("source_url_digest", ""),
            controlled_request_id=data.get("controlled_request_id", ""),
            bounded_plan_id=data.get("bounded_plan_id", ""),
            mission_id=data.get("mission_id", ""),
            authorization_id=data.get("authorization_id", ""),
            source_url_canonical=data.get("source_url_canonical", ""),
            observations=observations,
            truncated=data["truncated"],
            schema_version=data["schema_version"],
            provenance_version=data["provenance_version"],
            set_binding_digest=data["set_binding_digest"],
        )


# --------------------------------------------------------------------------- #
# Factory: bridge from the existing bounded decomposition
# --------------------------------------------------------------------------- #

# Attributes the factory reads from a StructuredBodyObservations (duck-typed to
# avoid a hard import / any import cycle with controlled_evidence).
_REQUIRED_STRUCTURED_STR_FIELDS = (
    "source_result_id", "controlled_request_id", "bounded_plan_id",
    "program_id", "mission_id", "authorization_id", "source_url_digest",
)


def build_observed_link_set(
    structured: Any, *, source_result_digest: str, scope_fingerprint: str,
) -> ObservedLinkSet:
    """Build a durable ``ObservedLinkSet`` from a transient decomposition.

    ``structured`` is the in-memory ``StructuredBodyObservations`` returned by
    ``ControlledEvidenceExecutor.retain_bounded_input`` -- the existing bounded
    trusted-evidence stage.  ``source_result_digest`` is the durable ledger
    identity digest of the source EvidenceResult, and ``scope_fingerprint`` is
    the source scope-snapshot fingerprint
    (``ScopeMatch.scope_snapshot_fingerprint``).

    No network access, no transport, no authorization, no Phase 31 bypass: this
    only re-packages already-sanitized, already-bounded structural observations.
    """
    if not _is_hex64(source_result_digest):
        raise ValueError("source_result_digest must be a sha256 hex digest")
    if not _is_hex64(scope_fingerprint):
        raise ValueError("scope_fingerprint must be a sha256 hex digest")

    for name in _REQUIRED_STRUCTURED_STR_FIELDS:
        if not isinstance(getattr(structured, name, None), str) or not getattr(structured, name):
            raise ValueError(f"structured observations missing provenance field: {name}")

    links = tuple(getattr(structured, "links", ()) or ())
    xhr = tuple(getattr(structured, "xhr_references", ()) or ())

    # Deterministic ordered candidates: HTML links first, then XHR references
    # not already present.  De-duplicate by observed URL, preserving first index.
    ordered: list = []
    seen: set = set()
    for item in links:
        url = getattr(item, "url", None)
        if (isinstance(url, str) and url and url not in seen
                and "\\" not in url and not _authority_carries_credentials(url)
                and _sanitize_url(url) == url):
            ordered.append((url, "html_href"))
            seen.add(url)
    for item in xhr:
        url = getattr(item, "url", None)
        if (isinstance(url, str) and url and url not in seen
                and "\\" not in url and not _authority_carries_credentials(url)
                and _sanitize_url(url) == url):
            ordered.append((url, "xhr_reference"))
            seen.add(url)

    truncated = len(ordered) > MAX_OBSERVED_LINKS
    ordered = ordered[:MAX_OBSERVED_LINKS]

    observations = tuple(
        ObservedLinkObservation(
            observed_url=url,
            link_kind=kind,
            program_id=structured.program_id,
            scope_fingerprint=scope_fingerprint,
            source_result_id=structured.source_result_id,
            source_result_digest=source_result_digest,
            source_url_digest=structured.source_url_digest,
            controlled_request_id=structured.controlled_request_id,
            bounded_plan_id=structured.bounded_plan_id,
            mission_id=structured.mission_id,
            authorization_id=structured.authorization_id,
            observation_index=index,
        )
        for index, (url, kind) in enumerate(ordered)
    )

    return ObservedLinkSet(
        program_id=structured.program_id,
        scope_fingerprint=scope_fingerprint,
        source_result_id=structured.source_result_id,
        source_result_digest=source_result_digest,
        source_url_digest=structured.source_url_digest,
        # Optional, not required: a producer that has not been updated to pin
        # the canonical form still builds a valid legacy-shape record, and the
        # consumer then keeps its legacy verbatim-digest binding.
        source_url_canonical=getattr(structured, "source_url_canonical", ""),
        controlled_request_id=structured.controlled_request_id,
        bounded_plan_id=structured.bounded_plan_id,
        mission_id=structured.mission_id,
        authorization_id=structured.authorization_id,
        observations=observations,
        truncated=truncated,
    )


# --------------------------------------------------------------------------- #
# Durable store (persist -> reload -> validate)
# --------------------------------------------------------------------------- #

class ObservedLinkStore:
    """Minimal JSON store keyed by ``source_result_digest``.

    One durable set per source EvidenceResult; two different sources therefore
    never share a file, so provenance is never collapsed across sources.  Load
    routes through ``ObservedLinkSet.from_dict``, so any corruption or tamper
    fails closed.  The store writes only under the caller-provided ``root``; it
    never writes into any existing execution-record tree on its own.
    """

    def __init__(self, root: str) -> None:
        self.root = str(root)

    def path_for(self, source_result_digest: str) -> str:
        if not _is_hex64(source_result_digest):
            raise ValueError("source_result_digest must be a sha256 hex digest")
        return os.path.join(self.root, f"{source_result_digest}.json")

    def save(self, link_set: ObservedLinkSet) -> str:
        if not isinstance(link_set, ObservedLinkSet):
            raise ValueError("save expects an ObservedLinkSet")
        path = self.path_for(link_set.source_result_digest)
        os.makedirs(self.root, exist_ok=True)
        payload = json.dumps(link_set.to_dict(), sort_keys=True,
                             separators=(",", ":"), ensure_ascii=True)
        tmp = f"{path}.tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write(payload)
        os.replace(tmp, path)
        return path

    def load(self, source_result_digest: str) -> Optional[ObservedLinkSet]:
        path = self.path_for(source_result_digest)
        if not os.path.exists(path):
            return None
        if os.path.getsize(path) > MAX_SERIALIZED_RECORD_BYTES:
            raise ValueError("persisted record exceeds MAX_SERIALIZED_RECORD_BYTES")
        # The opened stream, not the earlier path stat, bounds the actual read.
        with open(path, "rb") as handle:
            payload = handle.read(MAX_SERIALIZED_RECORD_BYTES + 1)
        if len(payload) > MAX_SERIALIZED_RECORD_BYTES:
            raise ValueError("persisted record exceeds MAX_SERIALIZED_RECORD_BYTES")
        data = _load_json_object(payload.decode("utf-8"), "observed-link-set record")
        link_set = ObservedLinkSet.from_dict(data)
        # The filename key must match the reloaded record's own binding.
        if link_set.source_result_digest != source_result_digest:
            raise ValueError("stored source_result_digest mismatch")
        return link_set
