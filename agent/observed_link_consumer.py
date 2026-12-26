"""Phase 82B: the production consumer boundary for durable observed links.

Phase 82 (``agent/observed_links.py``) made observed links DURABLE and
tamper-evident, but deliberately stopped short of *enforcement*: its store is
keyed only by ``source_result_digest`` and has no notion of a "currently
active" program or scope.  A record persisted while researching program A
therefore LOADS cleanly for a consumer operating on program B -- it merely
self-identifies as A.  Detecting that is the consumer's duty, and the Phase 82A
acceptance recorded it as the single most important item to carry into wiring.

This module is that consumer boundary.  It is the ONLY supported way for the
production research pipeline to turn a persisted ``ObservedLinkSet`` back into
Discovery Intelligence input, and it refuses -- fail-closed -- unless the
record's persisted provenance matches the CURRENTLY ACTIVE program and scope
context.

The central invariant is unchanged and is *not* relaxed here:

    OBSERVED LINK != AUTHORIZATION

Everything this module emits is a ``DiscoveryObservation``: a human-approval
candidate input.  It is never a test authorization, never a navigation
instruction, and never a substitute for the Phase 31 gate.  A link that
survives this boundary must STILL independently pass program binding, scope
validation, the Phase 31 hostname/path/scheme gate, auth-compatibility,
duplicate exclusion, budget, and provenance validation before anything may be
requested.  This module performs no network access of any kind.

Why the expected scope fingerprint is NOT a parameter
-----------------------------------------------------
The obvious API shape is ``validate(record, expected_program_id,
expected_scope_fingerprint, ...)``.  That is weaker than this repository can
support, because nothing prevents a caller from sourcing that string from the
record itself (``link_set.scope_fingerprint``), which makes the comparison
self-referential and therefore vacuous.  Instead this boundary accepts the LIVE
``ScopeValidator`` and DERIVES the expected fingerprint from the currently
loaded scope snapshot via ``ScopeValidator.match(...)``.  The caller cannot
supply it, so the comparison is always against the active context.  This mirrors
the established precedent in ``dynamic_discovery.consume_json_observations``,
which already derives ``scope_fingerprint`` from ``ScopeMatch`` rather than
reading it from the structure it is consuming.

Legacy v1 scopes are refused outright: ``ScopeValidator.match`` returns an empty
``scope_snapshot_fingerprint`` for ``semantics_version < 2``, and comparing
``"" == ""`` would silently pass every cross-scope replay.  A boundary that
cannot prove scope identity must not admit the record.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Optional, Tuple
from urllib.parse import urlsplit

# Reuse the EXISTING safe primitives; Phase 82B introduces no second URL-safety
# mechanism, no second scope mechanism, and no transport.
from agent.dynamic_discovery import DiscoveryObservation, _sanitize_url
from agent.observed_links import (
    ObservedLinkSet, ObservedLinkStore, build_observed_link_set)
from scope_validator import ScopeValidator

__all__ = [
    "ObservedLinkConsumerError",
    "ObservedLinkConsumption",
    "validate_observed_link_set_for_consumer",
    "consume_observed_links",
    "persist_observed_links",
]

_HEX_DIGITS = frozenset("0123456789abcdef")

# Default ports are origin-equivalent to their absent form (RFC 6454).
_DEFAULT_PORTS = {"http": 80, "https": 443}


class ObservedLinkConsumerError(Exception):
    """Fail-closed refusal at the observed-link consumer boundary."""


def _is_hex64(value: Any) -> bool:
    return (isinstance(value, str) and len(value) == 64
            and all(ch in _HEX_DIGITS for ch in value))


def _origin_of(url: str) -> Optional[Tuple[str, str, Optional[int]]]:
    """Return the true origin ``(scheme, host, port)``, or ``None`` if unparseable.

    Origin comparison is scheme-aware on purpose.  Comparing hostnames alone
    would treat an ``http://`` link observed on an ``https://`` page as
    same-origin and admit a protocol downgrade into the discovery pipeline.
    """
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    if not scheme or not host:
        return None
    if port is not None and port == _DEFAULT_PORTS.get(scheme):
        port = None
    return (scheme, host, port)


@dataclass(frozen=True)
class ObservedLinkConsumption:
    """Result of admitting one persisted observed-link set.

    ``scope_fingerprint`` is the fingerprint that was ENFORCED -- it is derived
    from the live ``ScopeValidator``, not copied from the consumed record.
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
    accepted: Tuple[DiscoveryObservation, ...] = ()
    ignored: Tuple[Tuple[str, str], ...] = ()  # (observed URL, stable reason)
    truncated: bool = False

    def to_dict(self) -> dict:
        return {
            "program_id": self.program_id,
            "scope_fingerprint": self.scope_fingerprint,
            "source_result_id": self.source_result_id,
            "source_result_digest": self.source_result_digest,
            "source_url_digest": self.source_url_digest,
            "controlled_request_id": self.controlled_request_id,
            "bounded_plan_id": self.bounded_plan_id,
            "mission_id": self.mission_id,
            "authorization_id": self.authorization_id,
            "accepted": [item.to_safe_dict() for item in self.accepted],
            "ignored": [list(item) for item in self.ignored],
            "truncated": self.truncated,
            # Structural, always-true statements of non-authorization.
            "approval_required": True,
            "test_authorized": False,
            "authorization_implied": False,
        }


def validate_observed_link_set_for_consumer(
    link_set: Any,
    *,
    source_url: str,
    program_id: str,
    scope_validator: ScopeValidator,
    expected_source_result_digest: str = "",
) -> str:
    """Enforce that a persisted set belongs to the ACTIVE program and scope.

    Returns the live scope-snapshot fingerprint that was enforced.  Raises
    ``ObservedLinkConsumerError`` on any mismatch; there is no partial-success
    or warn-only path.

    ``program_id`` and ``scope_validator`` describe the CURRENT research
    context.  Nothing here is read from the record and then trusted: the
    program is compared against the caller's active program, the scope
    fingerprint is derived from the live validator, and the source URL digest
    is recomputed from the URL the consumer is actually operating on.
    """
    # Structural identity, not duck-typing: accepting an arbitrary object with
    # the right attribute names would let a caller hand-roll a "record" that
    # never passed ObservedLinkSet's tamper-evident validation.
    if not isinstance(link_set, ObservedLinkSet):
        raise ObservedLinkConsumerError(
            "observed-link consumption requires an ObservedLinkSet")
    if not isinstance(program_id, str) or not program_id:
        raise ObservedLinkConsumerError("active program_id required")
    if scope_validator is None or not hasattr(scope_validator, "match"):
        raise ObservedLinkConsumerError("active scope validator required")

    # --- cross-program replay -------------------------------------------- #
    if link_set.program_id != program_id:
        raise ObservedLinkConsumerError(
            "observed-link set belongs to a different program "
            "(cross-program replay refused)")

    # --- record substitution --------------------------------------------- #
    if expected_source_result_digest:
        if not _is_hex64(expected_source_result_digest):
            raise ObservedLinkConsumerError(
                "expected_source_result_digest must be a sha256 hex digest")
        if link_set.source_result_digest != expected_source_result_digest:
            raise ObservedLinkConsumerError(
                "observed-link set source result digest mismatch "
                "(record substitution refused)")

    # --- source URL binding, recomputed live ------------------------------ #
    if not isinstance(source_url, str) or not source_url:
        raise ObservedLinkConsumerError("source_url required")
    safe_source = _sanitize_url(source_url)
    if safe_source is None:
        raise ObservedLinkConsumerError("observed-link source URL invalid")
    # The caller supplies the operator-pinned request URL (query values
    # included); the record sealed sha256 of exactly that string at retention,
    # so this binds the retained evidence to the exact approved target.  This
    # works for every record ever persisted -- no historical rewrite needed.
    if link_set.source_url_digest != hashlib.sha256(
            source_url.encode("utf-8")).hexdigest():
        raise ObservedLinkConsumerError(
            "observed-link set source URL provenance mismatch")
    # If the record additionally pins the safe canonical form, the caller's URL
    # must canonicalize to it -- a second, representation-level binding that
    # catches a URL which hashes correctly only by coincidence of form.
    if link_set.source_url_canonical and safe_source != link_set.source_url_canonical:
        raise ObservedLinkConsumerError(
            "observed-link set source URL canonical form mismatch")

    source_origin = _origin_of(safe_source)
    if source_origin is None:
        raise ObservedLinkConsumerError("observed-link source origin invalid")

    # --- cross-scope replay, derived from the LIVE scope ------------------ #
    match = scope_validator.match(program_id, source_origin[1])
    if match is None:
        raise ObservedLinkConsumerError(
            "observed-link source is outside the currently active scope")
    live_fingerprint = getattr(match, "scope_snapshot_fingerprint", "")
    if not _is_hex64(live_fingerprint):
        # semantics_version < 2 yields "" -- an unprovable scope identity.
        raise ObservedLinkConsumerError(
            "active scope has no snapshot fingerprint; cross-scope replay "
            "cannot be proven (legacy scope semantics refused)")
    if link_set.scope_fingerprint != live_fingerprint:
        raise ObservedLinkConsumerError(
            "observed-link set belongs to a different scope snapshot "
            "(cross-scope replay refused)")

    return live_fingerprint


def _observed_link_rejection_reason(
    url: str, *, source_origin: Tuple[str, str, Optional[int]],
    program_id: str, scope_validator: ScopeValidator,
) -> str:
    """Classify a URL without producing a discovery object or permission."""
    if _sanitize_url(url) != url:
        return "url_not_safely_representable"
    candidate_origin = _origin_of(url)
    if candidate_origin is None:
        return "url_not_safely_representable"
    if candidate_origin[0] != source_origin[0]:
        return "protocol_downgrade"
    if candidate_origin[1] != source_origin[1]:
        return "external_url"
    if candidate_origin[2] != source_origin[2]:
        return "port_mismatch"
    if scope_validator.match(program_id, candidate_origin[1]) is None:
        return "url_outside_scope"
    return ""


def consume_observed_links(
    link_set: Any,
    *,
    source_url: str,
    program_id: str,
    scope_validator: ScopeValidator,
    session_id: str,
    principal_id: str,
    expected_source_result_digest: str = "",
) -> ObservedLinkConsumption:
    """Admit a persisted observed-link set into Discovery Intelligence input.

    The set must first clear ``validate_observed_link_set_for_consumer``.  Each
    observed URL is then independently re-checked against the CURRENT context:
    it must still sanitize identically, still share the source's true origin
    (scheme, host, and port), and still be in scope under the live validator --
    scope can legitimately shrink between observation and consumption.

    Accepted entries become ``DiscoveryObservation`` values suitable for
    ``dynamic_discovery.separate_candidates``.  They carry no authorization and
    no raw response material.
    """
    if not isinstance(session_id, str) or not session_id:
        raise ObservedLinkConsumerError("session_id required")
    if not isinstance(principal_id, str) or not principal_id:
        raise ObservedLinkConsumerError("principal_id required")

    live_fingerprint = validate_observed_link_set_for_consumer(
        link_set, source_url=source_url, program_id=program_id,
        scope_validator=scope_validator,
        expected_source_result_digest=expected_source_result_digest)

    source_origin = _origin_of(_sanitize_url(source_url))

    accepted = []
    ignored = []
    for obs in link_set.observations:
        url = obs.observed_url
        reason = _observed_link_rejection_reason(
            url, source_origin=source_origin, program_id=program_id,
            scope_validator=scope_validator)
        if reason:
            ignored.append((url, reason))
            continue

        # Query VALUES were already stripped and secret-shaped names already
        # dropped by _sanitize_url at persistence time; only names remain.
        query = urlsplit(url).query
        parameter_names = tuple(
            name for name in
            (pair.split("=", 1)[0] for pair in query.split("&") if pair)
            if name)[:20]

        accepted.append(DiscoveryObservation(
            # Reuse the durable, tamper-checked identity so provenance is
            # traceable end to end, through separate_candidates' source_evidence_id.
            observation_id=obs.observation_id,
            session_id=session_id,
            principal_id=principal_id,
            program_id=program_id,
            normalized_url=url,
            origin=source_origin[1],
            method="GET",
            status=0,
            resource_type="navigation",
            transition_type="link",
            depth=0,
            parameter_names=parameter_names,
            response_class="unknown",
            provenance_notes=(
                f"observed_link:{obs.link_kind}:{link_set.source_result_id}:"
                f"{link_set.controlled_request_id}")))

    return ObservedLinkConsumption(
        program_id=program_id,
        scope_fingerprint=live_fingerprint,
        source_result_id=link_set.source_result_id,
        source_result_digest=link_set.source_result_digest,
        source_url_digest=link_set.source_url_digest,
        controlled_request_id=link_set.controlled_request_id,
        bounded_plan_id=link_set.bounded_plan_id,
        mission_id=link_set.mission_id,
        authorization_id=link_set.authorization_id,
        accepted=tuple(accepted),
        ignored=tuple(ignored),
        truncated=link_set.truncated)


def persist_observed_links(
    structured: Any,
    *,
    source_result_digest: str,
    source_url: str,
    program_id: str,
    scope_validator: ScopeValidator,
    store: ObservedLinkStore,
) -> ObservedLinkSet:
    """Persist one bounded decomposition's observed links, binding live scope.

    This is the write-side counterpart of ``consume_observed_links`` and exists
    for the same reason: ``build_observed_link_set`` takes ``scope_fingerprint``
    as a plain string, so a caller could stamp a record with a fingerprint that
    does not describe the scope actually in force.  Here the fingerprint is
    derived from the live ``ScopeValidator``, so the persisted binding is
    truthful by construction and the consumer's later comparison is meaningful.

    Sets with no observations are still persisted: "this source yielded no
    usable links" is a truthful, provenance-bound fact, not an absence.
    """
    if not isinstance(program_id, str) or not program_id:
        raise ObservedLinkConsumerError("active program_id required")
    if scope_validator is None or not hasattr(scope_validator, "match"):
        raise ObservedLinkConsumerError("active scope validator required")
    if not isinstance(store, ObservedLinkStore):
        raise ObservedLinkConsumerError("persist requires an ObservedLinkStore")
    if getattr(structured, "program_id", None) != program_id:
        raise ObservedLinkConsumerError(
            "decomposition belongs to a different program "
            "(cross-program persistence refused)")

    if not isinstance(source_url, str) or not source_url:
        raise ObservedLinkConsumerError("source_url required")
    safe_source = _sanitize_url(source_url)
    if safe_source is None:
        raise ObservedLinkConsumerError("observed-link source URL invalid")
    if getattr(structured, "source_url_digest", None) != hashlib.sha256(
            source_url.encode("utf-8")).hexdigest():
        raise ObservedLinkConsumerError(
            "decomposition source URL provenance mismatch")
    # The write side pins the same canonical form the read side will verify, so
    # a decomposition carrying one must agree with the caller's canonical URL.
    canonical = getattr(structured, "source_url_canonical", "") or safe_source
    if canonical != safe_source:
        raise ObservedLinkConsumerError(
            "decomposition canonical source URL mismatch")
    source_origin = _origin_of(safe_source)
    if source_origin is None:
        raise ObservedLinkConsumerError("observed-link source origin invalid")

    match = scope_validator.match(program_id, source_origin[1])
    if match is None:
        raise ObservedLinkConsumerError(
            "observed-link source is outside the currently active scope")
    live_fingerprint = getattr(match, "scope_snapshot_fingerprint", "")
    if not _is_hex64(live_fingerprint):
        raise ObservedLinkConsumerError(
            "active scope has no snapshot fingerprint; observed links cannot "
            "be bound to a provable scope (legacy scope semantics refused)")

    link_set = build_observed_link_set(
        structured, source_result_digest=source_result_digest,
        scope_fingerprint=live_fingerprint)
    store.save(link_set)
    return link_set
