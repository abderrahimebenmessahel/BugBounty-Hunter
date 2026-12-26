"""Deterministic offline classification of persisted observed-link evidence.

OfflineObservedLinkResearch is the explicit caller of the store and contextual
validator. Its caller must obtain active context and expected source identity
independently of this store. The API cannot establish how a caller obtained
those values. Trusted-process consistency, not writer authenticity, is assumed.

Question: which recorded links satisfy the existing structural same-origin and
active-scope checks? Classification is not a proposal or permission to navigate.
The result retains the canonical immutable evidence, with one reference per
observation, and has no downstream callback or execution-shaped projection.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Tuple
from urllib.parse import urlsplit

from agent.dynamic_discovery import _sanitize_url
from agent.observed_link_consumer import (
    ObservedLinkConsumerError, _observed_link_rejection_reason, _origin_of,
    validate_observed_link_set_for_consumer,
)
from agent.observed_links import (
    MAX_PROVENANCE_ID_LENGTH, ObservedLinkSet, ObservedLinkStore,
)
from scope_validator import ScopeValidator

RESEARCH_CONTRACT_VERSION = "observed-link-structural-research-v1"


def _query_names(url: str) -> frozenset:
    """The query PARAMETER NAMES of a URL, ignoring values and ordering."""
    query = urlsplit(url).query
    return frozenset(pair.split("=", 1)[0] for pair in query.split("&") if pair)


def _source_url_is_stably_representable(url: str) -> bool:
    """A pinned request target may differ from its canonical form ONLY in query
    VALUES.

    The source URL is operator-pinned, so its query values are approved input
    and the consumer may safely re-derive the canonical (value-stripped) form
    for every downstream use.  But if canonicalization also removes a fragment,
    a credential-shaped query NAME, or truncates an over-long query, the input
    carried material the safety layer had to suppress -- such a URL is not a
    legitimate request target and must fail closed rather than be silently
    rewritten.

    Comparison is structural (scheme/host/port/path/names), so a URL that
    canonicalizes to itself trivially passes, as every query-free URL does.
    """
    canonical = _sanitize_url(url)
    if canonical is None:
        return False
    raw = urlsplit(url)
    safe = urlsplit(canonical)
    # A fragment is never part of a request target; its presence means the
    # caller did not supply the pinned request URL.
    if raw.fragment:
        return False
    return (raw.scheme == safe.scheme
            and (raw.hostname or "") == (safe.hostname or "")
            and raw.port == safe.port
            and (raw.path or "/") == (safe.path or "/")
            and _query_names(url) == _query_names(canonical))


@dataclass(frozen=True)
class ObservedLinkResearchContext:
    """Independently held identities; the scope validator is supplied per call."""

    program_id: str
    expected_source_result_id: str
    expected_source_result_digest: str
    source_url: str = field(repr=False)

    def __post_init__(self) -> None:
        for name in ("program_id", "expected_source_result_id"):
            value = getattr(self, name)
            if (not isinstance(value, str) or not value
                    or len(value) > MAX_PROVENANCE_ID_LENGTH):
                raise ObservedLinkConsumerError(f"invalid research context {name}")
        # The canonical writer hashes the result ID, not response content.
        expected = hashlib.sha256(
            self.expected_source_result_id.encode("utf-8")).hexdigest()
        if self.expected_source_result_digest != expected:
            raise ObservedLinkConsumerError("research source ID/digest mismatch")
        if (not isinstance(self.source_url, str) or not self.source_url
                or "\\" in self.source_url):
            raise ObservedLinkConsumerError("research source URL must be verbatim safe")
        # The SOURCE url is the request target the operator pinned and the
        # envelope bound -- it is not response-derived, so its query values are
        # approved input, not attacker-controlled leakage.  It must nonetheless
        # be *stably representable*: canonicalization may strip only query
        # VALUES.  A fragment, a credential-shaped query NAME, or any other
        # material the sanitizer suppresses fails closed here.  Response-derived
        # ``observed_url`` values remain held to the strictly-verbatim-safe
        # contract in observed_links.
        if not _source_url_is_stably_representable(self.source_url):
            raise ObservedLinkConsumerError("research source URL must be verbatim safe")

    @property
    def source_url_canonical(self) -> str:
        """The safe/canonical representation of the pinned source URL.

        This is the only form downstream persistence may record; the verbatim
        URL is retained solely to verify the provenance digest.
        """
        return _sanitize_url(self.source_url) or ""


@dataclass(frozen=True)
class ObservedLinkResearchItem:
    """Reference into result.source_evidence, never a target or candidate."""

    observation_index: int
    observation_binding_digest: str
    classification: str
    rejection_reason: str

    def to_dict(self) -> dict:
        return {
            "observation_index": self.observation_index,
            "observation_binding_digest": self.observation_binding_digest,
            "classification": self.classification,
            "rejection_reason": self.rejection_reason,
        }


@dataclass(frozen=True)
class ObservedLinkResearchResult:
    """Canonical source set plus ordered classifications; no evidence is dropped."""

    source_evidence: ObservedLinkSet
    items: Tuple[ObservedLinkResearchItem, ...]
    contract_version: str = field(default=RESEARCH_CONTRACT_VERSION, init=False)

    def __post_init__(self) -> None:
        if not isinstance(self.source_evidence, ObservedLinkSet):
            raise ValueError("research result requires canonical source evidence")
        if (not isinstance(self.items, tuple)
                or len(self.items) != len(self.source_evidence.observations)):
            raise ValueError("research result requires one item per observation")
        for obs, item in zip(self.source_evidence.observations, self.items):
            if (not isinstance(item, ObservedLinkResearchItem)
                    or type(item.observation_index) is not int
                    or item.observation_index != obs.observation_index
                    or item.observation_binding_digest != obs.binding_digest):
                raise ValueError("research item reference mismatch")
            if (item.classification not in ("structurally_eligible", "rejected")
                    or not isinstance(item.rejection_reason, str)
                    or bool(item.rejection_reason) != (item.classification == "rejected")):
                raise ValueError("research classification/rejection mismatch")

    def to_dict(self) -> dict:
        return {
            "contract_version": self.contract_version,
            "result_kind": "offline_structural_research",
            "source_evidence": self.source_evidence.to_dict(),
            "items": [item.to_dict() for item in self.items],
        }


class OfflineObservedLinkResearch:
    """Read-only application service. Construction does not read or write storage."""

    def __init__(self, store: ObservedLinkStore) -> None:
        if not isinstance(store, ObservedLinkStore):
            raise ObservedLinkConsumerError("research requires an ObservedLinkStore")
        self._store = store

    def classify(
        self, source_result_digest: str, *,
        context: ObservedLinkResearchContext,
        scope_validator: ScopeValidator,
    ) -> ObservedLinkResearchResult:
        """Load, verify identities, classify, return data, STOP.

        Missing evidence raises ObservedLinkConsumerError; malformed persisted
        records raise the existing store errors. Neither yields a partial result.
        Scope must be caller-owned, loaded in memory, and stable during this call.
        No session, principal, approval, authorization, or request is created.
        """
        if not isinstance(context, ObservedLinkResearchContext):
            raise ObservedLinkConsumerError("research context required")
        if not isinstance(scope_validator, ScopeValidator):
            raise ObservedLinkConsumerError("active ScopeValidator required")
        if source_result_digest != context.expected_source_result_digest:
            raise ObservedLinkConsumerError("research lookup/source identity mismatch")
        link_set = self._store.load(source_result_digest)
        if link_set is None:
            raise ObservedLinkConsumerError("insufficient evidence: observed-link record missing")
        if link_set.source_result_id != context.expected_source_result_id:
            raise ObservedLinkConsumerError("research source result identity mismatch")
        validate_observed_link_set_for_consumer(
            link_set, source_url=context.source_url, program_id=context.program_id,
            scope_validator=scope_validator,
            expected_source_result_digest=context.expected_source_result_digest,
        )
        origin = _origin_of(context.source_url)
        items = []
        for obs in link_set.observations:
            reason = _observed_link_rejection_reason(
                obs.observed_url, source_origin=origin,
                program_id=context.program_id, scope_validator=scope_validator,
            )
            items.append(ObservedLinkResearchItem(
                observation_index=obs.observation_index,
                observation_binding_digest=obs.binding_digest,
                classification="rejected" if reason else "structurally_eligible",
                rejection_reason=reason,
            ))
        return ObservedLinkResearchResult(source_evidence=link_set, items=tuple(items))
