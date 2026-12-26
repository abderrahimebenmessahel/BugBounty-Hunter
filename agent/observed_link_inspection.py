"""Read-only inspection of persisted links. The return value is display data only.

The caller supplies independently held active context; no context is inferred
from storage. No live runner calls this API, and it has no downstream callback.
Trust Model A applies: trusted process, untrusted ordinary caller. Unkeyed
record digests detect inconsistent corruption, not a writer who recomputes them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Tuple

from agent.dynamic_discovery import _sanitize_url
from agent.observed_link_consumer import (
    ObservedLinkConsumerError, _observed_link_rejection_reason, _origin_of,
    validate_observed_link_set_for_consumer)
from agent.observed_links import ObservedLinkStore
from scope_validator import ScopeValidator


@dataclass(frozen=True)
class InspectedObservedLink:
    observation_index: int
    observed_url: str
    link_kind: str
    rejection_reason: str

    def to_dict(self) -> dict:
        return {
            "observation_index": self.observation_index,
            "observed_url": self.observed_url,
            "link_kind": self.link_kind,
            "rejection_reason": self.rejection_reason,
        }


@dataclass(frozen=True)
class ObservedLinkInspection:
    """Inspection facts, never discovery input or execution instructions.

    An empty rejection reason means only that the display entry passed the
    current origin/safety checks. It conveys no permission to follow the URL.
    """

    source_result_digest: str
    source_url_digest: str
    scope_fingerprint: str
    expected_source_result_checked: bool
    links: Tuple[InspectedObservedLink, ...]
    truncated: bool

    @property
    def approval_required(self) -> bool:
        return True

    @property
    def test_authorized(self) -> bool:
        return False

    @property
    def authorization_implied(self) -> bool:
        return False

    def to_dict(self) -> dict:
        return {
            "inspection_only": True,
            "source_result_digest": self.source_result_digest,
            "source_url_digest": self.source_url_digest,
            "scope_fingerprint": self.scope_fingerprint,
            "expected_source_result_checked": self.expected_source_result_checked,
            "links": [item.to_dict() for item in self.links],
            "truncated": self.truncated,
            "approval_required": True,
            "test_authorized": False,
            "authorization_implied": False,
        }


def inspect_observed_links(
    store: ObservedLinkStore,
    source_result_digest: str,
    *,
    source_url: str,
    program_id: str,
    scope_validator: ScopeValidator,
    expected_source_result_digest: str = "",
) -> ObservedLinkInspection:
    """Load, validate against caller-owned context, classify for display, STOP.

    Use a trusted local store root and a loaded, in-memory ScopeValidator.
    Missing/corrupt records and invalid active context raise; no fallback or
    preview reconstruction occurs. Storage exceptions propagate unchanged.

    The lookup digest is not independent source identity proof. Only a supplied
    expected_source_result_digest enables the existing optional substitution
    check; absent that input the limitation is explicit in the output.
    """
    if not isinstance(store, ObservedLinkStore):
        raise ObservedLinkConsumerError("inspection requires an ObservedLinkStore")
    if not isinstance(scope_validator, ScopeValidator):
        raise ObservedLinkConsumerError("active ScopeValidator required")
    link_set = store.load(source_result_digest)
    if link_set is None:
        raise ObservedLinkConsumerError("observed-link record not found")
    fingerprint = validate_observed_link_set_for_consumer(
        link_set, source_url=source_url, program_id=program_id,
        scope_validator=scope_validator,
        expected_source_result_digest=expected_source_result_digest)
    source_origin = _origin_of(_sanitize_url(source_url))
    links = tuple(
        InspectedObservedLink(
            observation_index=obs.observation_index,
            observed_url=obs.observed_url,
            link_kind=obs.link_kind,
            rejection_reason=_observed_link_rejection_reason(
                obs.observed_url, source_origin=source_origin,
                program_id=program_id, scope_validator=scope_validator))
        for obs in link_set.observations)
    return ObservedLinkInspection(
        source_result_digest=link_set.source_result_digest,
        source_url_digest=link_set.source_url_digest,
        scope_fingerprint=fingerprint,
        expected_source_result_checked=bool(expected_source_result_digest),
        links=links, truncated=link_set.truncated)
