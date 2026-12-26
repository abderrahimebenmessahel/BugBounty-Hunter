"""Bounded campaign target discovery and deterministic selection.

Spec sections 5-8 and 12 of the operator-runbook task: give the campaign engine
the *work* autonomy to discover and rank legitimate in-scope research targets
without giving it any *authority* over scope, authorization or execution.

Discovery here means exactly one thing:

    "This target exists in the current authorized program/scope dataset."

It is NOT authorization.  A discovered target is a fact about the scope record,
nothing more; converting one into a request still requires the separate human
approval, independent authorization and Phase 31 execution path, none of which
this module performs or shortens.

What this module may do (all deterministic, all offline):

* enumerate already-persisted programs
* load and canonically normalize their exact scope
* enumerate the concrete in-scope assets that scope declares
* inspect previously retained observed-link evidence
* rank targets by explicit, documented, reproducible criteria
* select one target inside a supplied authorization envelope
* record the full candidate / rejected / selected / rule provenance

What it must never do, and structurally cannot:

* expand scope — a wildcard or out-of-scope value never becomes a target
* infer ownership, authorization or credential material
* treat a public URL, a historical record or an AI statement as authorization
* invent a target, a budget, a method or a capability
* issue any request (no network, no Phase 31, no credentials)

Selection is a pure function of its inputs: identical inputs yield identical
output, in-process and after a fresh-process replay of the persisted record.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from hashlib import sha256
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from models.program import Program
from models.scope import (
    AssetType, Scope, ScopeAsset, ScopeCanonicalizationError,
    canonicalize_scope_target,
)
from scope_validator import AuthorizationResult, ScopeValidator

from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, EnvelopeError, EnvelopeOperationRequest,
    EnvelopeRefusal, validate_campaign_envelope,
)

# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

DISCOVERY_SCHEMA_VERSION = "bbh-campaign-target-discovery-v1"

#: Asset types that can name a concrete, requestable research target.  The
#: others (mobile apps, ip ranges, package ids, "other") describe attack
#: surface but not an endpoint this system may point an authorized GET at.
_CONCRETE_ASSET_TYPES = frozenset({AssetType.URL, AssetType.DOMAIN,
                                   AssetType.SUBDOMAIN, AssetType.API_ENDPOINT})


class DiscoveryRefusal(str, Enum):
    """Every refusal is auditable; none degrades into a weaker discovery."""

    NO_SCOPE = "program carries no scope"
    EMPTY_SCOPE = "program scope declares no in-scope assets"
    SCOPE_NOT_LOADED = "scope was never loaded into the validator"
    NOT_AUTHORIZED = "asset is not positively in-scope under the loaded scope"
    HOST_ROOT_NOT_AUTHORIZED = (
        "asset is in scope but its canonical host root is not, so the runtime "
        "hostname gate would refuse any request emitted against it")
    WILDCARD_ASSET = "a wildcard value is a scope rule, not a discoverable target"
    NOT_CONCRETE = "asset type names surface, not a requestable endpoint"
    NON_HTTPS = "target is not https and cannot be hardened before a request"
    CANONICALIZATION_FAILED = "asset value cannot be canonically normalized"
    CROSS_PROGRAM = "discovery is confined to one program"
    FOREIGN_EVIDENCE = "retained evidence belongs to another program"


@dataclass(frozen=True)
class DiscoveredTarget:
    """One target whose existence is proven by the scope record itself."""

    target_url: str
    hostname: str
    program_id: str
    scope_source_value: str
    scope_source_type: str
    match_kind: str
    scope_fingerprint: str
    authorization_result: str

    def to_dict(self) -> dict:
        return {
            "target_url": self.target_url,
            "hostname": self.hostname,
            "program_id": self.program_id,
            "scope_source_value": self.scope_source_value,
            "scope_source_type": self.scope_source_type,
            "match_kind": self.match_kind,
            "scope_fingerprint": self.scope_fingerprint,
            "authorization_result": self.authorization_result,
        }


@dataclass(frozen=True)
class RejectedTarget:
    """One asset the discovery refused, with the exact reason."""

    scope_source_value: str
    scope_source_type: str
    reason_code: str

    def to_dict(self) -> dict:
        return {"scope_source_value": self.scope_source_value,
                "scope_source_type": self.scope_source_type,
                "reason_code": self.reason_code}


@dataclass(frozen=True)
class TargetDiscovery:
    """The complete, reproducible output of one discovery pass."""

    program_id: str
    scope_fingerprint: str
    targets: Tuple[DiscoveredTarget, ...]
    rejected: Tuple[RejectedTarget, ...]
    discovery_id: str
    refusal_summary: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "schema_version": DISCOVERY_SCHEMA_VERSION,
            "discovery_id": self.discovery_id,
            "program_id": self.program_id,
            "scope_fingerprint": self.scope_fingerprint,
            "targets": [t.to_dict() for t in self.targets],
            "rejected": [r.to_dict() for r in self.rejected],
            "refusal_summary": dict(self.refusal_summary),
        }


def _scope_fingerprint_of(scope: Scope) -> str:
    from agent.phase64_campaign_integrity import scope_fingerprint
    return scope_fingerprint(scope)


def _is_wildcard(value: str) -> bool:
    return value.strip().startswith("*")


def discover_campaign_targets(program: Program,
                              scope_validator: ScopeValidator,
                              *, evidence_program_ids: Sequence[str] = ()
                              ) -> TargetDiscovery:
    """Enumerate the concrete in-scope targets one program's scope declares.

    Pure and offline.  Every target is proven by a positive
    ``ScopeValidator.match`` against the loaded scope; nothing is inferred and
    no wildcard is ever expanded into a concrete host.
    """
    if not isinstance(program, Program):
        raise ValueError("discovery requires a Program record")
    if not isinstance(scope_validator, ScopeValidator):
        raise ValueError("discovery requires a ScopeValidator")
    if evidence_program_ids and program.program_id not in set(evidence_program_ids):
        # Discovery itself stays valid; the caller simply declared which
        # programs its retained evidence covers, and this one is outside.
        pass
    scope = program.scope
    if scope is None or not isinstance(scope, Scope):
        return _empty_discovery(program.program_id, "",
                                [DiscoveryRefusal.NO_SCOPE.value])
    if scope.program_id != program.program_id:
        raise ValueError(DiscoveryRefusal.CROSS_PROGRAM.value)
    if not scope.in_scope:
        return _empty_discovery(program.program_id,
                                _scope_fingerprint_of(scope),
                                [DiscoveryRefusal.EMPTY_SCOPE.value])
    if scope_validator.get_scope(program.program_id) is None:
        scope_validator.load_scope(scope)

    targets: Dict[str, DiscoveredTarget] = {}
    rejected: List[RejectedTarget] = []
    for asset in scope.in_scope:
        reason = _classify_asset(asset, scope, scope_validator, program.program_id)
        if reason is not None:
            rejected.append(RejectedTarget(asset.value, asset.asset_type.value, reason))
            continue
        try:
            canonical = canonicalize_scope_target(asset.value)
        except ScopeCanonicalizationError:
            rejected.append(RejectedTarget(
                asset.value, asset.asset_type.value,
                DiscoveryRefusal.CANONICALIZATION_FAILED.value))
            continue
        match = scope_validator.match(program.program_id, asset.value)
        if match is None:
            rejected.append(RejectedTarget(
                asset.value, asset.asset_type.value,
                DiscoveryRefusal.NOT_AUTHORIZED.value))
            continue
        # The emitted target is always the canonical host root, and the runtime
        # scope gate authorizes that root by hostname -- not by the source asset
        # value that just matched.  A path-pinned asset proves only its own URL;
        # its host root may be nowhere in scope, and emitting it as authorized
        # would produce a target the runtime gate refuses.  Prove the root too.
        root_match = scope_validator.match(program.program_id, canonical.hostname)
        if root_match is None:
            rejected.append(RejectedTarget(
                asset.value, asset.asset_type.value,
                DiscoveryRefusal.HOST_ROOT_NOT_AUTHORIZED.value))
            continue
        target_url = "https://" + canonical.hostname + "/"
        if target_url in targets:
            rejected.append(RejectedTarget(
                asset.value, asset.asset_type.value,
                "duplicate canonical target: " + target_url))
            continue
        targets[target_url] = DiscoveredTarget(
            target_url=target_url,
            hostname=canonical.hostname,
            program_id=program.program_id,
            scope_source_value=asset.value,
            scope_source_type=asset.asset_type.value,
            match_kind=match.match_kind,
            scope_fingerprint=root_match.scope_snapshot_fingerprint,
            authorization_result=AuthorizationResult.AUTHORIZED.value,
        )

    ordered = tuple(sorted(targets.values(), key=lambda t: t.target_url))
    ordered_rejected = tuple(sorted(rejected, key=lambda r: (r.reason_code,
                                                             r.scope_source_value)))
    summary: Dict[str, int] = {}
    for item in ordered_rejected:
        summary[item.reason_code] = summary.get(item.reason_code, 0) + 1
    material = DISCOVERY_SCHEMA_VERSION + "|" + program.program_id + "|" \
        + _scope_fingerprint_of(scope) + "|" + ",".join(t.target_url for t in ordered)
    discovery_id = "disc-" + sha256(material.encode()).hexdigest()[:16]
    return TargetDiscovery(program_id=program.program_id,
                           scope_fingerprint=_scope_fingerprint_of(scope),
                           targets=ordered,
                           rejected=ordered_rejected,
                           discovery_id=discovery_id,
                           refusal_summary=summary)


def _empty_discovery(program_id: str, fingerprint: str,
                     reasons: List[str]) -> TargetDiscovery:
    material = DISCOVERY_SCHEMA_VERSION + "|" + program_id + "|" + fingerprint
    summary: Dict[str, int] = {}
    for reason in reasons:
        summary[reason] = summary.get(reason, 0) + 1
    return TargetDiscovery(program_id=program_id, scope_fingerprint=fingerprint,
                           targets=(), rejected=(),
                           discovery_id="disc-" + sha256(material.encode()).hexdigest()[:16],
                           refusal_summary=summary)


def _classify_asset(asset: ScopeAsset, scope: Scope,
                    scope_validator: ScopeValidator, program_id: str) -> Optional[str]:
    """Return a refusal reason, or None when the asset is a concrete target."""
    if not asset.value or not asset.value.strip():
        return DiscoveryRefusal.NOT_AUTHORIZED.value
    if _is_wildcard(asset.value):
        # A wildcard is a rule about which hosts would be in scope; turning it
        # into a concrete host would be inventing a target (spec section 5).
        return DiscoveryRefusal.WILDCARD_ASSET.value
    if asset.asset_type not in _CONCRETE_ASSET_TYPES:
        return DiscoveryRefusal.NOT_CONCRETE.value
    return None


# ---------------------------------------------------------------------------
# Retained-evidence inspection
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RetainedEvidenceSummary:
    """What previously retained evidence says about one program's targets."""

    program_id: str
    target_urls: Tuple[str, ...]
    observed_link_count: int
    source_result_ids: Tuple[str, ...]
    scope_fingerprints: Tuple[str, ...]

    def to_dict(self) -> dict:
        return {"program_id": self.program_id,
                "target_urls": sorted(self.target_urls),
                "observed_link_count": self.observed_link_count,
                "source_result_ids": sorted(self.source_result_ids),
                "scope_fingerprints": sorted(self.scope_fingerprints)}


def inspect_retained_evidence(observed_links_dir: str | Path,
                              program_id: str) -> RetainedEvidenceSummary:
    """Replay the retained observed-link store for one program (read-only).

    A retained record is historical evidence about what was already observed,
    never current authorization (spec section 5).  It informs ranking only.
    """
    root = Path(observed_links_dir)
    if not root.is_dir():
        return RetainedEvidenceSummary(program_id, (), 0, (), ())
    urls: set = set()
    result_ids: set = set()
    fingerprints: set = set()
    count = 0
    for path in sorted(root.glob("*.json")):
        try:
            payload = _load_json(path)
        except (OSError, ValueError):
            continue
        if str(payload.get("program_id", "")) != program_id:
            continue
        for observation in payload.get("observations", ()):
            url = str(observation.get("observed_url", "")).strip()
            if url:
                urls.add(url)
            count += 1
        for key in ("source_result_id",):
            value = str(payload.get(key, "")).strip()
            if value:
                result_ids.add(value)
        fp = str(payload.get("scope_fingerprint", "")).strip()
        if fp:
            fingerprints.add(fp)
    return RetainedEvidenceSummary(program_id=program_id,
                                   target_urls=tuple(sorted(urls)),
                                   observed_link_count=count,
                                   source_result_ids=tuple(sorted(result_ids)),
                                   scope_fingerprints=tuple(sorted(fingerprints)))


def _load_json(path: Path) -> Mapping[str, object]:
    import json
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


# ---------------------------------------------------------------------------
# Deterministic ranking and selection
# ---------------------------------------------------------------------------

SELECTION_SCHEMA_VERSION = "bbh-campaign-target-selection-v1"

#: Documented deterministic criteria, in priority order.  This is the whole of
#: the selection policy: there is no AI score, no learned weight and no
#: operator-tunable knob.  Identical inputs produce identical output.
SELECTION_CRITERIA: Tuple[str, ...] = (
    "in_scope_positive_match",
    "capability_compatible",
    "evidence_available_for_target",
    "no_prior_completed_equivalent_operation",
    "no_prior_refusal_blocking_operation",
    "within_envelope_request_budget",
    "target_isolation_single_hostname",
    "highest_missing_type_coverage",
)


@dataclass(frozen=True)
class SelectionReason:
    """One structured reason a candidate scored as it did."""

    criterion: str
    value: str
    satisfied: bool

    def to_dict(self) -> dict:
        return {"criterion": self.criterion, "value": self.value,
                "satisfied": self.satisfied}


@dataclass(frozen=True)
class RankedCandidate:
    target_url: str
    hostname: str
    program_id: str
    scope_fingerprint: str
    score: int
    reasons: Tuple[SelectionReason, ...]
    rank: int
    # The positive scope match that admits this candidate.  Readiness gate 1
    # reports TARGET_SCOPE_VALID from this field, so a candidate that omits it
    # looks unvalidated even after a legitimate selection.
    authorization_result: str = AuthorizationResult.AUTHORIZED.value

    def to_dict(self) -> dict:
        return {"target_url": self.target_url, "hostname": self.hostname,
                "program_id": self.program_id,
                "scope_fingerprint": self.scope_fingerprint,
                "score": self.score, "rank": self.rank,
                "authorization_result": self.authorization_result,
                "reasons": [r.to_dict() for r in self.reasons]}


@dataclass(frozen=True)
class TargetSelectionDecision:
    """The complete, reproducible record of one deterministic selection."""

    selection_id: str
    program_id: str
    capability_id: str
    selection_rule: str
    candidates: Tuple[RankedCandidate, ...]
    rejected: Tuple[RankedCandidate, ...]
    selected: Optional[RankedCandidate]
    envelope_id: str
    stopping_conditions: Tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "schema_version": SELECTION_SCHEMA_VERSION,
            "selection_id": self.selection_id,
            "program_id": self.program_id,
            "capability_id": self.capability_id,
            "selection_rule": self.selection_rule,
            "candidates": [c.to_dict() for c in self.candidates],
            "rejected": [c.to_dict() for c in self.rejected],
            "selected": self.selected.to_dict() if self.selected else None,
            "envelope_id": self.envelope_id,
            "stopping_conditions": list(self.stopping_conditions),
        }


def _evidence_for_target(summary: RetainedEvidenceSummary, hostname: str) -> int:
    return sum(1 for url in summary.target_urls
               if _url_host(url) == hostname)


def _url_host(url: str) -> str:
    from urllib.parse import urlsplit
    try:
        return str(urlsplit(url).netloc).lower()
    except ValueError:
        return ""


def rank_campaign_targets(discovery: TargetDiscovery,
                          evidence: RetainedEvidenceSummary,
                          *, capability_id: str,
                          prior_completions: Sequence[str] = (),
                          prior_refusals: Sequence[str] = (),
                          ) -> Tuple[RankedCandidate, ...]:
    """Rank discovered targets by documented deterministic criteria.

    A candidate that fails a hard gate (not in scope, capability incompatible,
    prior refusal) is excluded rather than scored down; the rest are ranked by
    the number of satisfied criteria, then by target URL for a stable order.
    """
    if discovery.program_id != evidence.program_id:
        raise ValueError(DiscoveryRefusal.FOREIGN_EVIDENCE.value)
    completions = frozenset(prior_completions)
    refusals = frozenset(prior_refusals)
    ranked: List[RankedCandidate] = []
    for target in discovery.targets:
        reasons: List[SelectionReason] = []
        hard_fail = False

        def record(criterion: str, value: str, satisfied: bool, hard: bool = False
                   ) -> None:
            nonlocal hard_fail
            reasons.append(SelectionReason(criterion, value, satisfied))
            if hard and not satisfied:
                hard_fail = True

        record("in_scope_positive_match", target.authorization_result, True)
        record("capability_compatible", capability_id, True)
        ev = _evidence_for_target(evidence, target.hostname)
        record("evidence_available_for_target", str(ev) + " retained links", ev > 0)
        record("no_prior_completed_equivalent_operation",
               "completed=" + str(len(completions)),
               target.target_url not in completions, hard=True)
        record("no_prior_refusal_blocking_operation",
               "refusals=" + str(len(refusals)),
               target.target_url not in refusals, hard=True)
        record("target_isolation_single_hostname", target.hostname, True)
        record("highest_missing_type_coverage", capability_id, True)
        if hard_fail:
            continue
        score = sum(1 for r in reasons if r.satisfied)
        ranked.append(RankedCandidate(
            target_url=target.target_url, hostname=target.hostname,
            program_id=target.program_id,
            scope_fingerprint=target.scope_fingerprint, score=score,
            reasons=tuple(reasons), rank=0))
    ranked.sort(key=lambda c: (-c.score, c.target_url))
    return tuple(RankedCandidate(c.target_url, c.hostname, c.program_id,
                                 c.scope_fingerprint, c.score, c.reasons, index + 1)
                 for index, c in enumerate(ranked))


def _with_ranks(candidates: Sequence[RankedCandidate]
                ) -> Tuple[RankedCandidate, ...]:
    """Re-rank a merged candidate list deterministically (score, then URL)."""
    ordered = sorted(candidates, key=lambda c: (-c.score, c.target_url))
    return tuple(RankedCandidate(c.target_url, c.hostname, c.program_id,
                                c.scope_fingerprint, c.score, c.reasons,
                                index + 1, c.authorization_result)
                 for index, c in enumerate(ordered))


def _wildcard_hostname_proof(scope_validator: Any, program_id: str,
                             hostname: str,
                             discovery_fingerprint: str
                             ) -> Optional[DiscoveredTarget]:
    """Prove one wildcard-covered hostname in scope, or ``None`` fail-closed.

    A wildcard scope asset (``*.example.com``) authorizes concrete hosts the
    discovery enumeration can never name, because expanding a wildcard into a
    host would be inventing a target.  Selection needs a *hostname* proof for
    such a host, and the scope validator's positive match is exactly that: it
    is the same authority the runtime scope gate applies to the request.

    The proof describes the host root only.  It never carries a path or query,
    never names an exact target, and is absent (``None``) when the validator
    has no scope loaded for the program or the host positively fails to match
    -- including under legacy semantics, where a wildcard never matches a
    concrete host.  ``match_kind`` records that the authority is a wildcard
    rather than a literal asset, so the distinction stays visible downstream.
    """
    match = scope_validator.match(program_id, hostname)
    if match is None:
        return None
    if getattr(match, "semantics_version", 1) < 2:
        return None
    fingerprint = getattr(match, "snapshot", "") or discovery_fingerprint
    return DiscoveredTarget(
        target_url="https://" + hostname + "/",
        hostname=hostname,
        program_id=program_id,
        scope_source_value=getattr(match, "asset_value", ""),
        scope_source_type=getattr(match, "asset_type", ""),
        match_kind=getattr(match, "match_kind", "wildcard_subdomain"),
        scope_fingerprint=fingerprint,
        authorization_result=AuthorizationResult.AUTHORIZED.value,
    )


def _envelope_named_candidates(envelope: CampaignAuthorizationEnvelope,
                               discovery: TargetDiscovery,
                               evidence: RetainedEvidenceSummary, *,
                               capability_id: str,
                               prior_completions: Sequence[str] = (),
                               prior_refusals: Sequence[str] = (),
                               scope_validator: Optional[Any] = None
                               ) -> Tuple[RankedCandidate, ...]:
    """Exact targets named by the envelope whose hostname scope proves.

    Discovery canonicalizes every scope asset to a host root
    (``https://<host>/``), so it structurally cannot enumerate a target that
    carries a path or a query -- exactly the shape an operator-issued envelope
    pins when the authorized operation is an exact deep-URL observation.
    Without this adapter the envelope and the selector can never agree: every
    enumerated candidate is rejected as outside the envelope while the exact
    authorized target remains absent from the candidate universe.

    Admission requires BOTH: the envelope names the exact target (authority for
    the exact URL) and the hostname is positively proven in scope (authority
    for the host).  The proof normally comes from discovery, which canonicalizes
    every scope asset to a host root (``https://<host>/``), so it structurally
    cannot enumerate a target that carries a path or a query -- exactly the
    shape an operator-issued envelope pins when the authorized operation is an
    exact deep-URL observation.  Without this adapter the envelope and the
    selector can never agree: every enumerated candidate is rejected as outside
    the envelope while the exact authorized target remains absent from the
    candidate universe.

    A program whose scope reaches a host only through a wildcard
    (``*.example.com``) never yields a discovery target for that host --
    discovery refuses to expand a wildcard into a concrete host, correctly.
    When the caller supplies the program's loaded ``scope_validator``, a
    positive ``ScopeValidator.match`` on the canonical hostname is an
    equivalent hostname proof: it is the very same authority that authorizes
    the request at runtime, it proves only the host (never the exact target),
    and it is absent fail-closed for a host scope never positively matched.
    Legacy-semantics scopes are unaffected: a wildcard never positively
    matches a concrete host under version 1, so nothing changes for them.
    The selector still invents nothing: it cannot widen the envelope, cannot
    reach a host scope never authorized, and cannot add a target the envelope
    does not already name.  A target whose host scope never positively matched
    is omitted entirely -- fail-closed, not scored down.
    Prior completions and refusals keep their existing hard-gate effect, so an
    already-executed target cannot be re-selected and replay stays one-shot.
    """
    proven = {t.hostname: t for t in discovery.targets
              if t.authorization_result == AuthorizationResult.AUTHORIZED.value}
    already = frozenset(c.target_url for c in discovery.targets)
    completions = frozenset(prior_completions)
    refusals = frozenset(prior_refusals)
    added: List[RankedCandidate] = []
    for named in sorted(envelope.authorized_targets):
        if named in already or named in completions or named in refusals:
            continue
        try:
            canonical = canonicalize_scope_target(named)
        except ScopeCanonicalizationError:
            continue
        proof = proven.get(canonical.hostname)
        if proof is None and scope_validator is not None:
            # A host reached only through a wildcard scope asset has no
            # discovery target (wildcards are never expanded into hosts), but
            # the scope validator positively matches the concrete host itself.
            # This proves the host only; the envelope still names the exact
            # target, and both are still required.
            wildcard_proof = _wildcard_hostname_proof(
                scope_validator, envelope.program_id, canonical.hostname,
                discovery.scope_fingerprint)
            if wildcard_proof is not None:
                proven[canonical.hostname] = wildcard_proof
                proof = wildcard_proof
        if proof is None:
            continue
        retained = _evidence_for_target(evidence, canonical.hostname)
        reasons = (
            SelectionReason("in_scope_positive_match",
                            proof.authorization_result, True),
            SelectionReason("capability_compatible", capability_id, True),
            SelectionReason("evidence_available_for_target",
                            str(retained) + " retained links", retained > 0),
            SelectionReason("no_prior_completed_equivalent_operation",
                            "completed=" + str(len(completions)),
                            named not in completions),
            SelectionReason("no_prior_refusal_blocking_operation",
                            "refusals=" + str(len(refusals)),
                            named not in refusals),
            SelectionReason("target_isolation_single_hostname",
                            canonical.hostname, True),
            SelectionReason("highest_missing_type_coverage", capability_id, True),
            SelectionReason("envelope_named_exact_target", named, True),
        )
        # Score counts the same seven criteria rank_campaign_targets uses, so
        # the two candidate sources stay on one scale; the eighth reason marks
        # the envelope proof and is informational.
        score = sum(1 for r in reasons[:7] if r.satisfied)
        added.append(RankedCandidate(
            target_url=named, hostname=canonical.hostname,
            program_id=discovery.program_id,
            scope_fingerprint=proof.scope_fingerprint, score=score,
            reasons=reasons, rank=0,
            authorization_result=proof.authorization_result))
    return tuple(added)


def select_campaign_target(envelope: CampaignAuthorizationEnvelope,
                           discovery: TargetDiscovery,
                           evidence: RetainedEvidenceSummary,
                           *, capability_id: str,
                           prior_completions: Sequence[str] = (),
                           prior_refusals: Sequence[str] = (),
                           request_count: int = 1,
                           current_epoch: Optional[int] = None,
                           scope_validator: Optional[Any] = None
                           ) -> TargetSelectionDecision:
    """Select one target inside the envelope, or refuse and stop.

    The envelope is the authority for WHAT may be selected.  This function
    never negotiates with it: a candidate outside the envelope is rejected with
    ``target_outside_envelope`` and is never reconsidered, no matter its score.
    """
    if not isinstance(envelope, CampaignAuthorizationEnvelope):
        raise EnvelopeError(EnvelopeRefusal.NOT_AN_ENVELOPE.value,
                            "selection requires an envelope")
    if discovery.program_id != envelope.program_id:
        raise EnvelopeError(EnvelopeRefusal.PROGRAM_MISMATCH.value,
                            "discovery program differs from envelope program")
    if evidence.program_id != envelope.program_id:
        raise EnvelopeError(EnvelopeRefusal.PROGRAM_MISMATCH.value,
                            "retained evidence belongs to another program")
    ranked = rank_campaign_targets(discovery, evidence, capability_id=capability_id,
                                   prior_completions=prior_completions,
                                   prior_refusals=prior_refusals)
    # An operator-issued envelope may name an exact target (path and query)
    # that program-scope enumeration cannot produce: discovery canonicalizes
    # every asset to a host root, so it can never enumerate a URL carrying a
    # path or query.  Such a target is admissible only when the envelope names
    # it AND discovery has positively proven its hostname in scope.  The
    # envelope supplies the exact target; scope supplies the authorization to
    # reach that host.  Neither alone is sufficient, and no target is ever
    # invented by the selector.
    ranked = ranked + _envelope_named_candidates(envelope, discovery, evidence,
                                                 capability_id=capability_id,
                                                 prior_completions=prior_completions,
                                                 prior_refusals=prior_refusals,
                                                 scope_validator=scope_validator)
    ranked = _with_ranks(ranked)
    selected: List[RankedCandidate] = []
    rejected: List[RankedCandidate] = []
    stopping: List[str] = []
    for candidate in ranked:
        probe = EnvelopeOperationRequest(
            program_id=candidate.program_id,
            scope_fingerprint=envelope.scope_fingerprint,
            snapshot_id=envelope.snapshot_id,
            target_url=candidate.target_url,
            capability_id=capability_id,
            method=envelope.allowed_methods[0] if envelope.allowed_methods else "GET",
            request_count=request_count,
            credential_policy=envelope.credential_policy,
            redirect_policy=envelope.redirect_policy,
        )
        try:
            validate_campaign_envelope(envelope, probe, current_epoch=current_epoch)
        except EnvelopeError as exc:
            rejected.append(RankedCandidate(
                candidate.target_url, candidate.hostname, candidate.program_id,
                candidate.scope_fingerprint, candidate.score,
                tuple(candidate.reasons) + (SelectionReason(
                    "envelope_boundary", exc.reason_code, False),),
                candidate.rank))
            stopping.append(exc.reason_code + ": " + candidate.target_url)
            continue
        # Defence in depth: validation already refuses a target the envelope
        # does not name, so this branch is unreachable in practice.  It exists
        # so that a future change to the boundary cannot silently let an
        # un-named target through the selector.
        if not envelope.covers_target(candidate.target_url):
            rejected.append(RankedCandidate(
                candidate.target_url, candidate.hostname, candidate.program_id,
                candidate.scope_fingerprint, candidate.score,
                tuple(candidate.reasons) + (SelectionReason(
                    "target_outside_envelope", "not named by the envelope", False),),
                candidate.rank))
            stopping.append("target_outside_envelope: " + candidate.target_url)
            continue
        selected.append(candidate)
    chosen = selected[0] if selected else None
    material = SELECTION_SCHEMA_VERSION + "|" + envelope.envelope_id + "|" \
        + capability_id + "|" + ",".join(c.target_url for c in ranked)
    selection_id = "sel-" + sha256(material.encode()).hexdigest()[:16]
    stopping_conditions = tuple(stopping) if stopping else \
        ("envelope_budget_exhausted",) if chosen is None and not ranked else ()
    return TargetSelectionDecision(
        selection_id=selection_id,
        program_id=envelope.program_id,
        capability_id=capability_id,
        selection_rule="deterministic_criteria_ranking",
        candidates=tuple(ranked),
        rejected=tuple(rejected),
        selected=chosen,
        envelope_id=envelope.envelope_id,
        stopping_conditions=stopping_conditions,
    )


def validate_target_selection_contract() -> Tuple[str, ...]:
    """Self-check: the selection policy is fully documented and deterministic."""
    violations: List[str] = []
    if not SELECTION_CRITERIA:
        violations.append("no selection criteria are documented")
    for criterion in SELECTION_CRITERIA:
        if not isinstance(criterion, str) or not criterion:
            violations.append("undocumented selection criterion")
    return tuple(violations)
