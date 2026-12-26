"""Bounded passive evidence intelligence. Explicit pinned input -> presentation -> STOP.

Only retained ObservedLinkSet evidence is admitted; no raw EvidenceResult carrier
is loaded. Digests prove local consistency, not authenticity or request authority.
All limits fail closed except inherited source truncation, which is an explicit gap.
The shared strict Snapshot parser/storage budgets are intentionally NOT enlarged.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from pathlib import Path
import sys
from urllib.parse import urlsplit

from agent.attack_surface_intelligence import AttackSurfaceGraph, SurfaceEdge, SurfaceObservation
from agent.offline_snapshots import (
    OperationBinding, ProgramScopeSnapshot, SnapshotError, SnapshotStore,
    SnapshotValidationError, SnapshotConflictError, SnapshotCorruptError,
    _canonical, _sha, _parse, _keys, _digest, _read, _publish,
)
from agent.offline_research_presentation import ActiveContext, OfflineResearchPresentation
from agent.observed_link_consumer import ObservedLinkConsumerError, _origin_of
from agent.observed_link_research import (
    OfflineObservedLinkResearch, ObservedLinkResearchContext, RESEARCH_CONTRACT_VERSION,
)
from agent.observed_links import ObservedLinkSet, ObservedLinkStore

INVENTORY_VERSION = "passive-observation-inventory-v2"
RELATIONSHIP_POLICY = "exact-origin-host-parent-path-v1"
GAP_POLICY = "retained-link-missing-behavior-v1"
# Surface-selection policy.  ``RETAIN_ALL`` is the historical default and is kept
# byte-identical so every persisted summary still replays.  ``CLASSIFIED`` is the
# asset-classified research surface (see :func:`classify_observed_url`): page
# subresources never enter the navigable research surface, and the pairwise pass
# emits one edge per pair.  The policy is recorded in the derived summary and
# participates in its identity, so a replay re-derives with the policy it was
# built under and the two policies can never be conflated.
SURFACE_POLICY_RETAIN_ALL = "retain-all-v1"
SURFACE_POLICY_CLASSIFIED = "asset-classified-v1"
SURFACE_POLICY_VERSION = "surface-policy-v1"
SURFACE_POLICIES = frozenset({SURFACE_POLICY_RETAIN_ALL, SURFACE_POLICY_CLASSIFIED})
# Document subresources of a page: stylesheets, scripts, fonts, images, icons
# and source maps.  These are structure OF the rendered document, not elements
# of the navigable research surface: a stylesheet URL carries no endpoint
# behaviour, no parameter semantics and no authorization boundary, and its query
# string is a cache-busting artifact rather than a parameterized interface.  They
# are retained in the evidence (provenance is never discarded) but excluded from
# the derived navigable surface under the classified policy.
STATIC_ASSET_SUFFIXES = (".css", ".js", ".mjs", ".png", ".ico", ".jpg", ".jpeg",
                         ".svg", ".woff", ".woff2", ".gif", ".webp", ".ttf",
                         ".eot", ".map")
# Small review-sized batches, not an enumeration database. Independent shared
# parser caps (depth 8, 16384 nodes, arrays 1024, strings 8192 bytes) also apply.
MAX_SOURCES = 8
# Bounded review-sized batch over the NAVIGABLE research surface.  Under the
# classified policy this budget counts navigable observations only, so a page
# whose retention is dominated by stylesheets does not spend its whole review
# batch on document assets.  Under retain-all it counts every observation, as
# it always did.
MAX_OBSERVATIONS = 32
MAX_ENTITIES = 256
MAX_RELATIONSHIPS = 512
MAX_GAPS = 128
MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_PRESENTATION_BYTES = 256 * 1024
MAX_TRAVERSAL_STEPS = MAX_RELATIONSHIPS


def classify_observed_url(observed_url: str) -> str:
    """Classify one retained observation for surface selection.

    Returns ``"navigable"`` or ``"static_asset"``.  The classification is by URL
    path suffix only, case-folded and query/fragment-stripped; it never inspects
    response content (the retained record carries none) and never mutates the
    observed URL.  It is a *surface-selection* decision, not an authorization or
    severity decision, and it never discards evidence: the full observation set
    stays retained in the source evidence regardless of the classification.
    """
    path = observed_url.split("?", 1)[0].split("#", 1)[0].lower()
    if path.endswith(STATIC_ASSET_SUFFIXES):
        return "static_asset"
    return "navigable"


def _refuse(message: str) -> None:
    raise SnapshotValidationError(message)


def _budget(size: int, limit: int, name: str) -> None:
    if size > limit:
        _refuse(name + " budget exceeded")


def _id(value) -> str:
    return _sha(_canonical(value))


def _source_dict(source: ObservedLinkResearchContext) -> dict:
    return asdict(source)


@dataclass(frozen=True, slots=True)
class _EvidenceRecord:
    """Strict byte admission around the existing canonical evidence type."""
    payload_json: bytes

    def __post_init__(self):
        data = _parse(self.payload_json)
        evidence = ObservedLinkSet.from_dict(data)
        # Canonical from_dict permits some legacy omissions/unknown fields. This
        # new format accepts only the complete existing writer schema, no repair.
        if _canonical(data) != _canonical(evidence.to_dict()):
            _refuse("noncanonical evidence schema")

    @property
    def evidence(self) -> ObservedLinkSet:
        return ObservedLinkSet.from_dict(_parse(self.payload_json))


class _RetainedSourceStore(ObservedLinkStore):
    """Reuse the canonical research classifier without another filesystem read."""
    def __init__(self, evidence: ObservedLinkSet):
        self.evidence = evidence

    def load(self, source_result_digest):
        if source_result_digest != self.evidence.source_result_digest:
            _refuse("source key mismatch")
        return self.evidence


def _admit(active: ActiveContext, source: ObservedLinkResearchContext,
           evidence: ObservedLinkSet) -> OfflineResearchPresentation:
    if type(source) is not ObservedLinkResearchContext:
        _refuse("canonical source designation required")
    if source.program_id != active.snapshot.program_id:
        _refuse("source program mismatch")
    evidence = _EvidenceRecord(_canonical(evidence.to_dict())).evidence
    result = OfflineObservedLinkResearch(_RetainedSourceStore(evidence)).classify(
        source.expected_source_result_digest, context=source,
        scope_validator=active._private_validator(),
    )
    return OfflineResearchPresentation(active, source, result)


def _derive(active: ActiveContext, presentations: tuple,
            surface_policy: str = SURFACE_POLICY_RETAIN_ALL) -> dict:
    """Pure, finite structural rules; no semantic signal/hypothesis functions.

    ``surface_policy`` selects the navigable research surface (see
    :data:`SURFACE_POLICY_RETAIN_ALL` / :data:`SURFACE_POLICY_CLASSIFIED`) and is
    recorded in the derived ``policies`` block, so a replay re-derives with the
    policy the summary was built under and the two can never be conflated.
    """
    if surface_policy not in SURFACE_POLICIES:
        _refuse("unknown surface policy")
    # ``==`` not ``is``: on replay the policy string round-trips through a JSON
    # parse and comes back as a fresh object, so an identity test would silently
    # fall back to retain-all and re-derive a different surface.
    classified = surface_policy == SURFACE_POLICY_CLASSIFIED
    context = active.to_dict()
    isolation = {key: context[key] for key in
                 ("program_id", "snapshot_id", "scope_fingerprint")}
    refs, entities, edges, inventory, gaps = {}, {}, {}, {}, {}
    asset_classification = []

    def reference(data):
        data = dict(isolation, **data)
        key = _id(data)
        refs[key] = dict(reference_id=key, **data)
        return key

    def entity(kind, attributes, references):
        key = _id(dict(isolation, kind=kind, attributes=attributes))
        if key not in entities:
            _budget(len(entities) + 1, MAX_ENTITIES, "entity")
            entities[key] = {"kind": kind, "attributes": attributes, "refs": set()}
        entities[key]["refs"].update(references)
        return key

    def edge(kind, source, target, references):
        key = _id(dict(isolation, relation=kind, source=source, target=target))
        if key not in edges:
            _budget(len(edges) + 1, MAX_RELATIONSHIPS, "relationship")
            edges[key] = {"relation": kind, "source": source, "target": target, "refs": set()}
        edges[key]["refs"].update(references)

    def gap(category, reason, references, subject):
        data = dict(isolation, category=category, reason=reason,
                    source_references=sorted(references), subject_id=subject,
                    status="not_established")
        key = _id(data)
        _budget(len(gaps) + (key not in gaps), MAX_GAPS, "gap")
        gaps[key] = dict(gap_id=key, **data)

    count = 0
    static_total = 0
    retained_sources = []
    for presentation in presentations:
        evidence = presentation.research_result.source_evidence
        source = presentation.source_identity
        count += len(evidence.observations)
        # The review batch bounds the NAVIGABLE research surface under the
        # classified policy, so a page whose retention is dominated by
        # stylesheets and favicons does not spend its whole batch on document
        # assets.  Under retain-all it counts every observation, as it always did.
        if classified:
            navigable_now = sum(1 for o in evidence.observations
                                if classify_observed_url(o.observed_url) != "static_asset")
            _budget(len(inventory) + navigable_now, MAX_OBSERVATIONS, "observation")
        else:
            _budget(count, MAX_OBSERVATIONS, "observation")
        retained_sources.append({"designation": _source_dict(source), "evidence": evidence.to_dict()})
        common = {key: getattr(evidence, key) for key in (
            "source_result_id", "source_result_digest", "source_url_digest",
            "controlled_request_id", "bounded_plan_id", "mission_id", "authorization_id",
            "set_binding_digest",
        )}
        source_ref = reference(dict(common, observation_index=None, observation_binding_digest=None))
        source_entity = entity("EvidenceReference", {
                               "source_url": getattr(source, "source_url_canonical", None)
                               or source.source_url,
                               "set_binding_digest": evidence.set_binding_digest}, [source_ref])
        if evidence.truncated:
            gap("source_inventory_truncated", "The retained source reports bounded truncation.",
                [source_ref], source_entity)
        if not evidence.observations:
            gap("no_retained_links", "This source retains no links; surface completeness is unknown.",
                [source_ref], source_entity)
        if classified:
            kinds = {}
            for obs in evidence.observations:
                label = classify_observed_url(obs.observed_url)
                kinds[label] = kinds.get(label, 0) + 1
            static_total += kinds.get("static_asset", 0)
            asset_classification.append({
                "source_result_digest": evidence.source_result_digest,
                "policy_version": SURFACE_POLICY_VERSION,
                "navigable": kinds.get("navigable", 0),
                "static_asset": kinds.get("static_asset", 0),
                "surface_observations": kinds.get("navigable", 0),
            })
            if kinds.get("static_asset", 0):
                gap("static_assets_excluded_from_research_surface",
                    "Retained page subresources (stylesheets, scripts, fonts, images, icons) "
                    "are document structure, not navigable research surface: they carry no "
                    "endpoint behaviour, parameter semantics or authorization boundary.  They "
                    "remain retained in the source evidence and are excluded from the derived "
                    "surface only.",
                    [source_ref], source_entity)
        for obs, classification in zip(evidence.observations, presentation.research_result.items):
            if classified and classify_observed_url(obs.observed_url) == "static_asset":
                continue
            ref = reference(dict(common, observation_index=obs.observation_index,
                                 observation_binding_digest=obs.binding_digest))
            parts = urlsplit(obs.observed_url)
            origin = _origin_of(obs.observed_url)
            if origin is None:
                _refuse("unrepresentable origin")
            names = sorted({pair.split("=", 1)[0] for pair in parts.query.split("&") if pair})
            endpoint = entity("Endpoint", {"url": obs.observed_url, "method": None}, [ref])
            host = entity("Host", {"host": origin[1]}, [ref])
            path = entity("Path", {"origin": list(origin), "path": parts.path}, [ref])
            edge("observed_from", endpoint, source_entity, [ref])
            edge("linked_from", endpoint, source_entity, [ref])
            edge("host_of", host, endpoint, [ref])
            edge("path_of", path, endpoint, [ref])
            for name in names:
                parameter = entity("Parameter", {"endpoint_id": endpoint, "name": name}, [ref])
                edge("parameter_of", parameter, endpoint, [ref])
            if endpoint not in inventory:
                inventory[endpoint] = {"endpoint_id": endpoint, "observed_url": obs.observed_url,
                                       "host": origin[1], "path": parts.path, "method": None,
                                       "parameter_names": names, "occurrences": []}
            inventory[endpoint]["occurrences"].append({"reference_id": ref,
                "link_kind": obs.link_kind, "classification": classification.classification,
                "rejection_reason": classification.rejection_reason})

    items = [inventory[key] for key in sorted(inventory)]
    for item in items:
        item["occurrences"].sort(key=lambda x: x["reference_id"])
        references = [x["reference_id"] for x in item["occurrences"]]
        item["source_references"] = references
        gap("method_behavior_unavailable", "A retained link does not establish request method or behavior.",
            references, item["endpoint_id"])
        gap("resource_type_unavailable", "A retained link does not establish response resource type or documentation semantics.",
            references, item["endpoint_id"])
        if item["parameter_names"]:
            gap("parameter_behavior_unavailable", "Retained query names do not establish parameter behavior.",
                references, item["endpoint_id"])
        # Multiple link kinds are preserved, not called a behavioral conflict.
        # Differing relative source classifications are contextual, not conflicting.

    # Undirected structural pairs represented once by sorted endpoint identities.
    # The pass is policy-specific so the historical retain-all derivation stays
    # byte-identical while the classified surface gets the bounded pass.
    if classified:
        _pairwise_classified(items, isolation, edge, gap)
    else:
        _pairwise_retain_all(items, edge)

    # Existing immutable surface primitives carry bundle IDs; full references are
    # retained alongside them. Never call build_graph (its last-wins dedup loses
    # references), derive_signals, hypotheses, or approval_readiness.
    nodes, links, entity_details, relationship_details = [], [], [], []
    for key, data in sorted(entities.items()):
        references = sorted(data["refs"])
        bundle = _id(references)
        node = SurfaceObservation(isolation["program_id"], data["kind"], key, bundle, bundle)
        nodes.append(node)
        entity_details.append({"entity_id": key, "attributes": data["attributes"],
                               "source_references": references})
    for key, data in sorted(edges.items()):
        references = sorted(data["refs"])
        bundle = _id(references)
        links.append(SurfaceEdge(isolation["program_id"], data["source"], data["target"],
                                 data["relation"], bundle, bundle))
        relationship_details.append({"relationship_id": key, "source_references": references})
    graph = AttackSurfaceGraph(isolation["program_id"], tuple(nodes), tuple(links))
    # Under the classified policy ``count`` still totals every retained
    # observation while ``items`` holds navigable endpoints only, so the
    # duplicate count must be taken over the navigable surface rather than the
    # raw total -- otherwise excluded subresources would be reported as
    # duplicates, which they are not.
    duplicate_observations = (count - len(items)) if not classified else (
        (count - static_total) - len(items))
    result = {
        "schema_version": INVENTORY_VERSION,
        "policies": {"relationships": RELATIONSHIP_POLICY, "gaps": GAP_POLICY,
                     "research": RESEARCH_CONTRACT_VERSION,
                     "surface": surface_policy},
        "binding": active.binding.to_dict(), "snapshot": active.snapshot.to_dict(),
        "context": context, "sources": retained_sources,
        "inventory": items, "graph": graph.to_dict(), "entity_details": entity_details,
        "relationship_details": relationship_details,
        "references": [refs[key] for key in sorted(refs)],
        "gaps": [gaps[key] for key in sorted(gaps)],
        "counts": {"sources": len(presentations), "observations": count,
                   "unique_endpoints": len(items),
                   "duplicate_observations": duplicate_observations,
                   "entities": len(nodes), "relationships": len(links), "gaps": len(gaps)},
        "authorization_implied": False,
    }
    if classified:
        result["asset_classification"] = asset_classification
        result["counts"]["navigable_observations"] = count - static_total
        result["counts"]["static_asset_observations"] = static_total
    return result


def _pairwise_retain_all(items, edge) -> None:
    """Historical pairwise pass: all three nested relation kinds per pair.

    Kept EXACTLY as the historical derivation emitted them, so a retain-all
    replay is byte-identical to the record persisted before the classified
    policy existed.  Never modify this body; add behaviour to
    :func:`_pairwise_classified` instead.
    """
    # At most 32*31/2 comparisons; no recursive graph traversal or URL discovery.
    for index, left in enumerate(items):
        lo = _origin_of(left["observed_url"])
        for right in items[index + 1:]:
            ro = _origin_of(right["observed_url"])
            references = left["source_references"] + right["source_references"]
            if lo[1] == ro[1]:
                edge("same_host", left["endpoint_id"], right["endpoint_id"], references)
            if lo == ro:
                edge("same_origin", left["endpoint_id"], right["endpoint_id"], references)
                # Exact lexical parent under the SAME origin; no decoding, dot
                # removal, templating, case folding or slash normalization.
                if left["path"].rpartition("/")[0] == right["path"].rpartition("/")[0]:
                    edge("same_path_family", left["endpoint_id"], right["endpoint_id"], references)


def _pairwise_classified(items, isolation, edge, gap) -> None:
    """Bounded pairwise pass for the classified research surface.

    Two deliberate differences from the historical pass, both required to keep
    this stage bounded and non-redundant on a real page:

    * One edge per pair.  The three relation kinds are strictly nested
      (same_path_family => same_origin => same_host), so emitting only the most
      specific relation that holds loses no information -- the nesting is fixed
      and total -- while cutting the worst case from 3*C(n,2) to C(n,2) edges.
      On the retained Nextcloud page this is 148 emitted edges instead of 588.
    * Budgeted evaluation.  Pairs are visited in deterministic sorted order and
      the relationship budget is reserved for the per-endpoint edges first, so
      no page can grow the derived record past ``MAX_RELATIONSHIPS``.  A pair
      that cannot be evaluated inside the remaining budget is reported as an
      explicit gap naming the exact deferred count rather than silently dropped;
      the fail-closed ``_budget`` inside ``edge`` still guards the total.
    """
    pair_budget = MAX_RELATIONSHIPS - _pairwise_used_edges(items)
    evaluated = 0
    deferred = 0
    for index, left in enumerate(items):
        lo = _origin_of(left["observed_url"])
        for right in items[index + 1:]:
            ro = _origin_of(right["observed_url"])
            if lo == ro:
                relation = "same_origin"
                # Exact lexical parent under the SAME origin; no decoding, dot
                # removal, templating, case folding or slash normalization.
                if left["path"].rpartition("/")[0] == right["path"].rpartition("/")[0]:
                    relation = "same_path_family"
            elif lo[1] == ro[1]:
                relation = "same_host"
            else:
                continue
            if evaluated >= pair_budget:
                deferred += 1
                continue
            references = left["source_references"] + right["source_references"]
            edge(relation, left["endpoint_id"], right["endpoint_id"], references)
            evaluated += 1
    if deferred:
        gap("pairwise_relationship_budget_deferred",
            "The bounded pairwise pass evaluates structural endpoint pairs in "
            "deterministic sorted order inside the reserved relationship budget; "
            + str(deferred) + " pair(s) were not evaluated because that budget was "
            "exhausted.  Host/origin/path-family structure for those pairs is not "
            "established by this summary.",
            sorted({r for item in items for r in item["source_references"]}),
            isolation["snapshot_id"])


def _pairwise_used_edges(items) -> int:
    """Upper bound on relationship edges the per-endpoint pass already emitted.

    Four fixed edges per endpoint (observed_from, linked_from, host_of,
    path_of) plus one ``parameter_of`` per distinct query name.  This is an
    over-count for endpoints that share a Host/Path entity or carry no query
    names, which only makes the reserved pairwise budget smaller and the bound
    safer; it is exact on the retained evidence.
    """
    return 4 * len(items) + sum(len(item["parameter_names"]) for item in items)


def _ordered(presentations):
    unique = {}
    for presentation in presentations:
        key = presentation.research_result.source_evidence.source_result_digest
        if key in unique and unique[key].to_dict() != presentation.to_dict():
            raise SnapshotConflictError("conflicting retained source provenance")
        unique[key] = presentation
    return tuple(unique[key] for key in sorted(unique))


@dataclass(frozen=True, slots=True)
class PassiveResearchSummary:
    """Immutable canonical bytes; every reload recomputes all derived structures."""
    payload_json: bytes

    def __post_init__(self):
        data = _parse(self.payload_json, MAX_OUTPUT_BYTES)
        try:
            active = ActiveContext(OperationBinding(_canonical(data["binding"])),
                                   ProgramScopeSnapshot(_canonical(data["snapshot"])))
            raw_sources = data["sources"]
            if type(raw_sources) is not list or not raw_sources:
                _refuse("explicit nonempty source list required")
            _budget(len(raw_sources), MAX_SOURCES, "source")
            presentations = []
            for raw in raw_sources:
                _keys(raw, {"designation", "evidence"})
                source = ObservedLinkResearchContext(**raw["designation"])
                evidence = _EvidenceRecord(_canonical(raw["evidence"])).evidence
                presentations.append(_admit(active, source, evidence))
            expected = _derive(active, _ordered(presentations),
                               data.get("policies", {}).get(
                                   "surface", SURFACE_POLICY_RETAIN_ALL))
            expected["summary_id"] = _id(expected)
            _budget(len(_canonical(expected)), MAX_OUTPUT_BYTES, "serialized record")
            if _canonical(data) != _canonical(expected):
                _refuse("summary schema, provenance, policy or derived content mismatch")
        except (KeyError, TypeError, AttributeError, ObservedLinkConsumerError, ValueError):
            _refuse("invalid passive summary")

    def to_dict(self) -> dict:
        return _parse(self.payload_json, MAX_OUTPUT_BYTES)

    @property
    def summary_id(self) -> str:
        return self.to_dict()["summary_id"]

    def to_json(self) -> str:
        return _canonical(self.to_dict()).decode("utf-8")

    def present(self) -> str:
        """Bounded human-readable text with JSON escaping for untrusted strings."""
        data = self.to_dict()
        lines = ["PASSIVE RESEARCH SUMMARY", "Informational only; no authorization.",
                 "Context: " + _canonical(data["context"]).decode(),
                 "Counts: " + _canonical(data["counts"]).decode()]
        for item in data["inventory"]:
            lines.append("Observed: " + _canonical(item).decode())
        for node, details in zip(data["graph"]["nodes"], data["entity_details"]):
            lines.append("Entity: " + _canonical(dict(node=node, details=details)).decode())
        for edge, details in zip(data["graph"]["edges"], data["relationship_details"]):
            lines.append("Relationship: " + _canonical(dict(edge=edge, details=details)).decode())
        for gap in data["gaps"]:
            lines.append("Not established: " + _canonical(gap).decode())
        lines.append("Provenance references: " + _canonical(data["references"]).decode())
        lines.append("Digests check consistency, not authenticity. STOP")
        text = "\n".join(lines) + "\n"
        _budget(len(text.encode("utf-8")), MAX_PRESENTATION_BYTES, "presentation")
        return text

    def neighbors(self, entity_id: str) -> tuple[str, ...]:
        """One-hop read-only view. No recursive traversal or external expansion."""
        _digest(entity_id)
        data = self.to_dict()
        if entity_id not in {node["identity"] for node in data["graph"]["nodes"]}:
            _refuse("unknown entity")
        result = set()
        for step, edge in enumerate(data["graph"]["edges"], 1):
            _budget(step, MAX_TRAVERSAL_STEPS, "traversal")
            if edge["source"] == entity_id:
                result.add(edge["target"])
            if edge["target"] == entity_id:
                result.add(edge["source"])
        return tuple(sorted(result))


def build_passive_summary(*, active_context: ActiveContext,
                          observed_link_store: ObservedLinkStore,
                          sources: tuple[ObservedLinkResearchContext, ...],
                          surface_policy: str = SURFACE_POLICY_RETAIN_ALL
                          ) -> PassiveResearchSummary:
    """Read only explicit keys, validate against a detached pinned Scope, STOP."""
    if surface_policy not in SURFACE_POLICIES:
        _refuse("unknown surface policy")
    if type(active_context) is not ActiveContext or type(observed_link_store) is not ObservedLinkStore:
        _refuse("canonical active context and observed-link store required")
    active = ActiveContext(active_context.binding, active_context.snapshot)
    if type(sources) is not tuple or not sources:
        _refuse("bounded nonempty explicit source tuple required")
    _budget(len(sources), MAX_SOURCES, "source")
    presentations = []
    for source in sources:
        if type(source) is not ObservedLinkResearchContext or source.program_id != active.snapshot.program_id:
            _refuse("source program or type mismatch")
        record = _read(Path(observed_link_store.path_for(source.expected_source_result_digest)), _EvidenceRecord)
        presentations.append(_admit(active, source, record.evidence))
    data = _derive(active, _ordered(presentations), surface_policy)
    data["summary_id"] = _id(data)
    return PassiveResearchSummary(_canonical(data))


class PassiveSummaryStore:
    """Append-only content-keyed summaries; constructing/loading never mkdirs.

    Explicit publish only. Reuses fsynced unique temp + atomic hard-link
    create-if-absent; no overwrite fallback. Trusted local filesystem assumed.
    """
    def __init__(self, base_dir: str | Path):
        self.base_dir = Path(base_dir)

    def _path(self, summary_id: str) -> Path:
        _digest(summary_id)
        return self.base_dir / (summary_id + ".json")

    def publish(self, summary: PassiveResearchSummary) -> PassiveResearchSummary:
        if type(summary) is not PassiveResearchSummary:
            _refuse("canonical summary required")
        summary = PassiveResearchSummary(summary.payload_json)
        _publish(self._path(summary.summary_id), summary)
        return summary

    def load(self, summary_id: str, *, active_context: ActiveContext) -> PassiveResearchSummary:
        if type(active_context) is not ActiveContext:
            _refuse("explicit active context required")
        active = ActiveContext(active_context.binding, active_context.snapshot)
        summary = _read(self._path(summary_id), PassiveResearchSummary)
        if summary.summary_id != summary_id:
            raise SnapshotCorruptError("summary key mismatch")
        data = summary.to_dict()
        if data["context"] != active.to_dict() or data["snapshot"] != active.snapshot.to_dict():
            raise SnapshotConflictError("summary context mismatch")
        return summary


def inventory_json(*, snapshot_store: SnapshotStore, designation: OperationBinding,
                   observed_link_store: ObservedLinkStore, source: ObservedLinkResearchContext,
                   surface_policy: str = SURFACE_POLICY_RETAIN_ALL) -> str:
    """Compatibility wrapper for the initial single-source read-only entrypoint."""
    return build_passive_summary(active_context=ActiveContext.resolve(snapshot_store, designation),
                                observed_link_store=observed_link_store, sources=(source,),
                                surface_policy=surface_policy).to_json()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("snapshot-root", "operation-id", "program-id", "platform", "snapshot-id", "scope-fingerprint"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--observed-link-root")
    for name in ("source-result-id", "source-result-digest", "source-url"):
        parser.add_argument("--" + name, action="append", default=[])
    parser.add_argument("--summary-root")
    parser.add_argument("--replay-summary-id")
    parser.add_argument("--surface-policy",
                        choices=tuple(sorted(SURFACE_POLICIES)),
                        default=SURFACE_POLICY_RETAIN_ALL,
                        help="select the navigable research surface; '"
                             + SURFACE_POLICY_CLASSIFIED + "' excludes page "
                             "subresources and bounds the pairwise pass")
    parser.add_argument("--format", choices=("json", "text"), default="json")
    args = parser.parse_args(argv)
    try:
        designation = OperationBinding.designate(operation_id=args.operation_id,
            expected_program_id=args.program_id, expected_platform=args.platform,
            expected_snapshot_id=args.snapshot_id, expected_scope_fingerprint=args.scope_fingerprint)
        active = ActiveContext.resolve(SnapshotStore(args.snapshot_root), designation)
        if args.replay_summary_id:
            if not args.summary_root or args.observed_link_root or any((args.source_result_id, args.source_result_digest, args.source_url)):
                _refuse("replay requires only summary root and explicit context")
            summary = PassiveSummaryStore(args.summary_root).load(args.replay_summary_id, active_context=active)
        else:
            if args.summary_root or not args.observed_link_root or not (
                0 < len(args.source_result_id) == len(args.source_result_digest) == len(args.source_url) <= MAX_SOURCES
            ):
                _refuse("explicit source designations required")
            sources = tuple(ObservedLinkResearchContext(args.program_id, result_id, digest, url)
                for result_id, digest, url in zip(args.source_result_id, args.source_result_digest, args.source_url))
            summary = build_passive_summary(active_context=active,
                observed_link_store=ObservedLinkStore(args.observed_link_root), sources=sources,
                surface_policy=args.surface_policy)
        sys.stdout.write(summary.present() if args.format == "text" else summary.to_json() + "\n")
    except (SnapshotError, ObservedLinkConsumerError, ValueError, OSError, RecursionError):
        sys.stderr.write("Passive inventory refused: invalid or unavailable pinned input.\n")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
