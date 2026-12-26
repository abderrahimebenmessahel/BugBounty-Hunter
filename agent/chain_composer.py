"""Compose the discovered graph into CHAINS, not one-hop placeholders.

A chain is a path the campaign can walk: an asset reaching a semantic that
reaches another semantic, each hop naming what it needs, what would prove it,
and whether the campaign's own evidence has proved it.  The damage lives in the
PATH, not in any single edge -- which is why one-hop "the asset reaches the
hypothesis" records are not chains and cannot support a finding.

The live campaign carried 188 of those placeholders beside 29,128 candidate
edges, and never composed one of them.  This module walks the graph the
discovery layer already built.

Three rules shape the output:

* **at least two hops from an asset, one from an executed observation.**
  An asset reaching one semantic is an edge.  A relationship between two
  retained observations is already a chain: the asset-to-record hop is
  implicit in the observation itself, as in a principal differential;
* **every field traces to the graph.**  The title names the relationship and
  the semantic at each hop (from the capability contracts the campaign
  registered), the impact names the property the chain's establishing
  capability contract declares.  Nothing about the application is invented;
* **honest demonstration.**  A transition is ``demonstrated`` only when the
  edge under it is one the campaign's own validation supported AND the node it
  reaches is backed by a retained, cost-bearing observation.  Everything else
  is a hypothesis with a named missing link, which is the truthful state.

The composer is deterministic and bounded: the same graph yields the same
chains, and the output is capped so a dense graph cannot flood the campaign.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

#: The most chains one pass composes.  A dense graph has astronomically many
#: simple paths; the cap keeps the campaign's state bounded and the report
#: readable.  What is cut is cut from the TAIL (lowest confidence), so the
#: chains the campaign can best support are the ones it keeps.
MAX_CHAINS = 64

#: The most hops one chain carries before it stops extending: beyond this the
#: path's preconditions dominate its evidence, and the campaign records the
#: rest as missing links.
MAX_HOPS = 4


def _relationship_of(edge: Mapping[str, Any]) -> str:
    return str(edge.get("relationship", "relates to") or "relates to")


def _confidence_of(edge: Mapping[str, Any]) -> float:
    try:
        return float(edge.get("confidence", 0.0) or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _is_model_originated(edge: Mapping[str, Any]) -> bool:
    """Model proposals never become demonstrated, including legacy records."""
    return (str(edge.get("origin", "") or "").strip().lower() == "model"
            or bool(str(edge.get("model_provenance", "") or "").strip()))


def _validation_status(validation: Mapping[str, Any]) -> str:
    return str(validation.get("status", "") or "")


def compose_chains(*, edges: Sequence[Mapping[str, Any]],
                   validations: Sequence[Mapping[str, Any]],
                   semantic_by_record: Mapping[str, str],
                   asset_by_record: Mapping[str, str],
                   demonstrated_records: Set[str],
                   observation_records: Optional[Set[str]] = None,
                   asset_records: Optional[Set[str]] = None,
                   capability_id_by_record: Mapping[str, str] = None,
                   program_id: str = "",
                   campaign_id: str = "",
                   limit: int = MAX_CHAINS
                   ) -> List[Dict[str, Any]]:
    """Compose graph paths into candidate chains.

    Asset-started paths need at least two hops.  The deliberate exception is
    one relationship between two ACTUAL observation records: the observation
    itself already contains the asset-to-record hop, as in a principal
    differential.  A one-hop chain is ``demonstrated`` only when BOTH
    endpoints are retained, cost-bearing observations.  A hypothesis id or an
    ``obs-`` prefix is not evidence of either fact.

    ``semantic_by_record`` names what each record establishes (a hypothesis's
    objective); ``asset_by_record`` names the asset it belongs to;
    ``observation_records`` identifies records whose kind is observation;
    ``demonstrated_records`` is the stricter retained, cost-bearing subset.
    ``asset_records`` identifies actual assets allowed to start a chain and
    exempt its first source from the observation requirement. When the first
    two sets are omitted (older direct callers), observations default to the
    demonstrated subset and assets default to explicit ``asset-`` ids; a
    hypothesis never receives either status from an id prefix alone.
    ``capability_id_by_record`` maps a record to the capability whose contract
    declared its semantic, so the chain's impact is the contract's own
    property rather than an invented one.

    Each returned dict has the shape ``CandidateChain.to_dict`` uses, so the
    existing persistence and views need no change.
    """
    observation_records = set(demonstrated_records
                              if observation_records is None
                              else observation_records)
    # Only real assets and observations are valid starting nodes.  The
    # fallback recognizes the existing explicit asset-* fixture/node shape;
    # the production scheduler supplies no hypothesis as an asset.
    asset_records = ({record for record in asset_by_record
                      if str(record).startswith("asset-")}
                     if asset_records is None else set(asset_records))
    by_id = {str(v.get("edge_id", "")): v for v in validations or ()}
    adjacency: Dict[str, List[Mapping[str, Any]]] = {}
    for edge in edges or ():
        source = str(edge.get("source_id", ""))
        target = str(edge.get("target_id", ""))
        if not source or not target:
            continue
        adjacency.setdefault(source, []).append(edge)
        if _relationship_of(edge) == "principal_differential":
            # This relationship is symmetric: A↔B is the same comparison as
            # B↔A.  Directed enables/depends_on/reads edges may only go forward.
            adjacency.setdefault(target, []).append(edge)

    # One index, built once: rebuilding it per path is quadratic in the graph
    # and turned a 29,128-edge campaign's composition into an hour-long pass.
    edges_by_id: Dict[str, Mapping[str, Any]] = {}
    for edge in edges or ():
        edges_by_id.setdefault(str(edge.get("edge_id", "")), edge)
    # A work budget, so a dense graph cannot turn one pass into a hang.  The
    # campaign records how much it explored rather than exploring everything.
    budget = max(0, int(limit)) * 64
    scored: List[Tuple[float, Tuple[Mapping[str, Any], ...]]] = []

    def _explore(graph: Mapping[str, List[Mapping[str, Any]]]) -> None:
        # A chain starts at an actual asset or an actual observation, never at
        # an unexecuted hypothesis.  asset_by_record describes ownership for
        # every KnowledgeRecord; it is not evidence that a hypothesis is an
        # asset or an executable starting point.
        starts = [record for record in graph
                  if record in asset_records or record in observation_records]
        explored = [0]
        for start in sorted(starts):
            if explored[0] >= budget:
                break
            _walk(start, (start,), (), graph, edges_by_id, by_id, scored,
                  explored, budget, observation_records=observation_records,
                  asset_records=asset_records)

    # Supported evidence gets its own bounded pass.  On the live acceptance
    # campaign, thousands of hypothetical paths consumed the shared exploration
    # budget before the sole executed principal pair was even visited.  The
    # second pass still admits mixed/hypothetical paths, but cannot starve the
    # supported partition.  Total work remains bounded (two budgets, not an
    # unbounded graph walk).
    supported_adjacency: Dict[str, List[Mapping[str, Any]]] = {}
    for edge in edges or ():
        if _validation_status(by_id.get(str(edge.get("edge_id", "")), {})) \
                != "supported":
            continue
        source = str(edge.get("source_id", ""))
        target = str(edge.get("target_id", ""))
        supported_adjacency.setdefault(source, []).append(edge)
        if _relationship_of(edge) == "principal_differential":
            supported_adjacency.setdefault(target, []).append(edge)
    _explore(supported_adjacency)
    _explore(adjacency)

    # The two passes can discover the same path.  Keep one copy before ranking.
    unique_scored: List[Tuple[float, Tuple[Mapping[str, Any], ...]]] = []
    seen_paths = set()
    for item in scored:
        path = item[1]
        if path and all(_relationship_of(edge) == "principal_differential"
                        for edge in path):
            # A↔B and B↔A are one comparison, not two candidates.  Directed
            # paths below keep their actual walked orientation instead.
            path_key = ("symmetric", tuple(sorted(
                str(edge.get("edge_id", "")) for edge in path)))
        else:
            path_key = tuple((str(edge.get("edge_id", "")),
                              _walked_source(edge), _walked_target(edge))
                             for edge in path)
        if path_key in seen_paths:
            continue
        seen_paths.add(path_key)
        unique_scored.append(item)

    # Demonstrated chains fill the bounded result first; hypothetical chains
    # use only the remaining slots.  Confidence and length remain deterministic
    # tie-breakers WITHIN each partition, rather than allowing a high-confidence
    # hypothesis to displace actual retained evidence.
    unique_scored.sort(key=lambda item: (
        0 if _path_is_demonstrated(item[1], by_id=by_id,
                                  demonstrated_records=demonstrated_records,
                                  asset_records=asset_records) else 1,
        -item[0], len(item[1])))
    chains: List[Dict[str, Any]] = []
    seen_ids: set = set()
    for score, path in unique_scored[:max(0, int(limit))]:
        chain = _chain_from_path(
            path, edges=edges, by_id=by_id, semantic_by_record=semantic_by_record,
            asset_by_record=asset_by_record,
            demonstrated_records=demonstrated_records,
            observation_records=observation_records,
            asset_records=asset_records,
            capability_id_by_record=capability_id_by_record or {},
            program_id=program_id, campaign_id=campaign_id)
        if chain is None:
            continue
        # One record per PATH: the walk can reach the same node sequence twice,
        # and a duplicated chain is a duplicate record rather than a second
        # finding's worth of knowledge.
        if chain["chain_id"] in seen_ids:
            continue
        seen_ids.add(chain["chain_id"])
        chains.append(chain)
    return chains


def _walked_source(edge: Mapping[str, Any]) -> str:
    return str(edge.get("_walked_source", edge.get("source_id", "")) or "")


def _walked_target(edge: Mapping[str, Any]) -> str:
    return str(edge.get("_walked_target", edge.get("target_id", "")) or "")


def _path_is_demonstrated(
        path: Sequence[Mapping[str, Any]], *,
        by_id: Mapping[str, Mapping[str, Any]],
        demonstrated_records: Set[str],
        asset_records: Set[str]) -> bool:
    """The same evidence rule `_chain_from_path` applies to every hop."""
    if not path:
        return False
    for edge in path:
        edge_id = str(edge.get("edge_id", ""))
        source = _walked_source(edge)
        target = _walked_target(edge)
        if _is_model_originated(edge):
            return False
        if _validation_status(by_id.get(edge_id, {})) != "supported":
            return False
        if target not in demonstrated_records:
            return False
        if source not in demonstrated_records and source not in asset_records:
            return False
    return True


def _walk(node: str, visited: Tuple[str, ...],
          used_edges: Tuple[Mapping[str, Any], ...],
          adjacency: Mapping[str, List[Mapping[str, Any]]],
          edges_by_id: Mapping[str, Mapping[str, Any]],
          by_id: Mapping[str, Mapping[str, Any]],
          out: List[Tuple[float, Tuple[Mapping[str, Any], ...]]],
          explored: List[int], budget: int, depth: int = 0,
          observation_records: Optional[Set[str]] = None,
          asset_records: Optional[Set[str]] = None) -> int:
    """Extend simple paths from one node, carrying the edges as they are used.

    A path's edges are collected on the way down rather than recomputed from
    the visit order afterwards: the recomputation picked a different edge
    between the same two nodes and silently described a path the campaign had
    not walked.  Returns the count so the caller can bound its work.
    """
    if depth >= MAX_HOPS or explored[0] >= budget:
        return explored[0]
    for edge in adjacency.get(node, ()):
        if explored[0] >= budget:
            break
        edge_id = str(edge.get("edge_id", ""))
        if any(str(used.get("edge_id", "")) == edge_id
               for used in used_edges):
            continue
        endpoints = {str(edge.get("source_id", "")),
                     str(edge.get("target_id", ""))}
        remaining = endpoints - {node}
        if len(remaining) != 1:
            continue
        nxt = remaining.pop()
        if not nxt or nxt in visited:
            continue
        if _confidence_of(edge) <= 0.0:
            # "The candidate has no supporting evidence, so its validation
            # cannot be justified" -- the same rule ``propose_follow_ups``
            # applies.  A zero-confidence edge is a placeholder, not a step.
            continue
        status = _validation_status(by_id.get(edge_id, {}))
        if status == "rejected":
            # A rejected candidate is closed: nothing beyond it is reachable
            # on this campaign's own evidence.
            continue
        # Both a hypothetical and a SUPPORTED candidate open a hop.  A
        # supported edge is not a reason to stop -- it is the demonstrated
        # transition the chain reports, and skipping it composed nothing at all
        # for a chain whose hops the campaign had already supported.
        explored[0] += 1
        walked_edge = dict(edge)
        walked_edge["_walked_source"] = node
        walked_edge["_walked_target"] = nxt
        path = used_edges + (walked_edge,)
        # A chain needs at least TWO hops unless its first hop links two
        # ACTUAL observations.  Check the starting node and the node it
        # reaches, not an id prefix: hypothesis records are supplied through
        # the same asset map and may also be named "obs-...".  A principal
        # differential is the intended one-hop shape -- one edge between two
        # retained observations under two authorities.
        observations = observation_records or set()
        if len(path) < 2 and not (node in observations
                                  and nxt in observations):
            _walk(nxt, visited + (nxt,), path, adjacency, edges_by_id, by_id,
                  out, explored, budget, depth + 1,
                  observation_records=observations,
                  asset_records=asset_records)
            continue
        out.append((_confidence_of(edge), tuple(path)))
        _walk(nxt, visited + (nxt,), path, adjacency, edges_by_id, by_id,
              out, explored, budget, depth + 1,
              observation_records=observations,
              asset_records=asset_records)
    return explored[0]


def _starts_at_observation(path: Sequence[Mapping[str, Any]],
                           observation_records: Set[str]) -> bool:
    """True only when the actual starting record is an observation.

    A hypothesis is not promoted by the spelling of its id; the caller's
    observation-kind set is the sole authority for this exception.
    """
    if not path:
        return False
    source = _walked_source(path[0])
    return source in observation_records


def _chain_from_path(
        path: Sequence[Mapping[str, Any]], *,
        edges: Sequence[Mapping[str, Any]],
        by_id: Mapping[str, Mapping[str, Any]],
        semantic_by_record: Mapping[str, str],
        asset_by_record: Mapping[str, str],
        demonstrated_records: Set[str],
        observation_records: Set[str],
        asset_records: Set[str],
        capability_id_by_record: Mapping[str, str],
        program_id: str, campaign_id: str) -> Optional[Dict[str, Any]]:
    """One path as a chain dict, or None when it is not a chain at all."""
    # Same rule as the walk: at least two hops, UNLESS the single hop links
    # two actual observation records.  Demonstration is stricter still and
    # is checked per transition below.
    if len(path) < 2:
        first_target = _walked_target(path[0])
        if not (_starts_at_observation(path, observation_records)
                and first_target in observation_records):
            return None
    transitions = []
    previous_target = ""
    for index, edge in enumerate(path):
        edge_id = str(edge.get("edge_id", ""))
        source = _walked_source(edge)
        target = _walked_target(edge)
        if previous_target and source != previous_target:
            # Defense in depth: a sequence of edges is not a chain unless each
            # hop starts where the preceding hop ended.
            return None
        previous_target = target
        validation = by_id.get(edge_id, {})
        demonstrated = (
            not _is_model_originated(edge)
            and _validation_status(validation) == "supported"
            and target in demonstrated_records
            # EVERY demonstrated hop needs source evidence too.  Only an
            # actual asset is exempt: it is the campaign's starting point,
            # not a hypothesis that can be promoted by a later observation.
            and (source in demonstrated_records or source in asset_records))
        # The evidence a hop cites is the RECORDS it links, not the edge
        # between them: a candidate finding's reproduction recipe resolves
        # observation ids, and an edge id resolved against observations found
        # nothing -- so a demonstrated chain produced no candidate and the
        # campaign had nothing to hand a reproducer.
        linked = [source, target]
        transitions.append({
            "source": source, "target": target,
            "edge_type": _relationship_of(edge),
            "precondition": _precondition_of(edge, validation),
            "evidence_refs": list(dict.fromkeys(
                ref for ref in linked if ref)),
            "demonstrated": demonstrated,
        })
    hops = [_semantic_of(_walked_source(path[0]), semantic_by_record,
                         asset_by_record)] if path else []
    # The chain's meaning is the sequence of semantics it reaches.
    visited_semantics: List[str] = []
    for index, edge in enumerate(path):
        nxt = _walked_target(edge)
        if index == len(path) - 1 or True:
            visited_semantics.append(_semantic_of(nxt, semantic_by_record,
                                                  asset_by_record))
    missing = [t["precondition"] for t in transitions if not t["demonstrated"]]
    final_capability = capability_id_by_record.get(
        _walked_target(path[-1]), "")
    impact = _impact_of(final_capability) if final_capability else (
        "the chain reaches the semantic the last capability's contract "
        "establishes")
    title = " -> ".join(visited_semantics) or "an unnamed relationship path"
    # The identity covers the ACTUAL PATH, not the title alone: two different
    # edge sequences that reach the same semantics are two different chains,
    # and a title-only id collapsed 53 distinct three-hop paths into one
    # record.  The title is what an operator reads; the id is what makes each
    # chain its own chain.
    path_ids = "|".join(
        "%s:%s:%s>%s" % (
            str(edge.get("edge_id", "") or ""), t["edge_type"],
            t["source"], t["target"])
        for edge, t in zip(path, transitions))
    chain_id = "chain-" + _digest(program_id + "|" + campaign_id + "|"
                                  + path_ids)
    # Demonstrated means every hop the chain claims is backed by the
    # campaign's own retained evidence -- the SAME rule whatever the hop count.
    # The old ``len(transitions) > 1`` refused to mark a single-hop chain
    # demonstrated even when its one hop was fully supported, so a differential
    # the campaign had actually observed could never be reported as anything
    # but a hypothesis.
    status = "demonstrated" if (
        transitions and all(t["demonstrated"] for t in transitions)
        and len(transitions) >= 1) else "hypothesis"
    return {"schema_version": "bbh-vuln-chain-v1",
            "chain_id": chain_id, "campaign_id": campaign_id,
            "program_id": program_id,
            "title": title,
            "transitions": transitions,
            "impact": impact,
            "conditions": [
                "the operator approves the exact operation",
                "the envelope authorizes the request"],
            "missing_links": list(missing),
            "contradictions": [],
            "scope_blockers": [],
            "approval_required": True,
            "hops": len(transitions),
            "establishes": _establishes_of(final_capability),
            "status": status}


def _precondition_of(edge: Mapping[str, Any],
                     validation: Mapping[str, Any]) -> str:
    reasons = [str(r) for r in (validation.get("reasons") or ())]
    if reasons:
        return reasons[0]
    return "the %s relationship must be demonstrated by an authorized " \
           "observation" % _relationship_of(edge)


def _semantic_of(record_id: str, semantic_by_record: Mapping[str, str],
                 asset_by_record: Mapping[str, str]) -> str:
    semantic = str(semantic_by_record.get(record_id, "") or "")
    if semantic:
        return semantic
    asset = asset_by_record.get(record_id)
    if asset:
        return asset
    return record_id or "an unnamed node"


def _impact_of(capability_id: str) -> str:
    """The security property the establishing capability's contract declares."""
    try:
        from agent.authorized_operation_capabilities import CAPABILITY_INDEX
        contract = CAPABILITY_INDEX.get(capability_id)
    except Exception:                                       # pragma: no cover
        contract = None
    if contract is None:
        return ("the property the last capability's contract establishes; the "
                "contract is not registered, so it is named, not inferred")
    establishes = ", ".join(str(s) for s in
                            getattr(contract, "establishes", ()) or ())
    return ("%s (established by %s)"
            % (establishes or contract.purpose, capability_id))


def _establishes_of(capability_id: str) -> List[str]:
    try:
        from agent.authorized_operation_capabilities import CAPABILITY_INDEX
        contract = CAPABILITY_INDEX.get(capability_id)
    except Exception:                                       # pragma: no cover
        contract = None
    if contract is None:
        return []
    return [str(s) for s in getattr(contract, "establishes", ()) or ()]


def _digest(value: str) -> str:
    import hashlib
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
