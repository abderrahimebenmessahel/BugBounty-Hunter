"""Vulnerability chains are PATHS, not one-hop placeholders.

The live campaign carried 188 "chains" that were a single record each: an asset
reaching a hypothesis, with a literal placeholder impact ("the observable
semantic the capability establishes") and a title that named the asset and the
hypothesis id.  None of them composed two candidate relationships, so none of
them described a path through which anything could happen -- and a vulnerability
that requires a sequence cannot exist in a record that holds one step.

``agent.chain_composer.compose_chains`` walks the graph the discovery layer
already builds. Asset-started paths need at least two hops; a single
relationship between two ACTUAL observation records is the deliberate
principal-differential exception. Both endpoints must be retained,
cost-bearing observations before a one-hop chain is demonstrated.

What this file locks in:

* a one-hop ASSET-started record is an EDGE, never a chain, so it is never
  emitted; a hypothesis-started hop is not promoted by an observation-looking
  id or by the observation on its target side alone;
* at least two hops for other paths, and the walk is bounded so a dense graph
  cannot turn one pass into a hang -- the live campaign's 29,128-edge graph
  composes in well
  under a second, and an unbounded version took over an hour;
* the identity covers the actual path, so two edge sequences reaching the same
  semantics are two chains, not one record;
* the impact is the establishing capability contract's OWN property, never an
  invented one, and a capability whose contract establishes nothing says so;
* a transition is ``demonstrated`` only when a retained, cost-bearing
  observation backs it -- everything else is a hypothesis with a named missing
  link;
* the composer degrades the recording, never breaks the caller's pass.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.chain_composer import compose_chains  # noqa: E402


def _edge(edge_id: str, source: str, target: str,
          relationship: str = "enables", confidence: float = 0.4) -> Dict:
    return {"edge_id": edge_id, "source_id": source, "target_id": target,
            "relationship": relationship, "confidence": confidence}


def _validation(edge_id: str, status: str = "hypothetical",
                reason: str = "a reason") -> Dict[str, Any]:
    return {"edge_id": edge_id, "status": status,
            "reasons": [reason] if reason else []}


def _compose(edges, validations, semantic, assets, demonstrated=(),
             capabilities=None, limit=64):
    return compose_chains(
        edges=edges, validations=validations,
        semantic_by_record=semantic, asset_by_record=assets,
        demonstrated_records=set(demonstrated),
        capability_id_by_record=capabilities or {},
        program_id="prog-chain", campaign_id="camp-chain",
        limit=limit)


# -- 1. a one-hop record is an edge, never a chain --------------------------- #

def test_a_single_edge_is_never_a_chain() -> None:
    out = _compose([_edge("e1", "asset-a", "hyp1")],
                   [_validation("e1")], {"hyp1": "authorization_context"},
                   {"asset-a": "alpha.test"})
    assert out == [], out


def test_two_hops_is_the_shortest_asset_started_chain() -> None:
    out = _compose([_edge("e1", "asset-a", "hyp1"),
                    _edge("e2", "hyp1", "hyp2")],
                   [_validation("e1"), _validation("e2")],
                   {"hyp1": "authorization_context",
                    "hyp2": "object_identifier"},
                   {"asset-a": "alpha.test"})
    assert len(out) == 1, out
    assert out[0]["hops"] == 2
    assert out[0]["title"] == "authorization_context -> object_identifier"


def test_the_source_must_be_an_asset() -> None:
    """A path that starts at a hypothesis is not reachable from the attack."""
    out = _compose([_edge("e1", "hyp1", "hyp2"),
                    _edge("e2", "hyp2", "hyp3")],
                   [_validation("e1"), _validation("e2")],
                   {"hyp1": "a", "hyp2": "b", "hyp3": "c"},
                   {})                     # no assets at all
    assert out == [], out


# -- 2. honest status ------------------------------------------------------- #

def test_nothing_demonstrated_is_a_hypothesis_with_named_links() -> None:
    out = _compose([_edge("e1", "asset-a", "hyp1"),
                    _edge("e2", "hyp1", "hyp2")],
                   [_validation("e1"), _validation("e2", reason="r2")],
                   {"hyp1": "one", "hyp2": "two"},
                   {"asset-a": "alpha.test"})
    assert out[0]["status"] == "hypothesis", out[0]
    assert out[0]["missing_links"], out[0]


def test_a_demonstrated_transition_names_its_evidence() -> None:
    out = _compose([_edge("e1", "asset-a", "hyp1"),
                    _edge("e2", "hyp1", "hyp2")],
                   [_validation("e1", status="supported"),
                    _validation("e2")],
                   {"hyp1": "one", "hyp2": "two"},
                   {"asset-a": "alpha.test"},
                   demonstrated={"hyp1"})
    assert out[0]["status"] == "hypothesis", out[0]
    assert out[0]["transitions"][0]["demonstrated"] is True, out[0]
    assert out[0]["transitions"][1]["demonstrated"] is False, out[0]
    assert len(out[0]["missing_links"]) == 1, out[0]


def test_a_fully_supported_two_hop_chain_is_demonstrated() -> None:
    out = _compose([_edge("e1", "asset-a", "hyp1"),
                    _edge("e2", "hyp1", "hyp2")],
                   [_validation("e1", status="supported"),
                    _validation("e2", status="supported")],
                   {"hyp1": "one", "hyp2": "two"},
                   {"asset-a": "alpha.test"},
                   demonstrated={"hyp1", "hyp2"})
    assert out[0]["status"] == "demonstrated", out[0]
    assert out[0]["missing_links"] == [], out[0]


def test_directed_reverse_walks_cannot_emit_disconnected_chains() -> None:
    """A→B→C must never be serialized as B→C followed by A→B."""
    edges = [_edge("e1", "asset-a", "obs-b", relationship="enables"),
             _edge("e2", "obs-b", "obs-c", relationship="reads")]
    out = _compose(edges,
                   [_validation("e1", status="supported"),
                    _validation("e2", status="supported")],
                   {"obs-b": "object", "obs-c": "reader"},
                   {"asset-a": "alpha.test", "obs-b": "alpha.test",
                    "obs-c": "alpha.test"},
                   demonstrated={"obs-b", "obs-c"})
    assert out
    for chain in out:
        transitions = chain["transitions"]
        for previous, following in zip(transitions, transitions[1:]):
            assert following["source"] == previous["target"], chain
    forward = next(c for c in out if c["hops"] == 2)
    assert [(t["source"], t["target"])
            for t in forward["transitions"]] == [
                ("asset-a", "obs-b"), ("obs-b", "obs-c")]
    assert forward["status"] == "demonstrated"


def test_symmetric_principal_pair_is_connected_and_deduplicated() -> None:
    out = _compose(
        [_edge("pair", "obs-a", "obs-b",
               relationship="principal_differential")],
        [_validation("pair", status="supported")],
        {"obs-a": "authorization", "obs-b": "authorization"},
        {"obs-a": "alpha.test", "obs-b": "alpha.test"},
        demonstrated={"obs-a", "obs-b"})
    assert len(out) == 1, out
    transition = out[0]["transitions"][0]
    assert {transition["source"], transition["target"]} == {"obs-a", "obs-b"}
    assert transition["evidence_refs"] == [transition["source"],
                                           transition["target"]]


def test_a_chain_is_never_called_a_vulnerability() -> None:
    out = _compose([_edge("e1", "asset-a", "hyp1"),
                    _edge("e2", "hyp1", "hyp2")],
                   [_validation("e1", status="supported"),
                    _validation("e2", status="supported")],
                   {"hyp1": "one", "hyp2": "two"},
                   {"asset-a": "alpha.test"},
                   demonstrated={"hyp1", "hyp2"})
    for chain in out:
        for banned in ("vulnerability", "confirmed", "exploitable",
                       "proven"):
            assert banned not in chain["title"].lower(), banned
    assert out[0]["status"] == "demonstrated"


# -- 3. only hypothetical candidates open a hop ------------------------------ #

def test_a_rejected_edge_closes_the_path() -> None:
    out = _compose([_edge("e1", "asset-a", "hyp1"),
                    _edge("e2", "hyp1", "hyp2", confidence=0.0)],
                   [_validation("e1"), _validation("e2", status="rejected")],
                   {"hyp1": "one", "hyp2": "two"},
                   {"asset-a": "alpha.test"})
    assert out == [], out


def test_a_zero_confidence_edge_opens_nothing() -> None:
    out = _compose([_edge("e1", "asset-a", "hyp1"),
                    _edge("e2", "hyp1", "hyp2", confidence=0.0)],
                   [_validation("e1"), _validation("e2")],
                   {"hyp1": "one", "hyp2": "two"},
                   {"asset-a": "alpha.test"})
    assert out == [], out


def test_a_path_never_revisits_a_node() -> None:
    out = _compose([_edge("e1", "asset-a", "hyp1"),
                    _edge("e2", "hyp1", "hyp2"),
                    _edge("e3", "hyp2", "hyp1")],
                   [_validation("e%d" % n) for n in (1, 2, 3)],
                   {"hyp1": "one", "hyp2": "two"},
                   {"asset-a": "alpha.test"})
    for chain in out:
        nodes = [t["source"] for t in chain["transitions"]]
        nodes += [t["target"] for t in chain["transitions"]]
        # Each transition's own source must not reappear as a later target,
        # and the hop count is the number of edges -- not the node count.
        assert len(chain["transitions"]) == 2, chain
        assert len(set(nodes)) == len(nodes) - 1, nodes


# -- 4. identity and impact trace to the graph ------------------------------- #

def test_distinct_paths_are_distinct_chains() -> None:
    """A title-only id collapsed 53 real three-hop paths into one record."""
    out = _compose([_edge("e1", "asset-a", "hyp1"),
                    _edge("e2", "hyp1", "hyp2"),
                    _edge("e3", "hyp2", "hyp3"),
                    _edge("e4", "asset-a", "hyp2")],
                   [_validation("e%d" % n) for n in (1, 2, 3, 4)],
                   {"hyp1": "one", "hyp2": "two", "hyp3": "three"},
                   {"asset-a": "alpha.test"})
    ids = [c["chain_id"] for c in out]
    assert len(ids) == len(set(ids)), ids
    assert out


def test_the_impact_is_the_establishing_contracts_property() -> None:
    out = _compose([_edge("e1", "asset-a", "hyp1"),
                    _edge("e2", "hyp1", "hyp2")],
                   [_validation("e1"), _validation("e2")],
                   {"hyp1": "one", "hyp2": "two"},
                   {"asset-a": "alpha.test"},
                   capabilities={"hyp2":
                                 "controlled_principal_object_observation"})
    assert out[0]["impact"].startswith("object_identifier"), out[0]["impact"]
    assert "controlled_principal_object_observation" in out[0]["impact"]
    assert out[0]["establishes"] == ["object_identifier"], out[0]


def test_an_unregistered_capability_says_so() -> None:
    out = _compose([_edge("e1", "asset-a", "hyp1"),
                    _edge("e2", "hyp1", "hyp2")],
                   [_validation("e1"), _validation("e2")],
                   {"hyp1": "one", "hyp2": "two"},
                   {"asset-a": "alpha.test"},
                   capabilities={"hyp2": "not_a_registered_capability"})
    assert "not registered" in out[0]["impact"], out[0]["impact"]


# -- 5. bounded work -------------------------------------------------------- #

def test_the_composition_is_bounded_in_time_on_a_dense_graph() -> None:
    """The live campaign's 29,128-edge graph composes in ~0.2s.

    The unbounded version rebuilt an edge index per path and took over an
    hour, which would have hung a live campaign's pass.
    """
    edges: List[Dict[str, Any]] = []
    validations: List[Dict[str, Any]] = []
    for left in range(40):
        edges.append(_edge("a%d" % left, "asset-%d" % left,
                           "hyp-%d-0" % left, confidence=0.5))
        validations.append(_validation("a%d" % left))
        for right in range(1, 6):
            edges.append(_edge("b%d-%d" % (left, right),
                               "hyp-%d-%d" % (left, right - 1),
                               "hyp-%d-%d" % (left, right), confidence=0.4))
            validations.append(_validation("b%d-%d" % (left, right)))
    semantic = {"hyp-%d-%d" % (l, r): "sem-%d-%d" % (l, r)
                for l in range(40) for r in range(6)}
    assets = {"asset-%d" % l: "a%d.test" % l for l in range(40)}
    start = time.monotonic()
    out = _compose(edges, validations, semantic, assets, limit=64)
    elapsed = time.monotonic() - start
    assert len(out) <= 64, len(out)
    assert elapsed < 10.0, "composition took %.1fs on a dense graph" % elapsed


def test_the_limit_is_respected() -> None:
    edges = []
    validations = []
    for index in range(20):
        edges.append(_edge("e%d-a" % index, "asset-%d" % index,
                           "hyp-%d-a" % index))
        edges.append(_edge("e%d-b" % index, "hyp-%d-a" % index,
                           "hyp-%d-b" % index))
        validations += [_validation("e%d-a" % index),
                        _validation("e%d-b" % index)]
    semantic = {"hyp-%d-a" % i: "sa%d" % i for i in range(20)}
    semantic.update({"hyp-%d-b" % i: "sb%d" % i for i in range(20)})
    assets = {"asset-%d" % i: "a%d.test" % i for i in range(20)}
    assert len(_compose(edges, validations, semantic, assets, limit=5)) == 5


def test_hypothetical_paths_cannot_displace_demonstrated_evidence() -> None:
    """Supported work gets a budget and result partition of its own.

    Seventy earlier two-hop hypotheses exceed the exploration budget when the
    result limit is two.  The low-confidence but EXECUTED principal pair comes
    last; confidence-only exploration and ranking both used to lose it.
    """
    edges = []
    validations = []
    semantic = {}
    assets = {}
    for index in range(70):
        first = "hyp-%d-a" % index
        second = "hyp-%d-b" % index
        asset = "asset-%d" % index
        edges += [_edge("h%d-a" % index, asset, first, confidence=0.9),
                  _edge("h%d-b" % index, first, second, confidence=0.9)]
        validations += [_validation("h%d-a" % index),
                        _validation("h%d-b" % index)]
        semantic.update({first: "sa%d" % index, second: "sb%d" % index})
        assets[asset] = "a%d.test" % index
    edges.append(_edge("live-principal-pair", "obs-a", "obs-b",
                       relationship="principal_differential", confidence=0.05))
    validations.append(_validation("live-principal-pair", status="supported"))
    semantic.update({"obs-a": "authorization_context",
                     "obs-b": "authorization_context"})
    assets.update({"obs-a": "account.test", "obs-b": "account.test"})

    out = _compose(edges, validations, semantic, assets,
                   demonstrated={"obs-a", "obs-b"}, limit=2)
    assert len(out) == 2, out
    demonstrated = [c for c in out if c["status"] == "demonstrated"]
    assert len(demonstrated) == 1, out
    assert demonstrated[0]["transitions"][0]["evidence_refs"] == [
        "obs-a", "obs-b"], demonstrated[0]
    assert sum(c["status"] == "hypothesis" for c in out) == 1, out


# -- 6. the caller's pass never breaks -------------------------------------- #

def test_an_empty_graph_composes_nothing() -> None:
    assert _compose([], [], {}, {}) == []


def test_a_malformed_edge_is_skipped_not_fatal() -> None:
    out = _compose([_edge("", "", ""), _edge("e1", "asset-a", "hyp1"),
                    _edge("e2", "hyp1", "hyp2")],
                   [_validation("e1"), _validation("e2")],
                   {"hyp1": "one", "hyp2": "two"},
                   {"asset-a": "alpha.test"})
    assert len(out) == 1, out


def test_a_hypothesis_with_no_semantic_is_named_not_blank() -> None:
    out = _compose([_edge("e1", "asset-a", "hyp1"),
                    _edge("e2", "hyp1", "hyp2")],
                   [_validation("e1"), _validation("e2")],
                   {}, {"asset-a": "alpha.test"})
    assert out
    assert "->" in out[0]["title"], out[0]["title"]
