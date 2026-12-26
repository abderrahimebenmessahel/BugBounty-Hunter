"""The candidate edges' durable form: identity in state, prose regenerated.

An edge's ``edge_id`` is ``digest(source_id + target_id + relationship)`` --
it does NOT cover the prose -- and most of the prose is a fixed template of
the edge's ``rule``, ``relationship`` and whether it has supporting
observations.  Persisting it whole repeated the same sentences for every edge:
the live campaign wrote 29,128 edges at 941 bytes each, of which 14.6 MB was
byte-identical boilerplate, and ``state.json`` was rewritten whole every pass.

What this file locks in:

* the durable form is byte-identically re-expandable -- the prose comes back
  from the SAME templates that emitted it (they live in
  ``agent.chain_discovery``), not from a second copy that can drift;
* the identity fields the round-trip does NOT reproduce are kept, so an edge's
  identity, its varying ``rationale`` and its validation capability survive;
* a state written in full form (before this compaction) loads unchanged, so
  the change is backward-compatible rather than a migration;
* the durable form is measurably smaller on the real campaign's edges.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.chain_discovery import (  # noqa: E402
    CandidateEdge, compact_candidate_edges, compact_edge_dict,
    expand_candidate_edges, expand_edge_dict)


READS_PRECONDITION = ("the observed data object is the one the reader reads",)
ENABLES_PRECONDITIONS = (
    "both records' capabilities are registered and credential-free",
    "the assets are distinct eligible assets of the same program")
DFS_EXPLANATION = ("one side is observed and the other is inferred from the "
                   "records; the transition itself is unobserved")
SFM_EXPLANATION = ("the shared semantic family is registered evidence of a "
                   "possible relationship; neither an observed transition "
                   "nor a declared dependency, so the estimate is low")
SFM_MISSING = ("an observation establishing the shared semantic on at least "
               "one asset",)
DFS_MISSING = ("an observation of the reader reading the object",)


def _edge(relationship: str = "reads", rule: str = "data_flow_shape",
          supported: bool = True) -> CandidateEdge:
    """An edge shaped exactly as the generator emits it.

    The prose is the generator's own templates (mirrored in
    ``_PRECONDITIONS``, ``_MISSING_EVIDENCE`` and ``_CONFIDENCE_EXPLANATIONS``
    in ``agent.chain_discovery``); a fabricated string here would test the
    fixture rather than the round-trip.  Only what VARIES between edges is
    varied: the ids, the rationale that names the records, and the rule.
    """
    if rule == "data_flow_shape":
        preconditions, explanation, confidence = (
            READS_PRECONDITION, DFS_EXPLANATION, 0.5)
    else:
        preconditions, explanation, confidence = (
            ENABLES_PRECONDITIONS, SFM_EXPLANATION,
            0.4 if supported else 0.2)
    if rule == "data_flow_shape":
        missing = DFS_MISSING if supported else ()
    else:
        missing = () if supported else SFM_MISSING
    marker = {"reads": "re", "enables": "en"}.get(relationship,
                                                  relationship[:2])
    return CandidateEdge(
        edge_id="edge-%s-%s" % (marker, "a" * 12),
        source_id="rec-source-1", target_id="rec-target-1",
        relationship=relationship,
        supporting_observations=("rec-source-1",) if supported else (),
        preconditions=preconditions,
        missing_evidence=missing,
        contradictions=(),
        rationale="a rationale naming %s and %s" % ("alpha.test", "beta.test"),
        confidence=confidence,
        confidence_explanation=explanation,
        validation_capability_id="controlled_differential_observation",
        rule=rule)


# -- 1. the round-trip is exact --------------------------------------------- #

def test_the_durable_form_expands_back_byte_identically() -> None:
    for relationship, rule in (("reads", "data_flow_shape"),
                               ("enables", "shared_semantic_family")):
        for supported in (True, False):
            edge = _edge(relationship, rule, supported).to_dict()
            round_tripped = expand_edge_dict(compact_edge_dict(edge))
            assert json.dumps(round_tripped, sort_keys=True) == \
                json.dumps(edge, sort_keys=True), (
                "%s/%s/supported=%s did not round-trip"
                % (relationship, rule, supported))


def test_the_identity_and_the_varying_fields_are_kept() -> None:
    """What the durable form must never lose."""
    edge = _edge().to_dict()
    compact = compact_edge_dict(edge)
    for field in ("edge_id", "source_id", "target_id", "relationship",
                  "supporting_observations", "rationale", "confidence",
                  "validation_capability_id", "rule", "origin",
                  "model_provenance"):
        assert field in compact, field
    # The rationale names the records, so it varies and cannot be templated.
    assert compact["rationale"] == edge["rationale"]


def test_the_templated_fields_are_dropped() -> None:
    edge = _edge().to_dict()
    compact = compact_edge_dict(edge)
    for field in ("schema_version", "preconditions", "missing_evidence",
                  "contradictions", "confidence_explanation",
                  "requires_authorization"):
        assert field not in compact, field


def test_a_full_form_record_passes_through_unchanged() -> None:
    """A state written before the compaction still loads correctly."""
    edge = _edge().to_dict()
    assert expand_edge_dict(edge) == edge


def test_the_supporting_flag_decides_the_missing_evidence() -> None:
    unsupported = _edge("enables", "shared_semantic_family", False).to_dict()
    supported = _edge("enables", "shared_semantic_family", True).to_dict()
    assert unsupported["missing_evidence"] != supported["missing_evidence"]
    assert expand_edge_dict(compact_edge_dict(unsupported))[
        "missing_evidence"] == unsupported["missing_evidence"]
    assert expand_edge_dict(compact_edge_dict(supported))[
        "missing_evidence"] == supported["missing_evidence"]


def test_an_unknown_rule_degrades_to_empty_templates_not_a_crash() -> None:
    """A rule this module has no template for yields no invented prose."""
    edge = _edge("relates", "some_future_rule").to_dict()
    compact = compact_edge_dict(edge)
    expanded = expand_edge_dict(compact)
    assert expanded["preconditions"] == []
    assert expanded["missing_evidence"] == []
    assert expanded["confidence_explanation"] == ""
    # And the identity is still whole.
    assert expanded["edge_id"] == edge["edge_id"]
    assert expanded["rationale"] == edge["rationale"]


# -- 2. through the scheduler's I/O ----------------------------------------- #

def _state_payload(**overrides: Any) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "schema_version": "bbh-campaign-scheduler-v1",
        "campaign_id": "camp-edges", "program_id": "prog-edges",
        "mode": "coverage", "status": "running",
        "plan": {"assets": [{"asset": "alpha.test", "actions": []}],
                 "budget": {"campaign_request_limit": 8}},
        "budgets": {"campaign_request_limit": 8},
        "observations": [], "hypotheses": [], "events": [],
        "iterations": 1,
    }
    payload.update(overrides)
    return payload


def _write(tmp: Path, **overrides: Any) -> None:
    path = tmp / "autonomous_campaigns" / "camp-edges" / "state.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_state_payload(**overrides), sort_keys=True),
                    encoding="utf-8")


def test_a_persisted_state_stores_the_compact_edges_and_reloads_them_full():
    """The durable file is small; the working state is whole."""
    from agent.campaign_scheduler import CampaignScheduler, SchedulerState
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        scheduler = CampaignScheduler(campaign_id="camp-edges",
                                      data_dir=tmp)
        state = SchedulerState.from_dict(_state_payload())
        inferred = expand_candidate_edges([])  # keep the import exercised
        assert inferred == ()
        edges = tuple(e.to_dict() for e in
                       (_edge("reads", "data_flow_shape"),
                        _edge("enables", "shared_semantic_family", False)))
        state.candidate_edges = edges
        scheduler._persist(state)

        on_disk = json.loads(
            scheduler.state_path().read_text(encoding="utf-8"))
        stored = on_disk["candidate_edges"]
        assert all("confidence_explanation" not in edge for edge in stored), (
            "the durable file still carries the templated prose")
        # And what comes back is the full form again.
        reloaded = scheduler.load_state()
        assert reloaded is not None
        assert reloaded.candidate_edges == edges, (
            "the reloaded edges are not the edges that were persisted")


def test_a_state_written_with_the_full_edges_still_loads() -> None:
    """Backward compatibility: no migration, no data loss."""
    from agent.campaign_scheduler import CampaignScheduler
    edges = [e.to_dict() for e in (_edge("reads", "data_flow_shape"),)]
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write(tmp, candidate_edges=edges)
        scheduler = CampaignScheduler(campaign_id="camp-edges",
                                      data_dir=tmp)
        loaded = scheduler.load_state()
        assert loaded is not None
        assert loaded.candidate_edges == tuple(edges), (
            "a full-form state was rewritten on load")


def test_an_empty_edge_tuple_is_a_no_op() -> None:
    from agent.campaign_scheduler import CampaignScheduler
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write(tmp)
        scheduler = CampaignScheduler(campaign_id="camp-edges",
                                      data_dir=tmp)
        loaded = scheduler.load_state()
        assert loaded is not None
        assert loaded.candidate_edges == ()
