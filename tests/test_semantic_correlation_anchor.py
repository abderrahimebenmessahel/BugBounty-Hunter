"""Spec section 11: correlation must never correlate merely because node_type matches.

THE DEFECT THIS MODULE LOCKS OUT.  ``correlate_semantic`` selects one node per
required ``node_type``.  The original selection took the identity-sorted first
match, so a ``duplicate_parameter_semantics`` about the ``session`` parameter
was paired with whichever ``parameter`` node sorted first -- ``admin`` in the
demonstrated case.  The correlation then asserted a parameter-pollution
relationship between a semantic about one parameter and a completely different
one.  Node-type matching is not subject matching.

THE FIX.  A trusted semantic now carries ``semantic_anchor``, the identity of
the node it concerns, read back from the producer-computed
``DuplicateParameterSemantics:<param-anchor>`` candidate binding.  Selection
resolves an anchored slot to the node it names; a combination no anchor set can
satisfy yields no correlation at all.  The mandated regression is the literal
one from the spec: ``parameter=session`` must not correlate with
``parameter=page``.

THE ISOLATION.  Every observation is a synthetic, in-process fixture.  No
network request is made, no evidence is admitted, no authority is created.
"""
from __future__ import annotations

import copy

import pytest

from agent.attack_surface_intelligence import (
    SemanticObservation, SemanticStatus, build_semantic_graph,
)
from agent.research_intelligence_core import correlate_semantic
from agent.semantic_evidence_binding import _bind_trusted_artifacts
from agent.trusted_capability_semantics import (
    SemanticType, TrustedSemanticArtifact, TrustedSemanticSource,
)

PROGRAM = "800"
SCOPE = "scope1234"
SNAPSHOT = "snap1234"


def _structural(node_type: str, identity: str, ref: str) -> SemanticObservation:
    return SemanticObservation(
        program_id=PROGRAM, scope_fingerprint=SCOPE, snapshot_id=SNAPSHOT,
        node_type=node_type, identity=identity,
        semantic_status=SemanticStatus.STRUCTURAL_FACT,
        evidence_class="retained_observed_link",
        derivation_rule="structural", derivation_rule_version="v1",
        source_reference_id=ref, source_result_digest="digest-" + ref,
        evidence_origin="retained_observed_link",
    )


def _trusted(identity: str, ref: str, anchor: str) -> SemanticObservation:
    return SemanticObservation(
        program_id=PROGRAM, scope_fingerprint=SCOPE, snapshot_id=SNAPSHOT,
        node_type="duplicate_parameter_semantics", identity=identity,
        semantic_status=SemanticStatus.TRUSTED_SEMANTIC,
        evidence_class="trusted_semantic_artifact",
        derivation_rule="admitted_trusted_semantic_artifact",
        derivation_rule_version="v1",
        source_reference_id=ref, source_result_digest="digest-" + ref,
        evidence_origin="recorded_evidence", semantic_anchor=anchor,
    )


def _correlate(observations):
    graph = build_semantic_graph(PROGRAM, SCOPE, SNAPSHOT, tuple(observations),
                                 gaps=(), source_summary_id="summary-1")
    return correlate_semantic(graph)


def _duplicate_correlation(observations):
    correlations = [c for c in _correlate(observations)
                    if c.pattern == "duplicate_parameter"]
    return correlations


# ---------------------------------------------------------------------------
# The mandated regression: session must never correlate with page.
# ---------------------------------------------------------------------------

def test_session_semantic_never_pairs_with_page_parameter():
    """The literal spec-section-11 case in both directions."""
    anchored_at_page = [
        _structural("parameter", "param-page", "r1"),
        _structural("parameter", "param-session", "r2"),
        _trusted("tsem-dup-page", "r3", anchor="param-page"),
        _structural("request_representation", "reqrep-1", "r4"),
    ]
    correlations = _duplicate_correlation(anchored_at_page)
    assert len(correlations) == 1
    assert "param-page" in correlations[0].node_identities
    assert "param-session" not in correlations[0].node_identities

    anchored_at_session = [
        _structural("parameter", "param-page", "r1"),
        _structural("parameter", "param-session", "r2"),
        _trusted("tsem-dup-session", "r3", anchor="param-session"),
        _structural("request_representation", "reqrep-1", "r4"),
    ]
    correlations = _duplicate_correlation(anchored_at_session)
    assert len(correlations) == 1
    assert "param-session" in correlations[0].node_identities
    assert "param-page" not in correlations[0].node_identities


def test_anchor_beats_identity_sort_order():
    """The defect case exactly: the subject sorts AFTER an unrelated parameter."""
    observations = [
        _structural("parameter", "param-admin", "r1"),
        _structural("parameter", "param-session", "r2"),
        _trusted("tsem-dup-session", "r3", anchor="param-session"),
        _structural("request_representation", "reqrep-1", "r4"),
    ]
    # Before the fix this paired tsem-dup-session with param-admin because
    # "param-admin" < "param-session".  The pair must now be param-session.
    correlations = _duplicate_correlation(observations)
    assert len(correlations) == 1
    nodes = correlations[0].node_identities
    assert "param-admin" not in nodes
    assert nodes == ("param-session", "tsem-dup-session", "reqrep-1")


def test_correlation_evidence_follows_the_anchored_parameter():
    """The anchored parameter's evidence reference is the one carried."""
    observations = [
        _structural("parameter", "param-admin", "ref-admin"),
        _structural("parameter", "param-session", "ref-session"),
        _trusted("tsem-dup-session", "ref-semantic", anchor="param-session"),
        _structural("request_representation", "reqrep-1", "ref-rep"),
    ]
    correlations = _duplicate_correlation(observations)
    assert "ref-session" in correlations[0].evidence_references
    assert "ref-admin" not in correlations[0].evidence_references


# ---------------------------------------------------------------------------
# Fail-closed behaviour: no subject, no correlation.
# ---------------------------------------------------------------------------

def test_orphan_anchor_produces_no_correlation():
    """An anchor naming a node absent from the surface cannot be attached."""
    observations = [
        _structural("parameter", "param-admin", "r1"),
        _trusted("tsem-dup-session", "r3", anchor="param-session"),
        _structural("request_representation", "reqrep-1", "r4"),
    ]
    assert _duplicate_correlation(observations) == []


def test_two_anchored_semantics_never_share_or_swap_subjects():
    """Each anchored semantic resolves only to its own subject."""
    observations = [
        _structural("parameter", "param-admin", "r1"),
        _structural("parameter", "param-session", "r2"),
        _trusted("tsem-dup-admin", "r3", anchor="param-admin"),
        _trusted("tsem-dup-session", "r4", anchor="param-session"),
        _structural("request_representation", "reqrep-1", "r5"),
    ]
    correlations = _duplicate_correlation(observations)
    # Exactly one duplicate_parameter correlation per pattern; whichever
    # anchored semantic it selects, it is paired with its own subject.
    assert len(correlations) == 1
    nodes = correlations[0].node_identities
    semantic = next(n for n in nodes if n.startswith("tsem-"))
    parameter = next(n for n in nodes if n.startswith("param-"))
    assert parameter == semantic.replace("tsem-dup-", "param-")


# ---------------------------------------------------------------------------
# Backward compatibility: unanchored surfaces behave exactly as before.
# ---------------------------------------------------------------------------

def test_unanchored_surface_keeps_identity_sorted_selection():
    """No anchor on the surface means the pre-fix selection order is preserved."""
    observations = [
        _structural("parameter", "param-page", "r1"),
        _structural("parameter", "param-session", "r2"),
        _trusted("tsem-dup-unanchored", "r3", anchor=""),
        _structural("request_representation", "reqrep-1", "r4"),
    ]
    correlations = _duplicate_correlation(observations)
    assert len(correlations) == 1
    # Identity-sorted first parameter, unchanged from the pre-fix behaviour.
    assert correlations[0].node_identities == (
        "param-page", "tsem-dup-unanchored", "reqrep-1")


def test_correlation_identifiers_are_deterministic_and_repeatable():
    observations = [
        _structural("parameter", "param-page", "r1"),
        _trusted("tsem-dup-page", "r2", anchor="param-page"),
        _structural("request_representation", "reqrep-1", "r3"),
    ]
    first = _duplicate_correlation(observations)
    second = _duplicate_correlation(observations)
    assert [c.correlation_id for c in first] == [c.correlation_id for c in second]


def test_anchor_change_changes_correlation_identity():
    """The same surface apart from the anchor is a different correlation."""
    base = [
        _structural("parameter", "param-page", "r1"),
        _structural("parameter", "param-session", "r2"),
        _structural("request_representation", "reqrep-1", "r4"),
    ]
    at_page = _duplicate_correlation(
        base + [_trusted("tsem-dup", "r3", anchor="param-page")])
    at_session = _duplicate_correlation(
        base + [_trusted("tsem-dup", "r3", anchor="param-session")])
    assert at_page[0].correlation_id != at_session[0].correlation_id


# ---------------------------------------------------------------------------
# The anchor field's own invariants.
# ---------------------------------------------------------------------------

def test_self_anchor_is_refused():
    with pytest.raises(ValueError, match="must not name the node itself"):
        _trusted("tsem-dup-page", "r1", anchor="tsem-dup-page")


def test_structural_fact_cannot_carry_an_anchor():
    with pytest.raises(ValueError, match="carries no semantic anchor"):
        SemanticObservation(
            program_id=PROGRAM, scope_fingerprint=SCOPE, snapshot_id=SNAPSHOT,
            node_type="parameter", identity="param-page",
            semantic_status=SemanticStatus.STRUCTURAL_FACT,
            evidence_class="retained_observed_link",
            derivation_rule="structural", derivation_rule_version="v1",
            source_reference_id="r1", source_result_digest="d1",
            evidence_origin="retained_observed_link",
            semantic_anchor="param-session",
        )


def test_anchor_round_trips_through_serialization():
    node = _trusted("tsem-dup-page", "r1", anchor="param-page")
    serialized = node.to_dict()
    assert serialized["semantic_anchor"] == "param-page"
    restored = SemanticObservation(
        program_id=serialized["program_id"],
        scope_fingerprint=serialized["scope_fingerprint"],
        snapshot_id=serialized["snapshot_id"],
        node_type=serialized["node_type"],
        identity=serialized["identity"],
        semantic_status=SemanticStatus(serialized["semantic_status"]),
        evidence_class=serialized["evidence_class"],
        derivation_rule=serialized["derivation_rule"],
        derivation_rule_version=serialized["derivation_rule_version"],
        source_reference_id=serialized["source_reference_id"],
        source_result_digest=serialized["source_result_digest"],
        evidence_origin=serialized["evidence_origin"],
        semantic_anchor=serialized["semantic_anchor"],
    )
    assert restored == node


def test_surface_id_is_stable_across_anchor_addition():
    """The surface identity derives from node identities, not anchors.

    A surface persisted before the anchor field exists keeps its surface id on
    reload, so the historical campaign remains byte-comparable.
    """
    without = build_semantic_graph(PROGRAM, SCOPE, SNAPSHOT,
                                   (_structural("parameter", "param-page", "r1"),),
                                   gaps=(), source_summary_id="summary-1")
    serialized = copy.deepcopy(without.to_dict())
    # Simulate a pre-anchor persisted file: the key is simply absent.
    for observation in serialized["observations"]:
        del observation["semantic_anchor"]
    restored = build_semantic_graph(
        program_id=serialized["program_id"],
        scope_fingerprint=serialized["scope_fingerprint"],
        snapshot_id=serialized["snapshot_id"],
        observations=tuple(
            SemanticObservation(
                program_id=item["program_id"],
                scope_fingerprint=item["scope_fingerprint"],
                snapshot_id=item["snapshot_id"],
                node_type=item["node_type"], identity=item["identity"],
                semantic_status=SemanticStatus(item["semantic_status"]),
                evidence_class=item["evidence_class"],
                derivation_rule=item["derivation_rule"],
                derivation_rule_version=item["derivation_rule_version"],
                source_reference_id=item["source_reference_id"],
                source_result_digest=item["source_result_digest"],
                evidence_origin=item["evidence_origin"],
                semantic_anchor=item.get("semantic_anchor", ""),
            ) for item in serialized["observations"]),
        gaps=(), source_summary_id=serialized["source_summary_id"])
    assert restored.surface_id == without.surface_id


# ---------------------------------------------------------------------------
# The binding layer reads the anchor back from the producer's binding.
# ---------------------------------------------------------------------------

def test_binding_projects_anchor_from_producer_candidate_binding():
    """The anchor is read, never re-derived, from the artifact's binding."""
    artifact = TrustedSemanticArtifact(
        artifact_id="tart-1", program_id=PROGRAM,
        candidate_binding="DuplicateParameterSemantics:param-page",
        capability="PARAMETER_POLLUTION",
        semantic_type=SemanticType.DUPLICATE_PARAMETER_SEMANTICS,
        source_evidence_ids=("ev-1",),
        provenance_reference="prov-1",
        source=TrustedSemanticSource.TRUSTED_TEST_FIXTURE,
    )
    projected = _bind_trusted_artifacts(
        {"program_id": PROGRAM, "scope_fingerprint": SCOPE,
         "snapshot_id": SNAPSHOT}, (artifact,))
    assert len(projected) == 1
    assert projected[0].semantic_anchor == "param-page"


def test_binding_leaves_anchor_empty_for_other_semantic_types():
    artifact = TrustedSemanticArtifact(
        artifact_id="tart-2", program_id=PROGRAM,
        candidate_binding="HighValueCandidate:other",
        capability="IDOR_BOLA",
        semantic_type=SemanticType.PRINCIPAL_PAIR,
        source_evidence_ids=("ev-2",),
        provenance_reference="prov-2",
        source=TrustedSemanticSource.TRUSTED_TEST_FIXTURE,
    )
    projected = _bind_trusted_artifacts(
        {"program_id": PROGRAM, "scope_fingerprint": SCOPE,
         "snapshot_id": SNAPSHOT}, (artifact,))
    assert projected[0].semantic_anchor == ""
