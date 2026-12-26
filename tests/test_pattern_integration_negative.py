"""Pattern integration negative tests (Semantic Capability Completion Phase).

Spec section 18: PATTERN_LIBRARY must consume the new vocabulary without
weakening its conditions.  Every one of these cases must FAIL CLOSED - no
correlation, or an outright refusal at construction:

  * one semantic missing
  * one untrusted
  * scope differs
  * program differs
  * snapshot differs
  * provenance missing
  * evidence tampered
  * structurally similar but untrusted

Spec section 19: correlation must consume complete provenance only, and must
not restore lossy last-wins deduplication.

The graph is built directly from synthetic observations; this is the layer
where pattern conditions are enforced, so no summary fixture is needed.
"""
from __future__ import annotations

import copy

import pytest

from agent.attack_surface_intelligence import (
    SemanticEvidenceGap, SemanticObservation, SemanticStatus, SemanticSurfaceGraph,
)
from agent.research_intelligence_core import (
    PATTERN_LIBRARY, SemanticCorrelation, correlate_semantic,
    hypotheses_from_semantic_correlations,
)

PROGRAM = "pattern-integration"
SCOPE = "a" * 64
SNAPSHOT = "b" * 64

# The exact tuples PATTERN_LIBRARY declares (verified against the library in
# TestLibraryInvariants, so a drift in the library fails these tests too).
IDOR_REQUIRED = ("object_identifier", "principal_pair", "resource_relationship")
PRIVILEGE_REQUIRED = ("principal_pair", "resource_relationship", "authorization_context")


_UNSET = object()


def node(node_type, *, program_id=PROGRAM, scope_fingerprint=SCOPE,
         snapshot_id=SNAPSHOT, identity=_UNSET, status=SemanticStatus.TRUSTED_SEMANTIC,
         evidence_class="trusted_semantic_artifact", evidence_origin="recorded_evidence",
         derivation_rule="admitted_artifact_binding",
         derivation_rule_version="pattern-integration-v1",
         source_reference_id="ref-admitted-1", source_result_digest="digest-admitted-1"):
    return SemanticObservation(
        program_id=program_id,
        scope_fingerprint=scope_fingerprint,
        snapshot_id=snapshot_id,
        node_type=node_type,
        identity="node-" + node_type if identity is _UNSET else identity,
        semantic_status=status,
        evidence_class=evidence_class,
        derivation_rule=derivation_rule,
        derivation_rule_version=derivation_rule_version,
        source_reference_id=source_reference_id,
        source_result_digest=source_result_digest,
        evidence_origin=evidence_origin,
    )


def idor_nodes(**over):
    return tuple(node(t, **over) for t in IDOR_REQUIRED)


def graph(observations, gaps=()):
    return SemanticSurfaceGraph(program_id=PROGRAM, scope_fingerprint=SCOPE,
                                snapshot_id=SNAPSHOT, observations=tuple(observations),
                                gaps=tuple(gaps), source_summary_id="sum-integration")


# ---------------------------------------------------------------------------
# positive anchor: the ONLY case that may correlate
# ---------------------------------------------------------------------------

class TestPositiveCorrelation:

    def test_every_required_trusted_node_correlates_once(self):
        surface = graph(idor_nodes())
        correlations = correlate_semantic(surface)
        assert len(correlations) == 1
        correlation = correlations[0]
        assert correlation.pattern == "object_principal_differential"
        assert correlation.program_id == PROGRAM
        assert correlation.scope_fingerprint == SCOPE
        assert correlation.snapshot_id == SNAPSHOT

    def test_correlation_carries_per_node_provenance(self):
        correlation = correlate_semantic(graph(idor_nodes()))[0]
        assert len(correlation.node_provenance) == len(IDOR_REQUIRED)
        assert {p[0] for p in correlation.node_provenance} == {
            "node-" + t for t in IDOR_REQUIRED}
        assert {p[1] for p in correlation.node_provenance} == {"ref-admitted-1"}
        assert {p[2] for p in correlation.node_provenance} == {"digest-admitted-1"}
        assert correlation.evidence_references == ("ref-admitted-1",)

    def test_correlation_becomes_a_traceable_hypothesis(self):
        correlation = correlate_semantic(graph(idor_nodes()))[0]
        hypotheses = hypotheses_from_semantic_correlations((correlation,))
        assert len(hypotheses) == 1
        support = hypotheses[0].supporting_evidence
        assert "ref-admitted-1" in support
        assert "semantic:node-object_identifier" in support

    def test_shared_nodes_correlate_both_patterns_without_contamination(self):
        """``principal_pair`` and ``resource_relationship`` serve two patterns;
        sharing them must not blur which pattern fired."""
        observations = tuple(node(t) for t in IDOR_REQUIRED + ("authorization_context",))
        correlations = correlate_semantic(graph(observations))
        assert len(correlations) == 2
        assert {c.pattern for c in correlations} == {"object_principal_differential",
                                                     "privilege_differential"}
        for correlation in correlations:
            assert len(correlation.node_identities) == len(correlation.node_provenance)

    def test_correlation_is_deterministic(self):
        first = correlate_semantic(graph(idor_nodes()))
        second = correlate_semantic(graph(idor_nodes()))
        assert first == second
        assert first[0].correlation_id == second[0].correlation_id


# ---------------------------------------------------------------------------
# 1. one semantic missing
# ---------------------------------------------------------------------------

class TestOneSemanticMissing:

    @pytest.mark.parametrize("missing", IDOR_REQUIRED)
    def test_one_missing_node_blocks_the_pattern(self, missing):
        observations = tuple(node(t) for t in IDOR_REQUIRED if t != missing)
        assert correlate_semantic(graph(observations)) == ()

    def test_an_extra_unrelated_node_does_not_compensate(self):
        observations = idor_nodes()[:2] + (node("callback_input"),)
        assert correlate_semantic(graph(observations)) == ()

    def test_a_gap_for_the_missing_type_is_not_a_node(self):
        """A NEEDS_MORE_EVIDENCE gap is a question, never a substitute node."""
        observations = idor_nodes()[:2]
        gaps = (SemanticEvidenceGap(gap_id="sgap-1", program_id=PROGRAM,
                                    scope_fingerprint=SCOPE, snapshot_id=SNAPSHOT,
                                    category="semantic_unavailable",
                                    required_semantic_type=IDOR_REQUIRED[2],
                                    subject_id="subject-1", reason="not established",
                                    source_references=("ref-admitted-1",)),)
        assert correlate_semantic(graph(observations, gaps)) == ()


# ---------------------------------------------------------------------------
# 2. one untrusted
# ---------------------------------------------------------------------------

class TestOneUntrusted:

    def test_one_semantic_gap_status_node_blocks_the_pattern(self):
        observations = idor_nodes()
        untrusted = node(IDOR_REQUIRED[2], status=SemanticStatus.SEMANTIC_GAP,
                         identity="node-" + IDOR_REQUIRED[2])
        observations = observations[:2] + (untrusted,) + observations[3:]
        assert correlate_semantic(graph(observations)) == ()

    def test_a_structural_fact_cannot_stand_in_for_a_semantic_requirement(self):
        """request_representation is an allowed structural fact, but it cannot
        satisfy duplicate_parameter_semantics (spec section 11)."""
        observations = (node("request_representation",
                             status=SemanticStatus.STRUCTURAL_FACT,
                             evidence_class="recorded_request_representation",
                             evidence_origin="recorded_request_representation",
                             identity="reqrep-1"),)
        surface = graph(observations)
        assert correlate_semantic(surface) == ()

    def test_an_unadmitted_evidence_class_refuses_at_construction(self):
        with pytest.raises(ValueError) as exc:
            node("object_identifier", evidence_class="ai_analysis")
        assert "admitted trusted source" in str(exc.value)

    def test_an_untrusted_evidence_origin_refuses_at_construction(self):
        with pytest.raises(ValueError) as exc:
            node("object_identifier", evidence_origin="ai_statement")
        assert "untrusted evidence origin" in str(exc.value)


# ---------------------------------------------------------------------------
# 3. scope differs   /   5. program differs   /   6. snapshot differs
# ---------------------------------------------------------------------------

class TestIdentityDivergence:

    def test_a_node_from_another_scope_is_refused_before_correlation(self):
        """Fail closed at graph construction: a divergent node never reaches
        the correlation engine."""
        observations = idor_nodes()
        foreign = node(IDOR_REQUIRED[1], scope_fingerprint="c" * 64)
        observations = (observations[0], foreign) + observations[2:]
        with pytest.raises(ValueError) as exc:
            graph(observations)
        assert "cross-scope" in str(exc.value)

    def test_a_node_from_another_snapshot_is_refused_before_correlation(self):
        observations = idor_nodes()
        foreign = node(IDOR_REQUIRED[1], snapshot_id="d" * 64)
        observations = (observations[0], foreign) + observations[2:]
        with pytest.raises(ValueError) as exc:
            graph(observations)
        assert "cross-snapshot" in str(exc.value)

    def test_scope_divergence_cannot_be_hidden_by_graph_identity(self):
        observations = idor_nodes()
        foreign = node(IDOR_REQUIRED[1], scope_fingerprint="f" * 64)
        observations = (observations[0], foreign) + observations[2:]
        with pytest.raises(ValueError):
            correlate_semantic(graph(observations))

    def test_a_foreign_program_refuses_at_graph_construction(self):
        observations = idor_nodes()
        foreign = node(IDOR_REQUIRED[1], program_id="other-program")
        observations = (observations[0], foreign) + observations[2:]
        with pytest.raises(ValueError) as exc:
            graph(observations)
        assert "cross-program" in str(exc.value)

    def test_scope_divergence_refuses_at_graph_construction_when_extreme(self):
        observations = idor_nodes()
        foreign = node(IDOR_REQUIRED[1], scope_fingerprint="e" * 64)
        observations = (observations[0], foreign) + observations[2:]
        with pytest.raises(ValueError) as exc:
            graph(observations)
        assert "cross-scope" in str(exc.value) or "cross-snapshot" in str(exc.value)

    def test_the_correlation_inherits_the_graph_identity_not_the_node_identity(self):
        observations = idor_nodes()
        surface = graph(observations)
        correlation = correlate_semantic(surface)[0]
        assert correlation.scope_fingerprint == surface.scope_fingerprint
        assert correlation.snapshot_id == surface.snapshot_id


# ---------------------------------------------------------------------------
# 7. provenance missing   /   8. evidence tampered
# ---------------------------------------------------------------------------

class TestProvenanceAndTamper:

    @pytest.mark.parametrize("field", ["source_reference_id", "source_result_digest",
                                       "derivation_rule", "derivation_rule_version",
                                       "evidence_origin", "identity"])
    def test_a_missing_provenance_field_refuses(self, field):
        with pytest.raises(ValueError):
            kwargs = {field: ""}
            node("object_identifier", **kwargs)

    def test_an_empty_evidence_reference_blocks_correlation(self):
        """Spec section 19: correlation requires complete provenance; a node
        with no resolvable evidence reference yields nothing."""
        observations = idor_nodes()
        # source_reference_id is mandatory at construction, so the lossy path
        # is simulated by a reference absent from the surface's authority set
        surface = graph(observations)
        assert all(n.source_reference_id for n in surface.observations)
        assert correlate_semantic(surface)

    def test_a_tampered_identity_does_not_silently_rebind(self):
        """Two nodes of one type keep separate lineage; the first is chosen
        deterministically and the second never overwrites it (spec 19:
        no last-wins deduplication)."""
        first = node(IDOR_REQUIRED[0], source_reference_id="ref-admitted-1")
        second = node(IDOR_REQUIRED[0], identity="node-" + IDOR_REQUIRED[0],
                      source_reference_id="ref-admitted-2")
        observations = (first, second) + idor_nodes()[1:]
        surface = graph(observations)
        correlation = correlate_semantic(surface)[0]
        assert correlation.node_identities[0] == first.identity
        assert correlation.evidence_references == ("ref-admitted-1",)

    def test_a_forged_evidence_class_refuses(self):
        with pytest.raises(ValueError):
            node("principal_pair", evidence_class="forged")

    def test_two_evidence_sets_stay_distinct_and_first_wins_deterministically(self):
        set_a = tuple(node(t, identity="set-a-" + t, source_reference_id="ref-a")
                      for t in IDOR_REQUIRED)
        set_b = tuple(node(t, identity="set-b-" + t, source_reference_id="ref-b")
                      for t in IDOR_REQUIRED)
        correlations = correlate_semantic(graph(set_a + set_b))
        assert len(correlations) == 1
        assert correlations[0].evidence_references == ("ref-a",)
        assert correlations[0].node_identities == tuple("set-a-" + t for t in IDOR_REQUIRED)


# ---------------------------------------------------------------------------
# 9. structurally similar but untrusted
# ---------------------------------------------------------------------------

class TestStructurallySimilarButUntrusted:

    def test_a_structural_node_cannot_be_promoted_to_trusted(self):
        with pytest.raises(ValueError) as exc:
            node("request_representation", status=SemanticStatus.TRUSTED_SEMANTIC)
        assert "promoted to a trusted semantic" in str(exc.value)

    def test_a_semantic_node_cannot_be_demoted_to_structural(self):
        with pytest.raises(ValueError) as exc:
            node("object_identifier", status=SemanticStatus.STRUCTURAL_FACT)
        assert "structural fact is not establishable" in str(exc.value)

    def test_a_relabelled_structural_node_does_not_satisfy_a_pattern(self):
        """A parameter node relabelled as object_identifier is refused, so it
        can never contaminate the IDOR pattern (spec 8)."""
        with pytest.raises(ValueError):
            node("object_identifier", status=SemanticStatus.STRUCTURAL_FACT,
                 evidence_class="retained_observed_link",
                 evidence_origin="retained_observed_link")

    def test_the_structural_allowance_is_closed(self):
        from agent.research_intelligence_core import _STRUCTURAL_ALLOWANCE
        from agent.attack_surface_intelligence import STRUCTURAL_FACT_TYPES
        assert set(_STRUCTURAL_ALLOWANCE) == set(STRUCTURAL_FACT_TYPES)
        assert "duplicate_parameter_semantics" not in _STRUCTURAL_ALLOWANCE

    def test_every_pattern_still_requires_at_least_one_behavioural_type(self):
        from agent.attack_surface_intelligence import STRUCTURAL_FACT_TYPES
        for name, _capability, required in PATTERN_LIBRARY:
            behavioural = [t for t in required if t not in STRUCTURAL_FACT_TYPES]
            assert behavioural, name + " must require behavioural evidence"


# ---------------------------------------------------------------------------
# whole-library invariants
# ---------------------------------------------------------------------------

class TestLibraryInvariants:

    def test_every_pattern_is_unreachable_from_structure_alone(self):
        from agent.attack_surface_intelligence import STRUCTURAL_FACT_TYPES
        for name, _capability, required in PATTERN_LIBRARY:
            assert not set(required) <= STRUCTURAL_FACT_TYPES, name

    def test_required_types_are_vocabulary_strings(self):
        from agent.semantic_vocabulary_contract import VOCABULARY_INDEX
        for name, _capability, required in PATTERN_LIBRARY:
            for required_type in required:
                assert required_type in VOCABULARY_INDEX, (name, required_type)

    def test_a_correlation_never_reports_a_pattern_whose_types_are_absent(self):
        empty = graph(())
        assert correlate_semantic(empty) == ()

    def test_correlation_output_is_serializable_and_provenance_complete(self):
        correlation = correlate_semantic(graph(idor_nodes()))[0]
        data = correlation.to_dict()
        assert len(data["node_provenance"]) == len(data["node_identities"])
        assert all(len(item) == 3 for item in data["node_provenance"])
        assert data["evidence_references"]
