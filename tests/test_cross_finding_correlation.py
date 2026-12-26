"""Workstream C: evidence-backed correlation between *distinct* findings.

The original correlator joins one candidate to its own evidence.  The
extension under test relates two different normalized findings -- and only
when the surface carries an evidenced relation between the components they
observed.

The rules pinned here:

* a shared hostname, string or component name is never a relation;
* every relationship names the evidence that supports it, and distinguishes
  an observed relation from an inferred one;
* a missing transition is an explicit gap, not a link;
* findings from different programs are refused;
* malformed input fails closed with a typed error;
* the result is deterministic and never upgrades a finding's epistemic class.

Every test is offline and builds its own synthetic surface.
"""

from __future__ import annotations

import pytest

from agent.attack_surface_intelligence import (
    AttackSurfaceGraph, SurfaceEdge, SurfaceObservation, build_graph,
)
from agent.evidence_correlation import (
    CrossFindingCorrelationError, CrossFindingCorrelationIntelligence,
    EvidenceCorrelationIntelligence, RELATIONSHIP_BASIS_INFERRED,
    RELATIONSHIP_BASIS_OBSERVED, correlate_findings,
)
from agent.finding_class_policy import FindingClass, classify_finding_class
from agent.finding_normalizer import normalize_finding
from agent.vulnerability_intelligence import (
    VulnerabilityCandidate, VulnerabilityCategory, VulnerabilityStatus,
)
from models.finding import Finding
from models.program import Program
from models.scope import Scope, ScopeAsset

PROGRAM = "cross-finding-program"
OTHER_PROGRAM = "other-program"


# ------------------------------------------------------------------ fixtures


def _correlated():
    from agent.evidence_correlation import CorrelatedFinding

    return CorrelatedFinding(
        finding_id="corr-1", program_id=PROGRAM,
        category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
        title="Correlated: disclosure", description="one observation",
        source_references=["EvidenceResult:res-1"],
        supporting_evidence=["marker-alpha"],
        correlation_rationale="one retained result", confidence=0.7)


def _candidate():
    return VulnerabilityCandidate(
        candidate_id="cand-1", program_id=PROGRAM,
        category=VulnerabilityCategory.POTENTIAL_XSS_INDICATOR,
        title="Reflected marker", description="a marker was reflected",
        supporting_evidence=["marker-beta"],
        confidence=0.5, status=VulnerabilityStatus.PENDING_VERIFICATION)


def _foreign_finding():
    from agent.evidence_correlation import CorrelatedFinding

    return CorrelatedFinding(
        finding_id="corr-foreign", program_id=OTHER_PROGRAM,
        category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
        title="Foreign", description="another program entirely",
        source_references=["EvidenceResult:res-foreign"], confidence=0.7)


def _node(identity, evidence_reference, provenance_reference="prov-1"):
    return SurfaceObservation(program_id=PROGRAM, node_type="component",
                              identity=identity, evidence_reference=evidence_reference,
                              provenance_reference=provenance_reference)


def _edge(source, target, relation="enables",
          evidence_reference="recorded:url-2", provenance_reference="prov-2"):
    return SurfaceEdge(program_id=PROGRAM, source=source, target=target,
                       relation=relation, evidence_reference=evidence_reference,
                       provenance_reference=provenance_reference)


def _graph_with_transition():
    return build_graph(PROGRAM, (
        _node("component-a", "recorded:url-1"),
        _node("component-b", "recorded:url-2", "prov-2"),
    ), (_edge("component-a", "component-b"),))


def _graph_without_transition():
    return build_graph(PROGRAM, (
        _node("component-a", "recorded:url-1"),
        _node("component-b", "recorded:url-2", "prov-2"),
    ), ())


def _finding_a():
    """A normalized finding bound to component-a."""
    record = normalize_finding(_correlated())
    record.asset = "component-a"
    return record


def _finding_b():
    """A normalized finding bound to component-b."""
    record = normalize_finding(_candidate())
    record.asset = "component-b"
    record.evidence_refs = list(record.evidence_refs) + ["recorded:url-2"]
    return record


# --------------------------------------------------------------- the basics


def test_two_distinct_findings_are_related_by_an_evidenced_transition():
    first, second = _finding_a(), _finding_b()
    result = CrossFindingCorrelationIntelligence().correlate(
        (first, second), _graph_with_transition())
    assert len(result.relationships) == 1
    relationship = result.relationships[0]
    assert {relationship.source_finding_id, relationship.target_finding_id} == {
        first.finding_id, second.finding_id}
    assert relationship.relation == "enables"
    assert relationship.basis == RELATIONSHIP_BASIS_OBSERVED
    assert relationship.actionable is True
    # The relationship names the evidence that supports it.
    assert "recorded:url-2" in relationship.evidence_references
    assert relationship.provenance_references == ("prov-2",)


def test_the_two_findings_are_distinct():
    first, second = _finding_a(), _finding_b()
    assert first.finding_id != second.finding_id
    assert first.source_id != second.source_id


def test_a_relationship_never_links_a_finding_to_itself():
    result = CrossFindingCorrelationIntelligence().correlate(
        (_finding_a(),), _graph_with_transition())
    assert result.relationships == ()


# ------------------------------------------------- superficial overlap only


def test_a_shared_component_alone_establishes_no_relationship():
    """Two findings on the same component are not a relation."""
    first = _finding_a()
    second = _finding_b()
    second.asset = "component-a"
    second.evidence_refs = []
    result = CrossFindingCorrelationIntelligence().correlate(
        (first, second), _graph_without_transition())
    assert result.relationships == ()
    assert result.gaps


def test_a_shared_string_alone_establishes_no_relationship():
    """Overlapping evidence text is not a transition."""
    first = _finding_a()
    second = _finding_b()
    second.asset = ""
    second.evidence_refs = ["marker-alpha"]
    first.evidence_refs = ["marker-alpha"]
    result = CrossFindingCorrelationIntelligence().correlate(
        (first, second), _graph_without_transition())
    assert result.relationships == ()


def test_an_edge_without_the_findings_own_evidence_is_inferred_not_actionable():
    """The surface asserts the relation; the findings do not corroborate it."""
    first = _finding_a()
    second = _finding_b()
    second.evidence_refs = []
    result = CrossFindingCorrelationIntelligence().correlate(
        (first, second), _graph_with_transition())
    assert len(result.relationships) == 1
    relationship = result.relationships[0]
    assert relationship.basis == RELATIONSHIP_BASIS_INFERRED
    assert relationship.actionable is False
    assert relationship.evidence_references  # it still names its support


# --------------------------------------------------------- explicit gaps


def test_a_missing_transition_produces_an_explicit_gap():
    result = CrossFindingCorrelationIntelligence().correlate(
        (_finding_a(), _finding_b()), _graph_without_transition())
    assert result.relationships == ()
    assert len(result.gaps) == 1
    gap = result.gaps[0]
    assert len(gap.finding_ids) == 2
    assert gap.missing_evidence
    assert "no evidenced transition" in gap.reason


def test_a_finding_bound_to_nothing_produces_an_explicit_gap():
    unbound = _finding_b()
    unbound.asset = ""
    unbound.evidence_refs = []
    result = CrossFindingCorrelationIntelligence().correlate(
        (_finding_a(), unbound), _graph_with_transition())
    assert any(len(gap.finding_ids) == 1 for gap in result.gaps)


# ------------------------------------------------------- program isolation


def test_cross_program_mixing_is_rejected():
    foreign = normalize_finding(_foreign_finding())
    with pytest.raises(CrossFindingCorrelationError, match="cross-program"):
        CrossFindingCorrelationIntelligence().correlate(
            (_finding_a(), foreign), _graph_with_transition())


def test_the_convenience_wrapper_records_the_refusal_instead_of_raising():
    foreign = normalize_finding(_foreign_finding())
    result = correlate_findings((_finding_a(), foreign), _graph_with_transition())
    assert result.relationships == ()
    assert result.gaps == ()
    assert "cross-program" in result.refusal


# ------------------------------------------------------ malformed input


@pytest.mark.parametrize("graph", [
    AttackSurfaceGraph(program_id=PROGRAM, nodes=(), edges=(
        SurfaceEdge(program_id=PROGRAM, source="missing", target="also-missing",
                    relation="enables", evidence_reference="e",
                    provenance_reference="p"),)),
    AttackSurfaceGraph(program_id=PROGRAM, nodes=(
        SurfaceObservation(program_id=PROGRAM, node_type="component",
                           identity="component-a", evidence_reference="",
                           provenance_reference="p"),), edges=()),
    AttackSurfaceGraph(program_id=PROGRAM, nodes=(
        SurfaceObservation(program_id=OTHER_PROGRAM, node_type="component",
                           identity="component-a", evidence_reference="e",
                           provenance_reference="p"),), edges=()),
])
def test_malformed_graph_input_fails_closed(graph):
    with pytest.raises(CrossFindingCorrelationError):
        CrossFindingCorrelationIntelligence().correlate(
            (_finding_a(), _finding_b()), graph)


def test_a_malformed_graph_does_not_crash_the_convenience_wrapper():
    graph = AttackSurfaceGraph(program_id=PROGRAM, nodes=(), edges=(
        SurfaceEdge(program_id=PROGRAM, source="missing", target="also-missing",
                    relation="enables", evidence_reference="e",
                    provenance_reference="p"),))
    result = correlate_findings((_finding_a(), _finding_b()), graph)
    assert result.relationships == ()
    assert result.refusal


def test_a_non_finding_input_is_refused():
    with pytest.raises(CrossFindingCorrelationError):
        CrossFindingCorrelationIntelligence().correlate(
            ("not a finding",), _graph_with_transition())


def test_a_non_graph_input_is_refused():
    with pytest.raises(CrossFindingCorrelationError):
        CrossFindingCorrelationIntelligence().correlate(
            (_finding_a(), _finding_b()), "not a graph")


# ------------------------------------------------------ determinism


def test_repeated_identical_input_yields_identical_output():
    first = CrossFindingCorrelationIntelligence().correlate(
        (_finding_a(), _finding_b()), _graph_with_transition())
    second = CrossFindingCorrelationIntelligence().correlate(
        (_finding_a(), _finding_b()), _graph_with_transition())
    assert first.to_dict() == second.to_dict()
    assert [item.relationship_id for item in first.relationships] == [
        item.relationship_id for item in second.relationships]


def test_the_result_is_independent_of_the_input_order():
    forward = CrossFindingCorrelationIntelligence().correlate(
        (_finding_a(), _finding_b()), _graph_with_transition())
    reverse = CrossFindingCorrelationIntelligence().correlate(
        (_finding_b(), _finding_a()), _graph_with_transition())
    assert forward.to_dict() == reverse.to_dict()


# ------------------------------------------- the epistemic class is untouched


def test_correlation_never_upgrades_a_findings_epistemic_class():
    first, second = _finding_a(), _finding_b()
    before = (first.epistemic_class, second.epistemic_class)
    CrossFindingCorrelationIntelligence().correlate(
        (first, second), _graph_with_transition())
    assert (first.epistemic_class, second.epistemic_class) == before
    assert classify_finding_class(first).finding_class is FindingClass.FINDING
    assert classify_finding_class(second).finding_class is FindingClass.CANDIDATE


def test_correlation_issues_no_request_and_creates_no_authority():
    result = CrossFindingCorrelationIntelligence().correlate(
        (_finding_a(), _finding_b()), _graph_with_transition())
    payload = result.to_dict()
    assert "authorization" not in payload
    assert "request" not in payload
    assert payload["refusal"] == ""


# ------------------------------- the existing correlator stays compatible


def test_the_existing_candidate_corroboration_behaviour_is_unchanged():
    from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
    from agent.controlled_execution import ControlledOperationCategory

    program = Program(program_id=PROGRAM, name="Synthetic",
                      scope=Scope(program_id=PROGRAM,
                                  in_scope=[ScopeAsset(value="example.test")]))
    candidate = VulnerabilityCandidate(
        candidate_id="cand-legacy", program_id=PROGRAM,
        category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
        title="Legacy candidate", description="d",
        supporting_evidence=["marker-alpha"], confidence=0.4,
        status=VulnerabilityStatus.PENDING_VERIFICATION)
    evidence = EvidenceResult(
        result_id="res-legacy", controlled_request_id="req", bounded_plan_id="plan",
        program_id=PROGRAM,
        operation_category=ControlledOperationCategory.LOCAL_VALIDATION,
        execution_rationale="one observation",
        status=EvidenceResultStatus.COMPLETED,
        evidence_collected=["marker-alpha"])
    findings = EvidenceCorrelationIntelligence().correlate_evidence(
        program=program, evidence_results=[evidence],
        vulnerability_candidates=[candidate])
    assert len(findings) == 1
    assert findings[0].source_references == ["VulnerabilityCandidate:cand-legacy",
                                             "EvidenceResult:res-legacy"]
    assert findings[0].requires_verification is True


# --------------------------------- Gate A: a real consumer of the normalized form


def test_the_normalized_representation_is_consumed_by_the_correlator():
    """The canonical record is not a dead end: the correlator reads it."""
    records = (normalize_finding(_correlated()), normalize_finding(_candidate()))
    for record in records:
        assert isinstance(record, Finding)
    first, second = records
    first.asset = "component-a"
    second.asset = "component-b"
    second.evidence_refs = list(second.evidence_refs) + ["recorded:url-2"]
    result = CrossFindingCorrelationIntelligence().correlate(
        records, _graph_with_transition())
    assert result.relationships
    assert result.relationships[0].actionable is True
