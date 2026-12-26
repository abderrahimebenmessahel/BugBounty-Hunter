"""Workstream E: the offline chain builder.

The builder turns correlated normalized findings and evidenced graph paths
into candidate chains.  These tests pin its four load-bearing properties:

* a two-finding fixture with a supported transition yields a candidate chain;
* a graph without transition evidence yields an honest result -- a chain with
  a gap, or no chain -- never a synthetic link;
* no unsupported transition is ever asserted;
* identical input yields an identical chain id and serialized output.

Every test is offline.  The fixtures are synthetic test data: they are a test
of analytical representation, not evidence of a real vulnerability.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from agent.attack_surface_intelligence import (
    AttackSurfaceGraph, SurfaceEdge, SurfaceObservation, build_graph,
)
from agent.chain_builder import (
    ChainBuilder, ChainBuilderError, ChainBuilderOptions, ChainBuildResult,
    build_chain, build_chains,
)
from agent.chain_hypothesis import ChainHypothesis, ChainStepState
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.controlled_execution import ControlledOperationCategory
from agent.evidence_correlation import (
    CrossFindingCorrelation, CrossFindingCorrelationError,
    CrossFindingCorrelationIntelligence, correlate_findings,
)
from agent.finding_normalizer import normalize_finding
from models.finding import Finding

PROGRAM = "builder-program"
REPO_ROOT = Path(__file__).resolve().parent.parent


# ------------------------------------------------------------------ helpers


def _finding(identifier, asset, marker):
    """A normalized finding bound to one component through its own evidence."""
    record = EvidenceResult(
        result_id=identifier, controlled_request_id="req-" + identifier,
        bounded_plan_id="plan-" + identifier, program_id=PROGRAM,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="one retained observation",
        status=EvidenceResultStatus.COMPLETED,
        evidence_collected=[marker])
    finding = normalize_finding(record)
    finding.asset = asset
    return finding


def _surface(*components):
    """A graph whose nodes carry each finding's own evidence reference."""
    nodes = tuple(
        SurfaceObservation(program_id=PROGRAM, node_type="component",
                           identity=letter, evidence_reference=marker,
                           provenance_reference="prov-" + letter)
        for letter, marker in components)
    return nodes


def _supports_graph():
    """Three components, each transition corroborated by the target's own evidence."""
    nodes = _surface(("a", "marker-a"), ("b", "marker-b"), ("c", "marker-c"))
    edges = (
        SurfaceEdge(program_id=PROGRAM, source="a", target="b", relation="enables",
                    evidence_reference="marker-b", provenance_reference="prov-b"),
        SurfaceEdge(program_id=PROGRAM, source="b", target="c", relation="enables",
                    evidence_reference="marker-c", provenance_reference="prov-c"),
    )
    return build_graph(PROGRAM, nodes, edges)


def _unseen_graph():
    """The same shape, but no transition carries evidence the findings hold."""
    nodes = _surface(("a", "marker-a"), ("b", "marker-b"), ("c", "marker-c"))
    edges = (
        SurfaceEdge(program_id=PROGRAM, source="a", target="b", relation="enables",
                    evidence_reference="unseen-a-to-b",
                    provenance_reference="prov-unseen"),
        SurfaceEdge(program_id=PROGRAM, source="b", target="c", relation="enables",
                    evidence_reference="unseen-b-to-c",
                    provenance_reference="prov-unseen"),
    )
    return build_graph(PROGRAM, nodes, edges)


def _three_findings():
    return (_finding("r1", "a", "marker-a"),
            _finding("r2", "b", "marker-b"),
            _finding("r3", "c", "marker-c"))


# ------------------------------------------- 1. a supported transition builds


def test_a_two_finding_fixture_with_a_supported_transition_builds_a_chain():
    result = build_chains(findings=tuple(_three_findings()[:2]), graph=_supports_graph())
    assert result.refusal == ""
    assert result.chains
    chain = result.chains[0]
    assert len(chain.steps) == 2
    assert chain.program_id == PROGRAM
    assert all(step.state == ChainStepState.OBSERVED.value for step in chain.steps)
    assert chain.authorization_implied is False
    assert chain.boundary == "STOP"


def test_a_multi_step_fixture_builds_a_longer_chain():
    result = build_chains(findings=_three_findings(), graph=_supports_graph())
    lengths = sorted(len(chain.steps) for chain in result.chains)
    # Two two-step chains and two three-step chains, in a deterministic order.
    assert lengths == [2, 2, 3, 3], lengths
    longest = max(result.chains, key=lambda item: len(item.steps))
    assert [step.state for step in longest.steps] == [
        ChainStepState.OBSERVED.value] * len(longest.steps)
    assert len({chain.chain_id for chain in result.chains}) == len(result.chains)


def test_every_built_step_names_its_transition_evidence():
    for chain in build_chains(findings=_three_findings(), graph=_supports_graph()).chains:
        for step in chain.steps:
            assert step.transition_evidence, step.step_id


def test_the_built_chain_carries_alternatives_and_a_validation_plan():
    chain = build_chains(findings=_three_findings(), graph=_supports_graph()).chains[0]
    assert chain.alternative_explanations
    assert chain.validation_plan
    assert any("operator" in item for item in chain.validation_plan)


# ------------------------------------------- 2. an honest result without evidence


def test_a_graph_without_transition_evidence_builds_no_chain():
    result = build_chains(findings=_three_findings(), graph=_unseen_graph())
    assert result.chains == ()
    assert result.refusal == ""


def test_an_empty_graph_produces_an_honest_empty_result():
    empty = build_graph(PROGRAM, _surface(("a", "marker-a")), ())
    result = build_chains(findings=tuple(_three_findings()[:1]), graph=empty)
    assert result.chains == ()
    assert result.refusal == ""


def test_no_entries_means_no_chain_never_a_synthetic_one():
    result = build_chains(findings=(), graph=_supports_graph())
    assert result.chains == ()
    assert result.refusal == ""


def test_a_refused_correlation_is_reported_not_built():
    correlation = CrossFindingCorrelation(
        program_id=PROGRAM,
        refusal="surface input refuses: unknown node reference")
    result = build_chain(findings=_three_findings(), correlation=correlation,
                         graph=_supports_graph())
    assert result.chains == ()
    assert "unknown node reference" in result.refusal


def test_an_unseen_transition_is_still_named_as_a_relationship_when_actionable():
    """A relationship the findings do not corroborate is not actionable."""
    correlation = correlate_findings(_three_findings(), _unseen_graph())
    assert correlation.relationships
    assert all(not item.actionable for item in correlation.relationships)


# ------------------------------------------- 3. nothing unsupported is asserted


def test_no_chain_is_built_from_an_inferred_relationship():
    for chain in build_chains(findings=_three_findings(), graph=_supports_graph()).chains:
        assert all(step.state != ChainStepState.HYPOTHETICAL.value for step in chain.steps)


def test_a_step_without_a_finding_class_stops_the_chain():
    """A step whose finding has no class must not build, and must not be waved through."""
    findings = list(_three_findings())
    findings[0].epistemic_class = ""
    result = build_chains(findings=tuple(findings), graph=_supports_graph())
    # The unclassifiable finding is excluded from every chain that was built,
    # and the reason is recorded rather than silently dropped.
    assert all(step.finding_id != findings[0].finding_id
               for chain in result.chains for step in chain.steps)
    assert result.partials
    assert any("needs_more_evidence" in str(item) or "class" in str(item)
               for item in result.partials)


def test_a_chain_is_bounded_in_length():
    letters = "abcdefghij"
    nodes = _surface(*[(letter, "marker-" + letter) for letter in letters])
    edges = tuple(
        SurfaceEdge(program_id=PROGRAM, source=left, target=right, relation="enables",
                    evidence_reference="marker-" + right,
                    provenance_reference="prov-" + right)
        for left, right in zip(letters[:-1], letters[1:]))
    graph = build_graph(PROGRAM, nodes, edges)
    findings = tuple(_finding("r" + letter, letter, "marker-" + letter)
                     for letter in letters)
    options = ChainBuilderOptions(maximum_steps=4)
    result = build_chains(findings=findings, graph=graph, options=options)
    assert result.chains
    assert all(len(chain.steps) <= 4 for chain in result.chains)
    longest = max(result.chains, key=lambda item: len(item.steps))
    assert len(longest.steps) == 4


def test_the_builder_rejects_a_cross_program_graph():
    """A chain can never span programs: both the correlator and the builder refuse."""
    # Built directly and made internally well-formed: the graph factory refuses
    # a cross-program surface, so what is under test here is the correlator's
    # own boundary against well-formed foreign input.
    foreign_nodes = tuple(
        SurfaceObservation(program_id="other-program", node_type="component",
                           identity=letter, evidence_reference=marker,
                           provenance_reference="prov-" + letter)
        for letter, marker in (("a", "marker-a"), ("b", "marker-b")))
    foreign = AttackSurfaceGraph(
        program_id="other-program",
        nodes=foreign_nodes,
        edges=(SurfaceEdge(program_id="other-program", source="a", target="b",
                           relation="enables", evidence_reference="marker-b",
                           provenance_reference="prov-b"),))
    with pytest.raises(CrossFindingCorrelationError, match="cross-program"):
        CrossFindingCorrelationIntelligence().correlate(
            tuple(_three_findings()[:2]), foreign)


def test_the_builder_rejects_findings_from_a_foreign_program():
    """Even with a valid in-program graph, a foreign finding cannot be chained."""
    foreign_source = EvidenceResult(
        result_id="r9", controlled_request_id="req-9", bounded_plan_id="plan-9",
        program_id="another-program",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="one observation",
        status=EvidenceResultStatus.COMPLETED, evidence_collected=["marker-z"])
    foreign = normalize_finding(foreign_source)
    # Correlate only the in-program findings: the builder's own program check
    # is the one under test here, not the correlator's.
    correlation = CrossFindingCorrelationIntelligence().correlate(
        tuple(_three_findings()), _supports_graph())
    with pytest.raises(ChainBuilderError, match="cross-program"):
        ChainBuilder().build(
            findings=tuple(_three_findings()) + (foreign,),
            correlation=correlation,
            graph=_supports_graph())


# ------------------------------------------- 4. malformed input fails closed


@pytest.mark.parametrize("graph", [
    AttackSurfaceGraph(program_id=PROGRAM, nodes=(), edges=(
        SurfaceEdge(program_id=PROGRAM, source="ghost", target="phantom",
                    relation="enables", evidence_reference="e",
                    provenance_reference="p"),)),
    "not a graph",
    AttackSurfaceGraph(program_id="", nodes=(), edges=()),
    AttackSurfaceGraph(program_id=PROGRAM, nodes=(
        SurfaceObservation(program_id=PROGRAM, node_type="c", identity="a",
                           evidence_reference="", provenance_reference="p"),),
        edges=()),
])
def test_malformed_graph_input_fails_closed(graph):
    correlation = correlate_findings(_three_findings(), _supports_graph())
    with pytest.raises(ChainBuilderError):
        ChainBuilder().build(findings=_three_findings(), correlation=correlation,
                             graph=graph)


def test_a_non_finding_input_fails_closed():
    correlation = correlate_findings(_three_findings(), _supports_graph())
    with pytest.raises(ChainBuilderError):
        ChainBuilder().build(findings=("not a finding",), correlation=correlation,
                             graph=_supports_graph())


def test_the_convenience_wrapper_records_a_refusal():
    result = build_chains(findings=_three_findings(), graph="not a graph")
    assert result.chains == ()
    assert "attack-surface graph is required" in result.refusal


def test_a_refused_correlation_is_reported_and_builds_nothing():
    """The builder must not re-derive a different answer from a refusal."""
    correlation = correlate_findings(_three_findings(), "not a graph")
    assert correlation.refusal
    result = ChainBuilder().build(findings=_three_findings(),
                                  correlation=correlation,
                                  graph=_supports_graph())
    assert result.chains == ()
    assert result.refusal == correlation.refusal


# ------------------------------------------- 5. determinism


def test_identical_input_yields_an_identical_chain_id_and_output():
    first = build_chains(findings=_three_findings(), graph=_supports_graph())
    second = build_chains(findings=_three_findings(), graph=_supports_graph())
    assert [chain.chain_id for chain in first.chains] == [
        chain.chain_id for chain in second.chains]
    assert first.to_dict() == second.to_dict()


def test_the_result_is_independent_of_the_input_order():
    findings = _three_findings()
    forward = build_chains(findings=(findings[0], findings[1], findings[2]),
                           graph=_supports_graph())
    reverse = build_chains(findings=(findings[2], findings[1], findings[0]),
                           graph=_supports_graph())
    assert forward.to_dict() == reverse.to_dict()


def test_a_built_chain_survives_a_round_trip():
    chain = build_chains(findings=_three_findings(), graph=_supports_graph()).chains[0]
    restored = ChainHypothesis.from_json(chain.to_json())
    assert restored.to_dict() == chain.to_dict()


def test_the_chains_are_sorted_deterministically():
    result = build_chains(findings=_three_findings(), graph=_supports_graph())
    identifiers = [chain.chain_id for chain in result.chains]
    assert identifiers == sorted(identifiers)


# ------------------------------------------- 6. no authority, no execution


def test_no_built_chain_implies_authorization():
    for chain in build_chains(findings=_three_findings(), graph=_supports_graph()).chains:
        assert chain.authorization_implied is False
        assert chain.boundary == "STOP"


def test_the_builder_has_no_execution_or_network_surface():
    import agent.chain_builder as module

    source = Path(module.__file__).read_text(encoding="utf-8")
    for banned in ("import requests", "import httpx", "import socket", "import urllib",
                   "subprocess", "os.system", "ControlledExecutionGate",
                   "HttpGetEvidenceAdapter", "LiveValidationRunner",
                   "CampaignAuthorizationEnvelope", "validate_live_authorization",
                   "live_runner", "def execute", "def authorize",
                   "mission_control", "workflow_orchestration"):
        assert banned not in source, banned


def test_no_adapter_gate_runner_or_envelope_is_reachable_from_the_builder():
    banned_modules = {
        "agent.http_get_evidence_adapter", "agent.live_validation",
        "agent.live_authorization", "agent.campaign_authorization_envelope",
        "agent.controlled_execution", "agent.mission_control",
        "agent.workflow_orchestration",
        "agent.controlled_evidence", "agent.trust_gate",
    }
    seen = set()
    queue = ["agent.chain_builder"]
    while queue:
        current = queue.pop()
        if current in seen:
            continue
        seen.add(current)
        if current in banned_modules:
            raise AssertionError("the builder reaches a banned module: " + current)
        root = REPO_ROOT.joinpath(*current.split("."))
        path = next((candidate for candidate in (root.with_suffix(".py"),
                                                 root / "__init__.py")
                     if candidate.is_file()), None)
        if path is None:
            continue
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            if isinstance(node, ast.Import):
                queue.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                queue.append(node.module)
                queue.extend(node.module + "." + alias.name for alias in node.names)


def test_the_builder_never_mutates_its_findings():
    findings = _three_findings()
    before = [finding.to_dict() for finding in findings]
    build_chains(findings=findings, graph=_supports_graph())
    assert [finding.to_dict() for finding in findings] == before
