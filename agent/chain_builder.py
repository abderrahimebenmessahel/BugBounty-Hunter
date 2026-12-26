"""The offline chain builder.

The builder turns correlated normalized findings and evidenced graph paths
into :class:`agent.chain_hypothesis.ChainHypothesis` objects.  It reuses what
already exists -- the :class:`AttackSurfaceGraph`, the existing conjunctive
pattern correlator, and the chain contract -- and adds nothing parallel.

WHAT IT DOES.

It walks the actionable relationships the evidence correlator produced, and
for each connected chain of them it assembles a candidate chain.  A chain is
only a candidate: the builder asserts no transition its input did not assert,
and it never invents a transition to connect two findings that the surface
left unconnected.

WHAT IT WILL NOT DO.

* It issues no request, opens no socket and needs no credential.
* It imports no adapter, execution gate, live runner or authorization
  envelope -- the import graph is bounded, and a test proves it.
* It never promotes anything: the status of a built chain is derived by the
  chain contract from its steps and the existing confirmation policy.
* It never treats a chain as permission to act.  A built chain stops at the
  boundary, and its validation plan is a request for operator review, not an
  authorization.

Deterministic for identical input: identical findings, graph and options
yield a byte-identical chain.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict, List, Mapping, Optional, Sequence, Tuple

from agent.chain_hypothesis import (
    ChainHypothesis, ChainStep, ChainStepState, build_chain_hypothesis,
)
from models.finding import Finding

if TYPE_CHECKING:
    from agent.evidence_correlation import (
        CrossFindingCorrelation, FindingRelationship,
    )

__all__ = [
    "ChainBuilderOptions", "ChainBuildResult", "ChainBuilder",
    "build_chain", "build_chains",
]

# A chain longer than this is not a research artifact but a guess; the bound
# keeps a plausible fixture from silently becoming an unbounded search.
MAX_CHAIN_STEPS = 8


class ChainBuilderError(ValueError):
    """The builder was given input it cannot reason over.  Fail-closed."""


@dataclass(frozen=True)
class ChainBuilderOptions:
    """How the builder assembles chains."""

    maximum_steps: int = MAX_CHAIN_STEPS
    confidence: float = 0.0
    trust_policy: Any = None
    category_value: str = ""
    operation_category_value: str = ""


@dataclass(frozen=True)
class ChainBuildResult:
    """What the builder produced, and what it explicitly did not.

    ``chains`` holds the candidate chains.  ``partials`` holds a chain that
    could not be completed because a transition was missing; it is recorded
    rather than discarded, because "we could not continue" is a finding about
    the research state, not a reason to build a shorter chain and present it
    as the whole answer.
    """

    program_id: str
    chains: Tuple[ChainHypothesis, ...] = ()
    partials: Tuple[Mapping[str, Any], ...] = ()
    refusal: str = ""

    def to_dict(self) -> dict:
        return {
            "program_id": self.program_id,
            "chains": [chain.to_dict() for chain in self.chains],
            "partials": [dict(item) for item in self.partials],
            "refusal": self.refusal,
        }


class ChainBuilder:
    """Build offline candidate chains from evidenced relationships."""

    def build(self, *, findings: Sequence[Finding],
              correlation: "CrossFindingCorrelation",
              graph: Any,
              options: Optional[ChainBuilderOptions] = None
              ) -> ChainBuildResult:
        """Build candidate chains from correlated normalized findings.

        ``graph`` is the surface the relationships were read from; it is
        validated for program identity and integrity, so a chain never spans
        programs and never rests on a malformed surface.
        """
        options = options or ChainBuilderOptions()
        if getattr(correlation, "refusal", ""):
            # A refused correlation is already an honest empty result; report
            # it rather than re-deriving a different answer from it.
            return ChainBuildResult(
                program_id=correlation.program_id,
                chains=(),
                partials=(),
                refusal=correlation.refusal,
            )
        self._validate(findings, correlation, graph)
        chains, partials, refusal = self._assemble(findings, correlation, graph, options)
        return ChainBuildResult(
            program_id=correlation.program_id,
            chains=chains,
            partials=tuple(partials),
            refusal=refusal,
        )

    # -- validation -----------------------------------------------------------

    @staticmethod
    def _validate(findings: Sequence[Finding],
                 correlation: "CrossFindingCorrelation", graph: Any) -> None:
        from agent.attack_surface_intelligence import AttackSurfaceGraph
        from agent.evidence_correlation import CrossFindingCorrelation as Result

        if not isinstance(graph, AttackSurfaceGraph):
            raise ChainBuilderError("an attack-surface graph is required")
        if not isinstance(correlation, Result):
            raise ChainBuilderError("a cross-finding correlation is required")
        if not graph.program_id:
            raise ChainBuilderError("the surface graph names no program")
        known = set()
        for node in graph.nodes:
            if (node.program_id != graph.program_id or not node.identity
                    or not node.evidence_reference or not node.provenance_reference):
                raise ChainBuilderError("malformed surface graph node")
            known.add(node.identity)
        for edge in graph.edges:
            if (edge.program_id != graph.program_id or not edge.source
                    or not edge.target or not edge.relation
                    or not edge.evidence_reference or not edge.provenance_reference):
                raise ChainBuilderError("malformed surface graph edge")
            if edge.source not in known or edge.target not in known:
                raise ChainBuilderError("surface graph edge refers to an unknown node")
        for record in findings:
            if not isinstance(record, Finding):
                raise ChainBuilderError("only normalized findings can be chained")
            if record.program_id != correlation.program_id:
                raise ChainBuilderError("cross-program finding refused: "
                                        + str(record.finding_id))
            if record.program_id != graph.program_id:
                raise ChainBuilderError("findings and graph name different programs")

    # -- assembly -------------------------------------------------------------

    def _assemble(self, findings: Sequence[Finding],
                  correlation: "CrossFindingCorrelation", graph: Any,
                  options: ChainBuilderOptions
                  ) -> Tuple[Tuple[ChainHypothesis, ...],
                             Tuple[Mapping[str, Any], ...], str]:
        if correlation.refusal:
            return (), (), correlation.refusal

        actionable = [item for item in correlation.relationships
                      if item.actionable]
        if not actionable:
            # Nothing actionable was found.  This is the honest empty result:
            # no chain is synthesized from a gap.
            return (), (), ""

        by_id = {record.finding_id: record for record in findings}
        adjacency: Dict[str, List[Tuple[Any, str]]] = {}
        for item in actionable:
            adjacency.setdefault(item.source_finding_id, []).append((item, "source"))
            adjacency.setdefault(item.target_finding_id, []).append((item, "target"))

        chains: Dict[str, ChainHypothesis] = {}
        partials: List[Mapping[str, Any]] = []
        for start in sorted(adjacency):
            for path in self._walk(start, adjacency, by_id, options):
                chain = self._chain_for(path, by_id, correlation, options)
                if chain is None:
                    partials.append({
                        "reason": "a step has no epistemic class, so the chain "
                                  "cannot be bounded and is not built",
                        "steps": [step.finding_id for step in path],
                    })
                    continue
                chains[chain.chain_id] = chain

        return (tuple(sorted(chains.values(), key=lambda item: item.chain_id)),
                tuple(partials), "")

    def _walk(self, current: str, adjacency: Mapping[str, List],
              by_id: Mapping[str, Finding],
              options: ChainBuilderOptions) -> List[Tuple[ChainStep, ...]]:
        """Depth-first walks over actionable relationships, all bounded."""
        paths: List[Tuple[ChainStep, ...]] = []
        step_limit = max(2, min(int(options.maximum_steps), MAX_CHAIN_STEPS))
        # The start node is already in the path, so it is already visited: a
        # bidirectional edge must not walk back and repeat a finding.
        stack: List[Tuple[str, Tuple[ChainStep, ...], set]] = [
            (current, (self._step(current, by_id, None, ChainStepState.OBSERVED.value),),
             {current})]
        while stack:
            node, path, seen = stack.pop()
            if len(path) >= step_limit:
                if len(path) >= 2:
                    paths.append(path)
                continue
            extended = False
            for relationship, direction in sorted(
                    adjacency.get(node, ()), key=lambda item: item[0].relationship_id):
                nxt = relationship.target_finding_id if direction == "source" \
                    else relationship.source_finding_id
                if nxt in seen or nxt not in by_id:
                    continue
                extended = True
                stack.append((nxt, path + (
                    self._step(nxt, by_id, relationship, ChainStepState.OBSERVED.value),),
                    seen | {nxt}))
            if not extended and len(path) >= 2:
                paths.append(path)
        return paths

    def _step(self, finding_id: str, by_id: Mapping[str, Finding],
              relationship: Optional[FindingRelationship],
              state: str) -> ChainStep:
        """One chain step, carrying the finding's own known fields.

        The first step of a chain asserts no transition into itself; it rests
        on the finding's own retained evidence, so that is what it carries.
        """
        record = by_id[finding_id]
        if relationship is not None:
            transition = tuple(relationship.evidence_references)
        else:
            transition = tuple(record.evidence_refs) + tuple(record.supporting_evidence)
        return ChainStep(
            step_id="step-" + record.finding_id,
            finding_id=record.finding_id,
            precondition=(record.preconditions[0] if record.preconditions
                          else ""),
            transition_evidence=transition,
            trust_boundary=record.trust_boundary,
            attacker_capability=record.attacker_capability,
            privilege_change="",
            impact=record.title or "",
            state=state,
        )

    def _chain_for(self, path: Sequence[ChainStep], by_id: Mapping[str, Finding],
                   correlation: CrossFindingCorrelation,
                   options: ChainBuilderOptions) -> Optional[ChainHypothesis]:
        classes: Dict[str, str] = {}
        for step in path:
            record = by_id[step.finding_id]
            classes[step.finding_id] = record.epistemic_class
        if not all(classes.get(step.finding_id) for step in path):
            return None
        missing: List[str] = []
        for step in path:
            if not step.transition_evidence:
                missing.append("transition evidence is missing for step " + step.step_id)
        alternatives = [
            "the same observations are consistent with a single "
            "misconfiguration rather than a chain",
        ]
        validation = [
            "operator review of each step's evidence references",
            "a separate authorization for any step that would be executed",
        ]
        return build_chain_hypothesis(
            program_id=correlation.program_id,
            steps=tuple(path),
            finding_classes=classes,
            trust_policy=options.trust_policy,
            category_value=options.category_value,
            operation_category_value=options.operation_category_value,
            confirmable_ceiling_value=None if options.trust_policy else "potential",
            confidence=options.confidence,
            alternative_explanations=tuple(alternatives),
            validation_plan=tuple(validation),
            missing_evidence=tuple(missing),
        )


def build_chain(*, findings: Sequence[Finding],
                correlation: CrossFindingCorrelation, graph: Any,
                options: Optional[ChainBuilderOptions] = None) -> ChainBuilderResult:
    """Build offline candidate chains, or record the refusal.

    The single entry point a caller needs: it turns a typed refusal into an
    empty, explicitly-refused result so a research pipeline reading the
    result never mistakes an unusable input for a research answer.
    """
    builder = ChainBuilder()
    try:
        return builder.build(findings=findings, correlation=correlation,
                             graph=graph, options=options)
    except ChainBuilderError as exc:
        program_id = getattr(correlation, "program_id", "") or ""
        return ChainBuildResult(program_id=program_id, refusal=str(exc))


def build_chains(*, findings: Sequence[Finding], graph: Any,
                 correlation: Optional[CrossFindingCorrelation] = None,
                 options: Optional[ChainBuilderOptions] = None) -> ChainBuilderResult:
    """Correlate, then build -- the smallest complete offline chain step.

    Supplying ``correlation`` skips the correlation and uses the one given,
    so a caller that already correlated does not pay for it twice or get a
    different answer.
    """
    from agent.evidence_correlation import correlate_findings

    if correlation is None:
        correlation = correlate_findings(findings, graph)
    return build_chain(findings=findings, correlation=correlation, graph=graph,
                       options=options)
