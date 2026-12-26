"""Evidence Correlation Intelligence layer for BugBounty-Hunter V5.4.

This layer correlates multiple existing signals (evidence, insights, analysis,
candidates, pattern matches) into stronger evidence-based vulnerability
hypotheses. It does not invent evidence or claim vulnerability confirmation.
All correlations require human verification.

Two correlations live here, and they answer different questions.

``EvidenceCorrelationIntelligence`` (the original) joins *one* candidate to
the evidence that supports it.  It corroborates; it never relates two
different claims to each other.

``CrossFindingCorrelationIntelligence`` (the additive extension) relates two
*distinct* normalized findings when the surface carries an evidenced relation
between them -- a typed edge, or a complete conjunctive pattern from the
existing pattern correlator.  A shared hostname, a shared string or a shared
tag is never a relation on its own: without an evidenced transition the
result is an explicit gap, not a link.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, List, Optional, Sequence, Tuple

from agent.evidence_intelligence import EvidenceInsight
from agent.analyst import AnalysisResult
from agent.vulnerability_intelligence import VulnerabilityCandidate, VulnerabilityCategory
from agent.vulnerability_pattern_intelligence import PatternMatch
from models.finding import Finding
from models.program import Program

if TYPE_CHECKING:
    # ``EvidenceResult`` appears only in annotations, which are lazy under
    # ``from __future__ import annotations``.  Importing it at module level
    # would tie this analytical layer to the controlled-evidence execution
    # substrate, which is exactly the dependency the chain builder must not
    # carry a path to.
    from agent.controlled_evidence import EvidenceResult  # noqa: F401


@dataclass(frozen=True)
class CorrelatedFinding:
    """Immutable representation of a correlated vulnerability hypothesis.
    
    This represents a hypothesis formed by correlating multiple independent
    signals. It does not confirm a vulnerability and requires human verification.
    """
    # Core identifiers
    finding_id: str
    program_id: str
    
    # Finding description
    category: VulnerabilityCategory
    title: str
    description: str
    
    # Source tracking
    source_references: List[str] = field(default_factory=list)  # e.g., ["EvidenceResult:abc", "EvidenceInsight:def"]
    supporting_evidence: List[str] = field(default_factory=list)  # Raw evidence strings that support the finding
    pattern_references: List[str] = field(default_factory=list)  # e.g., ["PatternMatch:ghi", "PatternMatch:jkl"]
    
    # Rationale and confidence
    correlation_rationale: str = ""  # Explanation of how the evidence correlates
    confidence: float = 0.0  # 0.0 to 1.0, based on correlation strength
    
    # Verification and provenance
    requires_verification: bool = True  # Always true for correlated findings
    provenance_notes: str = ""  # Human-readable note about sources and correlation process


class EvidenceCorrelationIntelligence:
    """Intelligence layer for correlating multiple evidence signals.
    
    This layer accepts existing research artifacts and identifies meaningful
    relationships between them to form correlated findings.
    """
    
    def __init__(self):
        # In V5.4, we implement a simple rule-based correlator.
        # For more sophisticated correlation, we could add plugins or rules.
        pass
    
    def correlate_evidence(
        self,
        program: Program,
        evidence_results: List[EvidenceResult] = None,
        evidence_insights: List[EvidenceInsight] = None,
        analysis_results: List[AnalysisResult] = None,
        vulnerability_candidates: List[VulnerabilityCandidate] = None,
        pattern_matches: List[PatternMatch] = None
    ) -> List[CorrelatedFinding]:
        """Correlate multiple evidence signals into findings.
        
        Args:
            program: The bug bounty program being researched
            evidence_results: List of evidence results from controlled collection
            evidence_insights: List of evidence insights derived from evidence
            analysis_results: List of analysis results from AI analyst
            vulnerability_candidates: List of vulnerability candidates from V5.0
            pattern_matches: List of pattern matches from V5.3
            
        Returns:
            List of CorrelatedFinding instances (may be empty)
        """
        # Normalize inputs to empty lists if None
        evidence_results = evidence_results or []
        evidence_insights = evidence_insights or []
        analysis_results = analysis_results or []
        vulnerability_candidates = vulnerability_candidates or []
        pattern_matches = pattern_matches or []
        
        findings: List[CorrelatedFinding] = []
        
        # Rule: Correlate each vulnerability candidate with supporting evidence results
        for candidate in vulnerability_candidates:
            # Find unique evidence strings from evidence results that are in the candidate's supporting_evidence
            supporting_evidence_set = set(candidate.supporting_evidence)  # for fast lookup
            unique_supporting_strings = set()
            evidence_result_refs = set()
            
            for er in evidence_results:
                for ev_string in er.evidence_collected:
                    if ev_string in supporting_evidence_set:
                        unique_supporting_strings.add(ev_string)
                        evidence_result_refs.add(f"EvidenceResult:{er.result_id}")
            
            # If we have at least one supporting evidence string, create a correlated finding
            if unique_supporting_strings:
                # Generate a deterministic ID for the finding
                finding_id = self._generate_id(
                    program.program_id,
                    candidate.candidate_id,
                    tuple(sorted(unique_supporting_strings)),
                    tuple(sorted(evidence_result_refs))
                )
                
                # Confidence boost: each unique supporting evidence string adds 0.1, up to a max of 0.5 boost.
                boost = min(0.5, 0.1 * len(unique_supporting_strings))
                confidence = min(1.0, candidate.confidence + boost)
                
                # Build description
                description = f"Vulnerability candidate '{candidate.title}' supported by {len(unique_supporting_strings)} unique evidence string(s)."
                
                # Build provenance notes including the candidate's provenance notes if available
                prov_notes = []
                if candidate.provenance_notes:
                    prov_notes.append(f"Candidate provenance: {candidate.provenance_notes}")
                prov_notes.append(f"Correlated from candidate {candidate.candidate_id} and evidence results {list(evidence_result_refs)}")
                provenance_notes = " ".join(prov_notes)
                
                finding = CorrelatedFinding(
                    finding_id=finding_id,
                    program_id=program.program_id,
                    category=candidate.category,
                    title=f"Correlated: {candidate.title}",
                    description=description,
                    source_references=[f"VulnerabilityCandidate:{candidate.candidate_id}"] + list(evidence_result_refs),
                    supporting_evidence=list(sorted(unique_supporting_strings)),  # deduplicated by content
                    pattern_references=[],  # TODO: add pattern match correlation
                    correlation_rationale=f"Evidence results {list(evidence_result_refs)} support the vulnerability candidate {candidate.candidate_id} via strings {list(unique_supporting_strings)}.",
                    confidence=confidence,
                    requires_verification=True,
                    provenance_notes=provenance_notes
                )
                findings.append(finding)
        
        # TODO: Add more correlation rules (evidence + pattern match, analysis + evidence, etc.)
        # For V5.4 foundation, we implement at least one meaningful correlation.
        
        return findings
    
    def _generate_id(self, *args) -> str:
        """Generate a deterministic ID from the provided arguments."""
        m = hashlib.md5()
        for arg in args:
            if arg is not None:
                if isinstance(arg, list):
                    # Sort lists for deterministic ordering
                    m.update(str(sorted(arg)).encode('utf-8'))
                else:
                    m.update(str(arg).encode('utf-8'))
        return m.hexdigest()


# Convenience function for external use
def correlate_evidence(
    program: Program,
    evidence_results: List[EvidenceResult] = None,
    evidence_insights: List[EvidenceInsight] = None,
    analysis_results: List[AnalysisResult] = None,
    vulnerability_candidates: List[VulnerabilityCandidate] = None,
    pattern_matches: List[PatternMatch] = None
) -> List[CorrelatedFinding]:
    """Convenience function to correlate multiple evidence signals.
    
    Args:
        program: The bug bounty program being researched
        evidence_results: List of evidence results from controlled collection
        evidence_insights: List of evidence insights derived from evidence
        analysis_results: List of analysis results from AI analyst
        vulnerability_candidates: List of vulnerability candidates from V5.0
        pattern_matches: List of pattern matches from V5.3
        
    Returns:
        List of CorrelatedFinding instances
    """
    engine = EvidenceCorrelationIntelligence()
    return engine.correlate_evidence(
        program=program,
        evidence_results=evidence_results,
        evidence_insights=evidence_insights,
        analysis_results=analysis_results,
        vulnerability_candidates=vulnerability_candidates,
        pattern_matches=pattern_matches
    )


# ---------------------------------------------------------------------------
# Cross-finding correlation: relating two *distinct* findings
# ---------------------------------------------------------------------------

# A relationship is OBSERVED when the evidence that supports the relation is
# carried by the findings themselves, and INFERRED when the surface asserts
# the relation but the findings do not corroborate it.
RELATIONSHIP_BASIS_OBSERVED = "observed"
RELATIONSHIP_BASIS_INFERRED = "inferred"


class CrossFindingCorrelationError(ValueError):
    """The correlation inputs are malformed or cross-program.  Fail-closed."""


@dataclass(frozen=True)
class FindingRelationship:
    """An evidenced relation between two distinct findings.

    Every relationship names the evidence that supports it.  An ``inferred``
    relationship says the surface asserts the relation but the findings do not
    carry the supporting evidence themselves; it is not actionable.
    """

    relationship_id: str
    program_id: str
    source_finding_id: str
    target_finding_id: str
    relation: str
    basis: str
    evidence_references: Tuple[str, ...]
    provenance_references: Tuple[str, ...]
    rationale: str
    actionable: bool = False

    def to_dict(self) -> dict:
        return {
            "relationship_id": self.relationship_id,
            "program_id": self.program_id,
            "source_finding_id": self.source_finding_id,
            "target_finding_id": self.target_finding_id,
            "relation": self.relation,
            "basis": self.basis,
            "evidence_references": list(self.evidence_references),
            "provenance_references": list(self.provenance_references),
            "rationale": self.rationale,
            "actionable": self.actionable,
        }


@dataclass(frozen=True)
class FindingRelationshipGap:
    """A relation the evidence does not establish.

    A gap is an explicit research requirement: it says what is missing
    without asserting that the relation exists.
    """

    gap_id: str
    program_id: str
    finding_ids: Tuple[str, ...]
    reason: str
    missing_evidence: Tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "gap_id": self.gap_id,
            "program_id": self.program_id,
            "finding_ids": list(self.finding_ids),
            "reason": self.reason,
            "missing_evidence": list(self.missing_evidence),
        }


@dataclass(frozen=True)
class CrossFindingCorrelation:
    """The result of correlating distinct normalized findings."""

    program_id: str
    relationships: Tuple[FindingRelationship, ...] = ()
    gaps: Tuple[FindingRelationshipGap, ...] = ()
    refusal: str = ""

    @property
    def actionable_relationships(self) -> Tuple[FindingRelationship, ...]:
        return tuple(item for item in self.relationships if item.actionable)

    def to_dict(self) -> dict:
        return {
            "program_id": self.program_id,
            "relationships": [item.to_dict() for item in self.relationships],
            "gaps": [item.to_dict() for item in self.gaps],
            "refusal": self.refusal,
        }


class CrossFindingCorrelationIntelligence:
    """Relate two distinct normalized findings through evidenced relations.

    The surface is the existing :class:`AttackSurfaceGraph`; the pattern
    correlator is the existing conjunctive one in
    :mod:`agent.research_intelligence_core`.  Neither is duplicated here.

    A finding binds to a surface node only by an explicit reference: the
    node's evidence or provenance reference appears in the finding's own
    references, or the node's identity *is* the finding's asset.  A
    relationship then needs an evidenced relation between the two bound
    nodes -- a typed edge, or a complete conjunctive pattern.  Nothing else
    establishes a relation.
    """

    def correlate(self, findings: Sequence[Finding],
                  graph: Any) -> CrossFindingCorrelation:
        """Correlate distinct normalized findings against a surface graph.

        Raises :class:`CrossFindingCorrelationError` for malformed input or
        for a finding from another program: mixing programs is refused
        outright rather than downgraded to a non-actionable result.
        """
        from agent.attack_surface_intelligence import AttackSurfaceGraph

        program_id = self._validate_graph(graph)
        if not isinstance(graph, AttackSurfaceGraph):
            raise CrossFindingCorrelationError("an attack-surface graph is required")
        records = self._validate_findings(findings, program_id)

        bindings = {record.finding_id: self._bound_nodes(record, graph)
                    for record in records}
        relationships = self._edge_relationships(records, bindings, graph)
        relationships += self._pattern_relationships(records, bindings, graph)
        relationships = self._deduplicate(relationships)

        gaps = self._gaps(records, bindings, relationships)
        return CrossFindingCorrelation(
            program_id=program_id,
            relationships=relationships,
            gaps=gaps,
        )

    # -- validation -----------------------------------------------------------

    def _validate_graph(self, graph: Any) -> str:
        from agent.attack_surface_intelligence import AttackSurfaceGraph

        if not isinstance(graph, AttackSurfaceGraph):
            raise CrossFindingCorrelationError("an attack-surface graph is required")
        program_id = graph.program_id
        if not program_id:
            raise CrossFindingCorrelationError("the surface graph names no program")
        known = set()
        for node in graph.nodes:
            if (node.program_id != program_id or not node.identity
                    or not node.evidence_reference or not node.provenance_reference):
                raise CrossFindingCorrelationError("malformed surface graph node")
            known.add(node.identity)
        for edge in graph.edges:
            if (edge.program_id != program_id or not edge.source or not edge.target
                    or not edge.relation or not edge.evidence_reference
                    or not edge.provenance_reference):
                raise CrossFindingCorrelationError("malformed surface graph edge")
            if edge.source not in known or edge.target not in known:
                raise CrossFindingCorrelationError(
                    "surface graph edge refers to an unknown node")
        return program_id

    def _validate_findings(self, findings: Sequence[Finding],
                            program_id: str) -> Tuple[Finding, ...]:
        if isinstance(findings, (str, bytes)) or not isinstance(findings, Sequence):
            raise CrossFindingCorrelationError("a sequence of findings is required")
        records = []
        for record in findings:
            if not isinstance(record, Finding):
                raise CrossFindingCorrelationError(
                    "only normalized findings can be correlated")
            if record.program_id != program_id:
                raise CrossFindingCorrelationError(
                    "cross-program finding refused: " + str(record.finding_id))
            if not record.finding_id:
                raise CrossFindingCorrelationError("a finding without an identity "
                                                   "cannot be correlated")
            records.append(record)
        return tuple(records)

    # -- binding --------------------------------------------------------------

    def _bound_nodes(self, record: Finding, graph: Any) -> Tuple[str, ...]:
        """The surface node identities this finding explicitly references."""
        references = set(record.evidence_refs) | set(record.supporting_evidence)
        bound = set()
        for node in graph.nodes:
            if (node.evidence_reference in references
                    or node.provenance_reference in references
                    or node.identity in references
                    or (record.asset and node.identity == record.asset)):
                bound.add(node.identity)
        return tuple(sorted(bound))

    # -- relations ------------------------------------------------------------

    def _edge_relationships(self, records: Sequence[Finding],
                            bindings: dict, graph: Any) -> List[FindingRelationship]:
        """Relations carried by the surface's own typed edges."""
        by_id = {record.finding_id: record for record in records}
        found: List[FindingRelationship] = []
        for edge in graph.edges:
            # The edge's own direction is the direction of the relation: the
            # finding bound to ``edge.source`` is the source of the relation.
            source_id = self._finding_bound_to(bindings, edge.source)
            target_id = self._finding_bound_to(bindings, edge.target)
            if source_id is None or target_id is None or source_id == target_id:
                continue
            found.append(self._relationship(
                program_id=graph.program_id,
                source=by_id[source_id], target=by_id[target_id],
                relation=edge.relation,
                evidence_reference=edge.evidence_reference,
                provenance_reference=edge.provenance_reference,
                rationale=("the surface records an evidenced '"
                           + edge.relation + "' relation between the "
                           "components these two findings observed"),
            ))
        return found

    def _pattern_relationships(self, records: Sequence[Finding],
                               bindings: dict, graph: Any) -> List[FindingRelationship]:
        """Relations carried by the existing conjunctive pattern correlator."""
        from agent.research_intelligence_core import correlate as correlate_patterns

        by_id = {record.finding_id: record for record in records}
        found: List[FindingRelationship] = []
        for correlation in correlate_patterns(graph):
            covered = {}
            for identity in correlation.node_identities:
                finding_id = self._finding_bound_to(bindings, identity)
                if finding_id is not None:
                    covered.setdefault(finding_id, []).append(identity)
            if len(covered) < 2:
                continue
            ordered = sorted(covered)
            for first, second in zip(ordered, ordered[1:]):
                evidence = tuple(sorted(correlation.evidence_references))
                found.append(self._relationship(
                    program_id=graph.program_id,
                    source=by_id[first], target=by_id[second],
                    relation=correlation.pattern,
                    evidence_reference=evidence[0] if evidence else "",
                    provenance_reference=evidence[0] if evidence else "",
                    extra_evidence=evidence,
                    rationale=("the conjunctive pattern '"
                               + correlation.pattern + "' is complete over the "
                               "components these two findings observed"),
                ))
        return found

    def _finding_bound_to(self, bindings: dict, identity: str) -> Optional[str]:
        """The finding that references a node identity, if exactly one does."""
        matches = [finding_id for finding_id, bound in bindings.items()
                   if identity in bound]
        if len(matches) != 1:
            # No finding, or an ambiguous one: an ambiguous binding establishes
            # nothing, because the relation would not be attributable.
            return None
        return matches[0]

    def _relationship(self, *, program_id: str, source: Finding, target: Finding,
                      relation: str, evidence_reference: str,
                      provenance_reference: str, rationale: str,
                      extra_evidence: Tuple[str, ...] = ()) -> FindingRelationship:
        references = set(extra_evidence)
        if evidence_reference:
            references.add(evidence_reference)
        corroborating = (set(source.evidence_refs) | set(source.supporting_evidence)
                         | set(target.evidence_refs) | set(target.supporting_evidence))
        basis = (RELATIONSHIP_BASIS_OBSERVED
                 if references & corroborating else RELATIONSHIP_BASIS_INFERRED)
        evidence = tuple(sorted(references))
        identifier = "rel-" + hashlib.sha256("|".join((
            program_id, source.finding_id, target.finding_id, relation, basis,
            *evidence)).encode("utf-8")).hexdigest()[:16]
        return FindingRelationship(
            relationship_id=identifier,
            program_id=program_id,
            source_finding_id=source.finding_id,
            target_finding_id=target.finding_id,
            relation=relation,
            basis=basis,
            evidence_references=evidence,
            provenance_references=(provenance_reference,) if provenance_reference else (),
            rationale=rationale,
            actionable=basis == RELATIONSHIP_BASIS_OBSERVED,
        )

    def _deduplicate(self, relationships: List[FindingRelationship]
                     ) -> Tuple[FindingRelationship, ...]:
        unique = {item.relationship_id: item for item in relationships}
        return tuple(sorted(unique.values(),
                            key=lambda item: (item.source_finding_id,
                                              item.target_finding_id,
                                              item.relation,
                                              item.relationship_id)))

    # -- gaps -----------------------------------------------------------------

    def _gaps(self, records: Sequence[Finding], bindings: dict,
              relationships: Tuple[FindingRelationship, ...]
              ) -> Tuple[FindingRelationshipGap, ...]:
        gaps: List[FindingRelationshipGap] = []
        related = set()
        for item in relationships:
            related.add((item.source_finding_id, item.target_finding_id))
            related.add((item.target_finding_id, item.source_finding_id))

        for record in records:
            if not bindings.get(record.finding_id):
                gaps.append(FindingRelationshipGap(
                    gap_id=self._gap_id(record.program_id, (record.finding_id,),
                                        "the finding references no evidenced "
                                        "surface observation"),
                    program_id=record.program_id,
                    finding_ids=(record.finding_id,),
                    reason=("the finding references no evidenced surface "
                            "observation, so it cannot be related to another "
                            "finding"),
                    missing_evidence=("a surface observation carrying the "
                                      "finding's own evidence reference",),
                ))

        ordered = sorted(records, key=lambda item: item.finding_id)
        for first, second in zip(ordered, ordered[1:]):
            if (first.finding_id, second.finding_id) in related:
                continue
            if not bindings.get(first.finding_id) or not bindings.get(second.finding_id):
                continue
            gaps.append(FindingRelationshipGap(
                gap_id=self._gap_id(first.program_id,
                                    (first.finding_id, second.finding_id),
                                    "no evidenced transition between the findings"),
                program_id=first.program_id,
                finding_ids=(first.finding_id, second.finding_id),
                reason=("no evidenced transition connects these two findings; "
                        "a shared component alone is not a relation"),
                missing_evidence=("an evidenced transition between the "
                                  "components these two findings observed",),
            ))
        return tuple(sorted(gaps, key=lambda item: (item.finding_ids, item.gap_id)))

    @staticmethod
    def _gap_id(program_id: str, finding_ids: Sequence[str], reason: str) -> str:
        return "gap-" + hashlib.sha256("|".join(
            (program_id, *finding_ids, reason)).encode("utf-8")).hexdigest()[:16]


def correlate_findings(findings: Sequence[Finding], graph: Any) -> CrossFindingCorrelation:
    """Correlate distinct findings, recording a refusal instead of raising.

    The strict entry point is
    :meth:`CrossFindingCorrelationIntelligence.correlate`; this convenience
    wrapper turns a typed refusal into an empty, explicitly-refused result so
    a research pipeline reading the result never mistakes a malformed input
    for an absence of relations.
    """
    engine = CrossFindingCorrelationIntelligence()
    try:
        return engine.correlate(findings, graph)
    except CrossFindingCorrelationError as exc:
        program_id = getattr(graph, "program_id", "") or ""
        return CrossFindingCorrelation(program_id=program_id, refusal=str(exc))