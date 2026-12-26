"""The offline analytical pipeline: admitted evidence to chain hypotheses.

One supported path runs the existing analytical sequence end to end:

    admitted retained evidence
       → canonical Finding normalization    (agent.finding_normalizer)
       → cross-finding correlation          (agent.evidence_correlation)
       → chain hypothesis construction      (agent.chain_builder)
       → deterministic, auditable result artifact

WHAT THIS MODULE IS.

A single read-only derivation.  It owns no state, publishes nothing, and adds
no engine: the three analytical operations below are the modules that already
exist, called in sequence.  Every precondition and every admission check is
the canonical one, enforced by ``ResearchLoopBoundary`` itself -- this module
constructs the same boundary the CLI already exposes and refuses whatever it
refuses.  No check is duplicated and none is weakened.

WHAT IT READS.

* ``SnapshotStore`` -- the pinned scope snapshot and operation binding.
* ``ObservedLinkStore`` -- the retained observed-link records.
* ``ResearchStateRepository`` -- the admitted Phase 31 external evidence
  records, replayed through the existing producer.

WHAT IT WRITES.

Nothing.  It returns a ``ChainPipelineResult``.  Persistence is deliberately
not part of this module: no existing store holds a chain artifact, and adding
one would require a campaign-state or cross-engine decision that the operator
has not made (see the accompanying report).

WHAT IT NEVER DOES.

Issues a request, opens a socket, needs a credential, creates or infers an
authorization, modifies a frozen artifact, or changes a campaign's outcome.
Its own module-level imports are analytical only -- the graph, correlator and
builder are imported inside the functions that use them.  Note the precise
reachability statement, because a looser one would be false: an AST
import-graph walk from this module reaches the *same* execution and control
modules as the pre-existing ``research_loop_boundary`` it must reuse for its
preconditions, and nothing beyond them.  That inheritance is proved equal by
``tests/test_chain_pipeline.py``; what this module guarantees is that it
constructs and invokes none of them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Optional, Sequence, Tuple

from agent.finding_normalizer import normalize_finding
from agent.offline_research_presentation import ActiveContext
from agent.research_loop_boundary import (
    SURFACE_POLICY_RETAIN_ALL, BoundaryViolation, derive_evidence_bound_research,
)
from models.finding import Finding

if TYPE_CHECKING:
    from agent.chain_builder import ChainBuildResult  # noqa: F401

__all__ = [
    "ChainPipelineError", "ChainPipelineResult", "derive_chain_pipeline",
]

CHAIN_PIPELINE_SCHEMA_VERSION = "bbh-chain-pipeline-v1"


class ChainPipelineError(ValueError):
    """A pipeline precondition refused.  Fail-closed, no partial result."""


@dataclass(frozen=True)
class ChainPipelineResult:
    """The deterministic, auditable output of the offline pipeline.

    ``program_id``, ``scope_fingerprint`` and ``snapshot_id`` pin the context
    the pipeline ran under.  ``surface_id`` is the identity of the derived
    surface the analysis ran over, so a replay can prove it read the same one.
    ``chains`` are hypothesis artifacts only.
    """

    program_id: str
    scope_fingerprint: str
    snapshot_id: str
    surface_id: str
    findings: Tuple[Finding, ...] = ()
    relationships: Tuple[Tuple[str, ...], ...] = ()
    gaps: Tuple[Tuple[str, ...], ...] = ()
    partials: Tuple[Tuple[str, ...], ...] = ()
    chains: Tuple[Any, ...] = ()
    refusal: str = ""
    authorization_implied: bool = False
    boundary: str = "STOP"

    def to_dict(self) -> dict:
        return {
            "schema_version": CHAIN_PIPELINE_SCHEMA_VERSION,
            "program_id": self.program_id,
            "scope_fingerprint": self.scope_fingerprint,
            "snapshot_id": self.snapshot_id,
            "surface_id": self.surface_id,
            "finding_count": len(self.findings),
            "findings": [item.to_dict() for item in self.findings],
            "relationships": [list(item) for item in self.relationships],
            "gaps": [list(item) for item in self.gaps],
            "partials": [dict(item) for item in self.partials],
            "chains": [item.to_dict() for item in self.chains],
            "refusal": self.refusal,
            "authorization_implied": self.authorization_implied,
            "boundary": self.boundary,
        }


def _project_graph(program_id: str, surface: Any) -> Any:
    """Project the provenance-bound surface onto the existing attack-surface graph.

    A node's evidence reference is its canonical ``source_reference_id`` and
    its provenance reference is its evidence class and origin, both carried by
    the observation itself.  The provenance-bound surface records no typed
    transitions between nodes, so no edges are projected: inventing one would
    fabricate a transition.
    """
    from agent.attack_surface_intelligence import SurfaceObservation, build_graph

    nodes = tuple(
        SurfaceObservation(
            program_id=program_id,
            node_type=observation.node_type,
            identity=observation.identity,
            evidence_reference=observation.source_reference_id,
            provenance_reference=(
                observation.evidence_class + "/" + observation.evidence_origin),
        )
        for observation in surface.trusted_observations
        + surface.structural_observations
    )
    return build_graph(program_id, nodes, ())


def derive_chain_pipeline(*, active_context: ActiveContext, program_id: str,
                          sources: Sequence[Any],
                          snapshot_store: Any, observed_link_store: Any,
                          scope_validator: Any, operation_id: str,
                          evidence_repository: Optional[str] = None,
                          declaration_root: Optional[str] = None,
                          semantic_artifacts: Sequence[Any] = (),
                          recorded_structure: Sequence[Any] = (),
                          summary_store: Optional[Any] = None,
                          binding_store: Optional[Any] = None,
                          surface_policy: str = SURFACE_POLICY_RETAIN_ALL,
                          ) -> ChainPipelineResult:
    """Run the offline analytical pipeline under the canonical boundary.

    Step 1 enforces every precondition through ``ResearchLoopBoundary``, which
    is the same gate the supported research command uses.  The remaining steps
    run the existing analytical modules over the retained evidence, in order.
    Any refusal is reported, never partially served.
    """
    from agent.chain_builder import build_chain
    from agent.finding_normalizer import normalize_finding

    from agent.chain_builder import build_chain
    from agent.evidence_correlation import correlate_findings
    from agent.passive_observation_inventory import build_passive_summary
    from agent.semantic_evidence_binding import build_semantic_surface

    try:
        boundary_result = derive_evidence_bound_research(
            active_context=active_context, program_id=program_id, sources=sources,
            snapshot_store=snapshot_store, observed_link_store=observed_link_store,
            scope_validator=scope_validator, operation_id=operation_id,
            semantic_artifacts=semantic_artifacts,
            recorded_structure=recorded_structure,
            summary_store=summary_store, binding_store=binding_store,
            surface_policy=surface_policy)
    except BoundaryViolation as violation:
        raise ChainPipelineError(str(violation)) from violation

    # The surface is re-derived from the same immutable inputs the boundary
    # read, and its identity must match the one the boundary produced: one
    # derivation, one identity.
    summary = build_passive_summary(
        active_context=active_context, observed_link_store=observed_link_store,
        sources=sources, surface_policy=surface_policy)
    surface = build_semantic_surface(active_context=active_context, summary=summary,
                                     semantic_artifacts=tuple(semantic_artifacts),
                                     recorded_structure=tuple(recorded_structure))
    if surface.surface_id != boundary_result.surface_id:
        raise ChainPipelineError("analysis surface is not the boundary surface")

    findings = tuple(normalize_finding(artifact)
                     for artifact in semantic_artifacts)
    graph = _project_graph(active_context.snapshot.program_id, surface)

    correlation = correlate_findings(findings, graph)
    if correlation.refusal:
        return ChainPipelineResult(
            program_id=program_id,
            scope_fingerprint=active_context.snapshot.scope_fingerprint,
            snapshot_id=active_context.snapshot.snapshot_id,
            surface_id=surface.surface_id,
            refusal=correlation.refusal,
        )

    build_result = build_chain(findings=findings, correlation=correlation,
                               graph=graph)
    return ChainPipelineResult(
        program_id=program_id,
        scope_fingerprint=active_context.snapshot.scope_fingerprint,
        snapshot_id=active_context.snapshot.snapshot_id,
        surface_id=surface.surface_id,
        findings=findings,
        relationships=tuple(_relationship_row(item)
                            for item in correlation.relationships),
        gaps=tuple(_gap_row(item) for item in correlation.gaps),
        partials=tuple(build_result.partials),
        chains=tuple(build_result.chains),
        refusal=build_result.refusal,
    )


def _relationship_row(item: Any) -> Tuple[str, ...]:
    return (item.source_finding_id, item.target_finding_id, item.relation,
            item.basis, ",".join(item.evidence_references)
            if item.evidence_references else "")


def _gap_row(item: Any) -> Tuple[str, ...]:
    return (",".join(item.finding_ids), item.reason,
            ",".join(item.missing_evidence)
            if item.missing_evidence else "")
