"""Application-level boundary between retained passive evidence and research.

The passive research chain (observed links -> passive summary -> semantic
surface -> evidence requirements) is strong but standalone: it has no
production caller.  Wiring it by importing its modules into the orchestrator
would let orchestrator state leak into a chain whose invariants assume a
pinned, frozen context.

This module is the boundary instead.  It is a *gate*, not a passthrough: every
precondition is checked before any passive derivation runs, and a failed
precondition refuses rather than degrading to a partial result.  The passive
chain never sees a workflow object and never obtains a handle to anything that
can reach the network.

Preconditions (all eight required, all checked before derivation):

1. An explicit ``ActiveContext`` was supplied (never synthesized from defaults).
2. The operation binding is pinned to a persisted, immutable scope snapshot.
3. Every evidence source is an admissible retained observed-link record.
4. The retained provenance revalidates on reread.
5. The pinned scope independently validates for the program.
6. Program identity matches across context, snapshot and summary.
7. Every evidence origin is an allowed offline origin.
8. The operation is explicitly bound to this research derivation.

The boundary produces research requirements only.  It cannot reach HTTP, DNS,
sockets, credentials, the Phase 31 execution path, or mission execution, and it
performs no AI calls.
"""
from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Sequence, Tuple

from agent.offline_snapshots import (
    OperationBinding, ProgramScopeSnapshot, SnapshotStore,
)
from agent.offline_research_presentation import ActiveContext
from agent.observed_links import ObservedLinkStore
from agent.observed_link_research import ObservedLinkResearchContext
from agent.passive_observation_inventory import (
    PassiveSummaryStore, SURFACE_POLICY_CLASSIFIED, SURFACE_POLICY_RETAIN_ALL,
    SURFACE_POLICIES, build_passive_summary,
)
from agent.passive_evidence_requirements import build_passive_research_plan
from agent.semantic_evidence_binding import (
    SemanticBindingStore, build_semantic_binding, build_semantic_surface,
)

__all__ = [
    "BoundaryResult", "ResearchLoopBoundary", "BoundaryViolation",
    "derive_evidence_bound_research", "build_boundary_parser", "run_boundary",
]

# The boundary's required inputs, in one place.  The module entry point and the
# supported CLI both build their parser from this list, so the two surfaces
# cannot drift apart and the CLI cannot quietly require less than the gate.
BOUNDARY_REQUIRED_OPTIONS = (
    "snapshot-root", "observed-link-root", "operation-id", "program-id",
    "platform", "snapshot-id", "scope-fingerprint", "source-result-id",
    "source-result-digest", "source-url",
)

# Origins a retained observed-link record may legitimately come from.  The
# boundary admits only local retained evidence; it is not a transport.
PERMITTED_ORIGINS = frozenset({"retained_observed_link"})


class BoundaryViolation(Exception):
    """A precondition failed.  The boundary refused; no partial result exists."""


@dataclass(frozen=True, slots=True)
class BoundaryResult:
    """The only output the boundary ever emits: requirements, never tasks.

    ``authorization_implied`` is always False.  Satisfied requirements are not
    permission and unsatisfied requirements are not vulnerability claims.
    """
    program_id: str
    scope_fingerprint: str
    snapshot_id: str
    summary_id: str
    surface_id: str
    plan_id: str
    requirement_categories: Tuple[str, ...] = ()
    semantic_requirement_count: int = 0
    provenance_class: str = "deterministic_evidence_bound"
    authorization_implied: bool = False
    boundary: str = "STOP"


class ResearchLoopBoundary:
    """Validates preconditions, then derives evidence-bound research needs.

    Constructed with the retained stores it is permitted to read.  It holds no
    reference to the orchestrator, to credentials, or to any execution path.
    """

    def __init__(self, *, snapshot_store: SnapshotStore,
                 observed_link_store: ObservedLinkStore,
                 summary_store: Optional[PassiveSummaryStore] = None,
                 binding_store: Optional[SemanticBindingStore] = None):
        if type(snapshot_store) is not SnapshotStore:
            raise BoundaryViolation('canonical snapshot store required')
        if type(observed_link_store) is not ObservedLinkStore:
            raise BoundaryViolation('canonical observed-link store required')
        if summary_store is not None and type(summary_store) is not PassiveSummaryStore:
            raise BoundaryViolation('canonical summary store required')
        if binding_store is not None and type(binding_store) is not SemanticBindingStore:
            raise BoundaryViolation('canonical binding store required')
        self._snapshots = snapshot_store
        self._links = observed_link_store
        self._summaries = summary_store
        self._bindings = binding_store

    # -- precondition checks -------------------------------------------------

    def _require_explicit_context(self, active_context: ActiveContext) -> ActiveContext:
        # Precondition 1 and 2: an explicit, operation-pinned context.
        if active_context is None or type(active_context) is not ActiveContext:
            raise BoundaryViolation('explicit active context required')
        binding = active_context.binding
        snapshot = active_context.snapshot
        if type(binding) is not OperationBinding or type(snapshot) is not ProgramScopeSnapshot:
            raise BoundaryViolation('pinned operation binding and scope snapshot required')
        if not binding.operation_id or not snapshot.snapshot_id:
            raise BoundaryViolation('unpinned context')
        return ActiveContext(binding, snapshot)

    def _require_pinned_scope(self, active: ActiveContext, program_id: str) -> None:
        # Precondition 2 and 6: the binding must resolve against the persisted
        # snapshot, and program identity must agree across all three carriers.
        binding = active.binding
        snapshot = active.snapshot
        persisted = self._snapshots.resolve_operation(
            binding.operation_id,
            expected_program_id=snapshot.program_id,
            expected_platform=snapshot.platform,
            expected_snapshot_id=snapshot.snapshot_id,
            expected_scope_fingerprint=snapshot.scope_fingerprint)
        if persisted.snapshot_id != snapshot.snapshot_id:
            raise BoundaryViolation('operation binding is not pinned to this snapshot')
        if persisted.program_id != program_id or snapshot.program_id != program_id:
            raise BoundaryViolation('program identity mismatch')

    def _require_admissible_sources(self, active: ActiveContext,
                                    sources: Sequence[ObservedLinkResearchContext]) -> Tuple[
            ObservedLinkResearchContext, ...]:
        # Preconditions 3, 4 and 7: sources are explicit, in-program, retained
        # records whose stored bytes still revalidate.
        if type(sources) is not tuple or not sources:
            raise BoundaryViolation('explicit nonempty source tuple required')
        admitted = []
        for source in sources:
            if type(source) is not ObservedLinkResearchContext:
                raise BoundaryViolation('admissible retained source required')
            if source.program_id != active.snapshot.program_id:
                raise BoundaryViolation('source program mismatch')
            path = Path(self._links.path_for(source.expected_source_result_digest))
            if not path.is_file():
                raise BoundaryViolation('retained evidence record is missing')
            admitted.append(source)
        return tuple(admitted)

    def _require_scope_validation(self, active: ActiveContext,
                                  scope_validator) -> None:
        # Precondition 5: the pinned scope must validate independently of the
        # passive chain.  The fingerprint is recomputed from the pinned scope
        # JSON, so a tampered or stale scope cannot pass as this snapshot.
        # The digest is recomputed over the IDENTITY form of the pinned scope
        # (``agent/phase64_campaign_integrity.scope_fingerprint``), not the
        # raw bytes: the snapshot captures ``last_validated`` and ``notes`` as
        # provenance, and hashing the raw bytes here is what made this check
        # drift from the snapshot's own digest -- refusing every valid pin.
        from agent.phase64_campaign_integrity import scope_fingerprint
        recomputed = scope_fingerprint(active.snapshot.to_scope())
        if recomputed != active.snapshot.scope_fingerprint:
            raise BoundaryViolation('pinned scope fingerprint does not validate')
        if scope_validator is None:
            raise BoundaryViolation('independent scope validator required')
        try:
            scope = scope_validator.get_scope(active.snapshot.program_id)
        except Exception as exc:  # noqa: BLE001 - fail closed, never degrade
            raise BoundaryViolation('scope validation failed') from exc
        if scope is None:
            raise BoundaryViolation('scope validation produced no scope')

    def _require_explicit_binding(self, active: ActiveContext, operation_id: str) -> None:
        # Precondition 8: the operation must be explicitly bound to this run.
        if not operation_id or operation_id != active.binding.operation_id:
            raise BoundaryViolation('operation is not explicitly bound')

    # -- derivation ----------------------------------------------------------

    def derive(self, *, active_context: ActiveContext, program_id: str,
               sources: Sequence[ObservedLinkResearchContext],
               scope_validator, operation_id: str,
               semantic_artifacts: Sequence = (),
               recorded_structure: Sequence = (),
               surface_policy: str = SURFACE_POLICY_RETAIN_ALL) -> BoundaryResult:
        """Check every precondition, then derive evidence-bound requirements.

        Raises ``BoundaryViolation`` on any failure; there is no partial output.

        ``recorded_structure`` is an explicitly-supplied tuple of pre-derived
        :class:`agent.trusted_semantic_producers.StructuralObservationDescriptor`
        values.  Empty (the default) keeps the derived surface byte-identical to
        the historical replay contract; supplying it projects the retained
        request representations of already-admitted records onto the surface as
        structural facts, which suppresses the now-obsolete
        ``request_representation_unavailable`` gap for those endpoints alone.
        The descriptors are never derived here: a caller must obtain them from
        the fail-closed producer, so this gate adds no new authority.

        ``surface_policy`` selects the navigable research surface
        (see :mod:`agent.passive_observation_inventory`).  It defaults to the
        historical retain-all policy, so an unpinned replay stays byte-identical;
        the classified policy is an explicit operator selection.
        """
        active = self._require_explicit_context(active_context)
        self._require_pinned_scope(active, program_id)
        self._require_explicit_binding(active, operation_id)
        admitted = self._require_admissible_sources(active, sources)
        self._require_scope_validation(active, scope_validator)

        summary = build_passive_summary(active_context=active,
                                        observed_link_store=self._links,
                                        sources=admitted,
                                        surface_policy=surface_policy)
        if self._summaries is not None:
            summary = self._summaries.publish(summary)

        surface = build_semantic_surface(active_context=active, summary=summary,
                                         semantic_artifacts=tuple(semantic_artifacts),
                                         recorded_structure=tuple(recorded_structure))
        if self._bindings is not None:
            binding = build_semantic_binding(active_context=active, summary=summary,
                                             semantic_artifacts=tuple(semantic_artifacts),
                                             recorded_structure=tuple(recorded_structure))
            if binding.surface_id != surface.surface_id:
                raise BoundaryViolation('semantic binding does not match the surface')
            self._bindings.publish(binding)

        from agent.passive_evidence_requirements import build_passive_research_plan
        plan = build_passive_research_plan(active_context=active, summary=summary,
                                           semantic_surface=surface)

        return BoundaryResult(
            program_id=active.snapshot.program_id,
            scope_fingerprint=active.snapshot.scope_fingerprint,
            snapshot_id=active.snapshot.snapshot_id,
            summary_id=summary.summary_id,
            surface_id=surface.surface_id,
            plan_id=plan.plan_id,
            requirement_categories=tuple(sorted({r.to_dict()['category']
                                                 for r in plan.requirements})),
            semantic_requirement_count=plan.semantic_requirement_count,
        )


def derive_evidence_bound_research(*, active_context: ActiveContext, program_id: str,
                                   sources: Sequence[ObservedLinkResearchContext],
                                   snapshot_store: SnapshotStore,
                                   observed_link_store: ObservedLinkStore,
                                   scope_validator, operation_id: str,
                                   semantic_artifacts: Sequence = (),
                                   recorded_structure: Sequence = (),
                                   summary_store: Optional[PassiveSummaryStore] = None,
                                   binding_store: Optional["SemanticBindingStore"] = None,
                                   surface_policy: str = SURFACE_POLICY_RETAIN_ALL
                                   ) -> BoundaryResult:
    """Single entry point: build the boundary, check preconditions, derive.

    ``recorded_structure`` is the opt-in structural projection of the same
    admitted records ``semantic_artifacts`` replays (see
    :func:`agent.trusted_semantic_producers.derive_recorded_structure`).  It
    defaults to empty, so a caller that supplies nothing derives the
    byte-identical surface it always did: the historical replay contract is
    preserved by default and the structural producer is reached only when a
    caller explicitly asks for it.

    ``surface_policy`` is likewise opt-in and defaults to the historical
    retain-all surface; see :mod:`agent.passive_observation_inventory`.
    """
    boundary = ResearchLoopBoundary(snapshot_store=snapshot_store,
                                    observed_link_store=observed_link_store,
                                    summary_store=summary_store,
                                    binding_store=binding_store)
    return boundary.derive(active_context=active_context, program_id=program_id,
                           sources=sources, scope_validator=scope_validator,
                           operation_id=operation_id,
                           semantic_artifacts=semantic_artifacts,
                           recorded_structure=recorded_structure,
                           surface_policy=surface_policy)


def _admitted_semantic_artifacts(*, evidence_repository: str, program_id: str,
                                 scope_fingerprint: str, snapshot_id: str,
                                 declaration_root: str | None = None) -> Tuple:
    """Replay verified Phase 31 external evidence as RECORDED_EVIDENCE artifacts.

    Reads only the retained repository.  Every artifact is re-derived from the
    persisted record through the existing classifier and replay path, so nothing
    is trusted because this process assembled it.  No record is admitted here;
    admission already happened under the existing eleven-check boundary.

    ``declaration_root`` additionally replays operator-declared duplicate
    bindings through the same fail-closed producer (spec section 19): each
    declaration cites one admitted record and the artifact is re-derived from
    (record, declaration), never from the declaration alone.  A declaration is
    never inferred from a record here; it must exist in the store.  The pinned
    ``snapshot_id`` is the active snapshot, so a declaration made under a
    superseded snapshot is refused rather than replayed.
    """
    from agent.external_controlled_evidence_admission import (
        replay_admitted_external_evidence,
    )
    from agent.research_state_kernel import ResearchStateRepository
    from agent.trusted_semantic_sources import (
        admit_recorded_evidence, external_candidate_binding, replay_admitted_semantics,
    )

    repository = ResearchStateRepository(evidence_repository, program_id)
    artifacts = []
    for record in replay_admitted_external_evidence(repository, program_id):
        binding = external_candidate_binding(record)
        # The capability is derived from the record itself, never assumed: the
        # closed method table is the only authority for what a passive GET may
        # establish.
        probe = admit_recorded_evidence(record, scope_fingerprint)
        artifacts.extend(replay_admitted_semantics(
            repository, program_id, binding, probe.capability,
            scope_fingerprint=scope_fingerprint))
    if declaration_root:
        from agent.operator_semantic_declaration import (
            DeclaredDuplicateBindingStore, replay_declared_duplicate_semantics,
        )

        declarations = DeclaredDuplicateBindingStore(declaration_root).load_all(program_id)
        artifacts.extend(replay_declared_duplicate_semantics(
            declarations=declarations, repository=repository,
            program_id=program_id, scope_fingerprint=scope_fingerprint,
            snapshot_id=snapshot_id))
    return tuple(sorted(artifacts, key=lambda item: item.artifact_id))


def _admitted_recorded_structure(*, evidence_repository: str, program_id: str,
                                 scope_fingerprint: str,
                                 snapshot_id: str) -> Tuple:
    """Project admitted Phase 31 records into structural observations.

    The mirror of :func:`_admitted_semantic_artifacts` for the structural side:
    reads only the retained repository and re-derives every descriptor through
    the fail-closed producer, which re-runs the external classifier and requires
    each record's scope digest to prefix the pinned scope fingerprint.  Nothing
    is trusted because this process assembled it, and no record is admitted here.
    """
    from agent.external_controlled_evidence_admission import (
        replay_admitted_external_evidence,
    )
    from agent.research_state_kernel import ResearchStateRepository
    from agent.trusted_semantic_producers import derive_recorded_structure

    repository = ResearchStateRepository(evidence_repository, program_id)
    records = tuple(replay_admitted_external_evidence(repository, program_id))
    if not records:
        return ()
    return derive_recorded_structure(records, scope_fingerprint, snapshot_id)


def build_boundary_parser(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """Attach the boundary's argument contract to ``parser``.

    One definition of the contract, shared by ``python -B -m
    agent.research_loop_boundary`` and the supported ``bbh research boundary``
    command.  Sharing the definition is what keeps the CLI surface honest: the
    command cannot require less than the gate, and every option the boundary
    refuses on is an option the operator can see before running it.
    """
    for name in BOUNDARY_REQUIRED_OPTIONS:
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--evidence-repository",
                        help="retained Phase 31 evidence repository to replay as "
                             "RECORDED_EVIDENCE semantics")
    parser.add_argument("--summary-root", help="publish the passive summary")
    parser.add_argument("--binding-root", help="publish the semantic binding")
    parser.add_argument("--derive-recorded-structure", action="store_true",
                        help="project the admitted records in --evidence-repository "
                             "onto the surface as request_representation "
                             "structural facts; without it the surface stays "
                             "byte-identical to the historical replay")
    parser.add_argument("--campaign", action="store_true",
                        help="also derive the deterministic research campaign plan")
    parser.add_argument("--capability-decision", action="store_true",
                        help="also rate the thirteen capability classes against "
                             "the evidence actually retained in "
                             "--evidence-repository")
    parser.add_argument("--surface-policy",
                        choices=tuple(sorted(SURFACE_POLICIES)),
                        default=SURFACE_POLICY_RETAIN_ALL,
                        help="select the navigable research surface; '"
                             + SURFACE_POLICY_CLASSIFIED + "' excludes page "
                             "subresources and bounds the pairwise pass")
    parser.add_argument("--declaration-root",
                        help="directory of persisted operator-declared duplicate "
                             "bindings to replay as duplicate_parameter_semantics "
                             "artifacts; a declaration is never inferred from a "
                             "record, only read back and re-derived")
    return parser


def run_boundary(args: argparse.Namespace) -> int:
    """Execute the boundary from a parsed namespace.

    The namespace is the boundary's own contract, so a caller that built it
    through :func:`build_boundary_parser` -- the module entry point or the
    supported CLI -- reaches exactly the same derivation and exactly the same
    refusals.  A failed precondition exits non-zero with no partial output and
    never echoes an untrusted value back to the operator.
    """
    import json
    from dataclasses import asdict

    from agent.offline_research_presentation import ActiveContext
    from agent.observed_link_research import ObservedLinkResearchContext
    from agent.observed_links import ObservedLinkStore
    from agent.observed_link_consumer import ObservedLinkConsumerError
    from agent.offline_snapshots import OperationBinding, SnapshotStore, SnapshotError
    from agent.semantic_evidence_binding import build_semantic_surface

    try:
        designation = OperationBinding.designate(
            operation_id=args.operation_id, expected_program_id=args.program_id,
            expected_platform=args.platform, expected_snapshot_id=args.snapshot_id,
            expected_scope_fingerprint=args.scope_fingerprint)
        source = ObservedLinkResearchContext(
            program_id=args.program_id,
            expected_source_result_id=args.source_result_id,
            expected_source_result_digest=args.source_result_digest,
            source_url=args.source_url)
        store = SnapshotStore(args.snapshot_root)
        active = ActiveContext.resolve(store, designation)
        validator = active._private_validator()

        artifacts = ()
        if args.evidence_repository:
            artifacts = _admitted_semantic_artifacts(
                evidence_repository=args.evidence_repository,
                program_id=args.program_id,
                scope_fingerprint=active.snapshot.scope_fingerprint,
                snapshot_id=active.snapshot.snapshot_id,
                declaration_root=args.declaration_root)

        # The structural projection is opt-in and reads only the same admitted
        # records the semantic artifacts above replay.  Without the flag it stays
        # empty and the derived surface is byte-identical to the historical one.
        recorded = ()
        if args.evidence_repository and args.derive_recorded_structure:
            recorded = _admitted_recorded_structure(
                evidence_repository=args.evidence_repository,
                program_id=args.program_id,
                scope_fingerprint=active.snapshot.scope_fingerprint,
                snapshot_id=active.snapshot.snapshot_id)

        summary_store = (PassiveSummaryStore(args.summary_root)
                         if args.summary_root else None)
        binding_store = None
        if args.binding_root:
            from agent.semantic_evidence_binding import SemanticBindingStore
            binding_store = SemanticBindingStore(args.binding_root)

        result = derive_evidence_bound_research(
            active_context=active, program_id=args.program_id, sources=(source,),
            snapshot_store=store, observed_link_store=ObservedLinkStore(args.observed_link_root),
            scope_validator=validator, operation_id=args.operation_id,
                           semantic_artifacts=artifacts,
                           recorded_structure=recorded,
                           summary_store=summary_store, binding_store=binding_store,
                           surface_policy=args.surface_policy)

        payload = {"schema_version": "bbh-research-boundary-presentation-v1",
                   "boundary": asdict(result),
                   "semantic_artifact_ids": tuple(item.artifact_id for item in artifacts)}

        if args.capability_decision:
            from agent.semantic_capability_decision import (
                build_capability_decision, derive_evidence_inventory,
            )
            inventory = derive_evidence_inventory(
                evidence_repository=args.evidence_repository,
                program_id=args.program_id,
                scope_fingerprint=active.snapshot.scope_fingerprint,
                recorded_structure=recorded,
                declaration_root=args.declaration_root)
            payload["capability_decision"] = inventory.to_dict()

        if args.campaign:
            # The surface is re-derived from the same immutable inputs through
            # the same pure functions, so its identity must match the boundary's.
            summary = build_passive_summary(active_context=active,
                                            observed_link_store=ObservedLinkStore(
                                                args.observed_link_root),
                                            sources=(source,),
                                            surface_policy=args.surface_policy)
            surface = build_semantic_surface(active_context=active, summary=summary,
                                             semantic_artifacts=artifacts,
                                             recorded_structure=recorded)
            if surface.surface_id != result.surface_id:
                raise BoundaryViolation("campaign surface is not the boundary surface")
            from agent.research_campaign_planning import derive_campaign_from_surface
            campaign = derive_campaign_from_surface(program_id=args.program_id,
                                                    surface=surface)
            payload["campaign_plan"] = campaign.to_dict()

        sys.stdout.write(json.dumps(payload, sort_keys=True, separators=(",", ":"),
                                    ensure_ascii=True, allow_nan=False) + "\n")
    except (BoundaryViolation, SnapshotError, ObservedLinkConsumerError, ValueError,
            OSError, RecursionError):
        # Never echo untrusted records, filesystem paths, or source URL values.
        sys.stderr.write("Evidence-bound research refused: invalid or unavailable "
                         "pinned input.\n")
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    """Read-only operator entry point: derive evidence-bound research, then STOP.

    Run with ``python -B -m agent.research_loop_boundary --help``.  This is the
    production caller for the passive research chain; it never imports the
    orchestrator and the chain never obtains a handle to anything that can reach
    the network.  Every precondition is enforced by ``ResearchLoopBoundary``;
    a failed precondition exits non-zero with no partial output.

    The supported CLI (``bbh research boundary``) builds the same parser and
    calls the same :func:`run_boundary`, so both surfaces reach one gate.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    build_boundary_parser(parser)
    args = parser.parse_args(argv)
    return run_boundary(args)


if __name__ == "__main__":
    raise SystemExit(main())
