"""Research command for the BugBounty-Hunter CLI.

This command exposes the *existing* evidence-bound research boundary
(:mod:`agent.research_loop_boundary`) as ``bbh research boundary``.  It adds
no research engine, no second authorization path and no scope: the parser is
built from the boundary's own argument contract and the parsed arguments are
handed to the boundary's own entry point, so every precondition and every
refusal stays exactly where it was written.

The command is offline and read-only.  It derives research *requirements* from
retained, admitted evidence and then stops; it never issues a request, never
creates an approval, an authorization or an envelope, and never widens scope.
"""

from __future__ import annotations

import argparse


def cmd_research_boundary(args: argparse.Namespace) -> int:
    """Derive evidence-bound research requirements from a pinned snapshot.

    The boundary itself owns the exit codes: ``0`` when the derivation
    succeeded and the boundary stopped, ``2`` when any precondition refused.
    """
    from agent.research_loop_boundary import run_boundary

    return run_boundary(args)


def cmd_research_chain(args: argparse.Namespace) -> int:
    """Run the offline analytical pipeline, then stop.

    ``admitted retained evidence → normalization → cross-finding correlation →
    chain hypothesis construction``.  Nothing here issues a request, creates an
    authorization or changes a campaign outcome; every precondition is the
    boundary's own, so a refusal is the boundary's refusal.

    With ``--artifact-root`` the result is also persisted as a durable chain
    artifact (one atomic JSON record, digest-addressed) and the artifact id is
    printed, so the derivation can be reloaded later without re-running it.
    """
    import json
    import sys
    import time

    from agent.chain_pipeline import ChainPipelineError, derive_chain_pipeline
    from agent.observed_link_consumer import ObservedLinkConsumerError
    from agent.observed_link_research import ObservedLinkResearchContext
    from agent.observed_links import ObservedLinkStore
    from agent.offline_research_presentation import ActiveContext
    from agent.offline_snapshots import OperationBinding, SnapshotStore, SnapshotError

    # The same failure set the boundary refuses on: an invalid or unavailable
    # pinned input, and nothing else.  ``derive_chain_pipeline`` wraps the
    # boundary's own violation as a ``ChainPipelineError``, so one refusal line
    # covers both.
    try:
        designation = OperationBinding.designate(
            operation_id=args.operation_id,
            expected_program_id=args.program_id,
            expected_platform=args.platform,
            expected_snapshot_id=args.snapshot_id,
            expected_scope_fingerprint=args.scope_fingerprint)
        source = ObservedLinkResearchContext(
            program_id=args.program_id,
            expected_source_result_id=args.source_result_id,
            expected_source_result_digest=args.source_result_digest,
            source_url=args.source_url)
        store = SnapshotStore(args.snapshot_root)
        active = ActiveContext.resolve(store, designation)
        validator = active._private_validator()

        # The same two replay producers the boundary exposes, reached only when
        # a retained repository is named.  No record is admitted here.
        artifacts, recorded = (), ()
        if args.evidence_repository:
            from agent.research_loop_boundary import (
                _admitted_recorded_structure, _admitted_semantic_artifacts,
            )
            artifacts = _admitted_semantic_artifacts(
                evidence_repository=args.evidence_repository,
                program_id=args.program_id,
                scope_fingerprint=active.snapshot.scope_fingerprint,
                snapshot_id=active.snapshot.snapshot_id,
                declaration_root=args.declaration_root)
            if args.derive_recorded_structure:
                recorded = _admitted_recorded_structure(
                    evidence_repository=args.evidence_repository,
                    program_id=args.program_id,
                    scope_fingerprint=active.snapshot.scope_fingerprint,
                    snapshot_id=active.snapshot.snapshot_id)

        result = derive_chain_pipeline(
            active_context=active, program_id=args.program_id, sources=(source,),
            snapshot_store=store,
            observed_link_store=ObservedLinkStore(args.observed_link_root),
            scope_validator=validator, operation_id=args.operation_id,
            semantic_artifacts=artifacts, recorded_structure=recorded,
            surface_policy=args.surface_policy)
    except (ChainPipelineError, SnapshotError, ObservedLinkConsumerError,
            ValueError, OSError, RecursionError):
        # Never echo untrusted records, filesystem paths, or source URL values.
        sys.stderr.write("Evidence-bound research refused: invalid or unavailable "
                         "pinned input.\n")
        return 2

    payload = {"schema_version": "bbh-research-chain-presentation-v1",
               "chain_pipeline": result.to_dict(),
               "semantic_artifact_ids": [item.artifact_id for item in artifacts]}

    artifact_root = getattr(args, "artifact_root", "") or ""
    if artifact_root:
        # Persist the derivation, then re-read it back *through the store's
        # own loader*: a saved artifact that cannot be reloaded is not a
        # saved artifact.  A store failure refuses the whole command rather
        # than reporting a derivation whose durable record is missing.
        from agent.chain_artifacts import ChainArtifactStore

        store = ChainArtifactStore(artifact_root)
        try:
            artifact = store.save(
                result=result.to_dict(),
                provenance={
                    "source_evidence_references": [
                        item.artifact_id for item in artifacts],
                    "snapshot_id": result.snapshot_id,
                    "scope_fingerprint": result.scope_fingerprint,
                    "surface_id": result.surface_id,
                    "boundary": "STOP",
                },
                produced_by={
                    "entrypoint": "bbh research chain",
                    "program_id": args.program_id,
                    "operation_id": args.operation_id,
                    "invocation_epoch": int(time.time()),
                },
                operation_id=args.operation_id,
                created_epoch=int(time.time()))
            reloaded = store.load(artifact.artifact_id)
        except Exception as exc:  # noqa: BLE001 - a store failure is a refusal
            sys.stderr.write("Chain artifact refused: %s\n" % exc)
            return 2
        payload["chain_artifact"] = {
            "artifact_id": reloaded.artifact_id,
            "root": str(store.root),
            "validation_status": reloaded.validation_status,
            "content_digest": reloaded.content_digest,
            "reload_verified": True,
            "verified_finding": False,
        }
    sys.stdout.write(json.dumps(payload, sort_keys=True, separators=(",", ":"),
                                ensure_ascii=True, allow_nan=False) + "\n")
    return 0


def cmd_research_chain_artifact(args: argparse.Namespace) -> int:
    """Reload a persisted chain artifact (offline, read-only).

    ``--artifact-id`` loads one record and prints it; without it the store's
    own summary is printed.  A record that cannot be verified is a refusal,
    never a repaired one -- this is the reload half of the persistence
    contract, and it is the only way an artifact's provenance and validation
    status survive to be read.
    """
    import json
    import sys

    from agent.chain_artifacts import ChainArtifactError, ChainArtifactStore

    store = ChainArtifactStore(args.artifact_root)
    if getattr(args, "artifact_id", ""):
        try:
            artifact = store.load(args.artifact_id)
        except ChainArtifactError as exc:
            sys.stderr.write("Chain artifact refused: %s\n" % exc)
            return 2
        payload = {"schema_version": "bbh-research-chain-artifact-v1",
                   "artifact": artifact.to_dict(),
                   "verified_finding": False}
        sys.stdout.write(json.dumps(payload, sort_keys=True,
                                    separators=(",", ":"),
                                    ensure_ascii=True,
                                    allow_nan=False) + "\n")
        return 0
    payload = {"schema_version": "bbh-research-chain-artifact-v1",
               "status": store.status(),
               "artifacts": [a.to_dict() for a in store.list_all()],
               "verified_finding": False}
    sys.stdout.write(json.dumps(payload, sort_keys=True, separators=(",", ":"),
                                ensure_ascii=True, allow_nan=False) + "\n")
    return 0


def build_research_parser(subparsers) -> None:
    """Build the ``research`` command group."""
    from agent.research_loop_boundary import build_boundary_parser

    research_parser = subparsers.add_parser(
        "research",
        help="Offline, evidence-bound research surfaces (read-only)",
        description=(
            "Offline research surfaces derived from retained, admitted evidence.\n\n"
            "Every command in this group is read-only and offline: it derives\n"
            "research requirements and stops.  It never issues a request, never\n"
            "creates an approval, authorization or envelope, and never widens\n"
            "scope.  A missing or invalid pinned input fails closed."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    research_subparsers = research_parser.add_subparsers(
        dest="research_command", required=True,
        help="research surface to derive")

    boundary_parser = research_subparsers.add_parser(
        "boundary",
        help="Derive evidence-bound research requirements from a pinned snapshot",
        description=(
            "Derive research requirements from a pinned offline snapshot.\n\n"
            "Prerequisites, all of which the boundary checks and refuses without:\n"
            "  --snapshot-root          directory holding the persisted scope snapshot\n"
            "  --observed-link-root     directory holding retained observed-link records\n"
            "  --operation-id           the operation binding the derivation runs under\n"
            "  --program-id             the program the snapshot and evidence belong to\n"
            "  --platform               the platform the snapshot was pinned against\n"
            "  --snapshot-id            the pinned snapshot identity\n"
            "  --scope-fingerprint      the pinned scope fingerprint\n"
            "  --source-result-id       the retained source result the derivation reads\n"
            "  --source-result-digest   the retained source result digest\n"
            "  --source-url             the retained source URL\n\n"
            "Only records already retained under a pinned snapshot are admissible.\n"
            "Historical probe JSON is not trusted evidence and is refused here the\n"
            "same way it is refused everywhere else."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    build_boundary_parser(boundary_parser)
    boundary_parser.set_defaults(func=cmd_research_boundary)

    chain_parser = research_subparsers.add_parser(
        "chain",
        help="Run the offline chain pipeline over admissible retained evidence",
        description=(
            "Run the offline analytical pipeline and stop.\n\n"
            "  admitted retained evidence\n"
            "    → canonical Finding normalization\n"
            "    → cross-finding correlation\n"
            "    → chain hypothesis construction\n\n"
            "Prerequisites are the same pinned inputs as `research boundary`, plus\n"
            "an optional retained Phase 31 evidence repository to replay.\n"
            "Every precondition is enforced by the same boundary; a failed\n"
            "precondition exits non-zero with no partial output.\n\n"
            "A chain is a research hypothesis, never permission to execute.\n"
            "It issues no request, creates no authorization and changes no\n"
            "campaign outcome."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    for name in ("snapshot-root", "observed-link-root", "operation-id", "program-id",
                 "platform", "snapshot-id", "scope-fingerprint", "source-result-id",
                 "source-result-digest", "source-url"):
        chain_parser.add_argument("--" + name, required=True)
    chain_parser.add_argument("--evidence-repository",
                              help="retained Phase 31 evidence repository to replay as "
                                   "RECORDED_EVIDENCE semantics")
    chain_parser.add_argument("--declaration-root",
                              help="directory of persisted operator-declared duplicate "
                                   "bindings to replay; a declaration is never "
                                   "inferred from a record")
    chain_parser.add_argument("--derive-recorded-structure", action="store_true",
                              help="project the admitted records onto the surface as "
                                   "request_representation structural facts")
    chain_parser.add_argument("--surface-policy", default="retain-all-v1",
                             help="select the navigable research surface")
    chain_parser.add_argument("--artifact-root",
                              help="persist the derived result as a durable "
                                   "chain artifact under this directory (one "
                                   "atomic, digest-addressed JSON record) and "
                                   "print its artifact id; the artifact is "
                                   "reloaded through the store's own loader "
                                   "before the command reports success")
    chain_parser.set_defaults(func=cmd_research_chain)

    artifact_parser = research_subparsers.add_parser(
        "chain-artifact",
        help="Reload a persisted chain artifact (offline, read-only)",
        description=(
            "Reload a chain artifact the chain pipeline persisted.\n\n"
            "  bbh research chain-artifact --artifact-root DIR\n"
            "  bbh research chain-artifact --artifact-root DIR --artifact-id chain-…\n\n"
            "A record whose content no longer matches its digest is refused.\n"
            "An artifact is a hypothesis record: reloading it restores the "
            "derivation, its provenance and its validation status, and it "
            "never asserts a verified finding."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    artifact_parser.add_argument("--artifact-root", required=True,
                                help="directory holding persisted chain artifacts")
    artifact_parser.add_argument("--artifact-id", default="",
                                help="one artifact to reload; default: the "
                                     "store's summary of every artifact")
    artifact_parser.set_defaults(func=cmd_research_chain_artifact)
