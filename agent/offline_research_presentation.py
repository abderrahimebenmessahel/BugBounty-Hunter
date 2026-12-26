"""Read-only application entrypoint for operation-pinned offline research.

Run with ``python -B -m agent.offline_research_presentation --help``. Capture and
binding are separate explicit SnapshotStore writes; this entrypoint only replays.
No settings, orchestration, provider, mission or execution constructor is needed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass

from agent.offline_snapshots import (
    OperationBinding, ProgramScopeSnapshot, SnapshotError, SnapshotStore,
    SnapshotValidationError,
)
from agent.observed_link_consumer import ObservedLinkConsumerError
from agent.observed_link_research import (
    OfflineObservedLinkResearch, ObservedLinkResearchContext,
    ObservedLinkResearchResult,
)
from agent.observed_links import MAX_SERIALIZED_RECORD_BYTES, ObservedLinkStore
from scope_validator import ScopeValidator

PRESENTATION_VERSION = "operation-pinned-research-presentation-v1"
# Canonical evidence may occupy 4 MiB. Classification references add <128 KiB
# for 256 observations; 1 MiB headroom covers the bounded context envelope.
MAX_PRESENTATION_BYTES = MAX_SERIALIZED_RECORD_BYTES + 1024 * 1024


@dataclass(frozen=True, slots=True)
class ActiveContext:
    """Immutable operation-local interpretation, never execution permission."""

    binding: OperationBinding
    snapshot: ProgramScopeSnapshot

    def __post_init__(self) -> None:
        if (type(self.binding) is not OperationBinding
                or type(self.snapshot) is not ProgramScopeSnapshot):
            raise SnapshotValidationError("canonical context records required")
        binding = OperationBinding(self.binding.payload_json)
        snapshot = ProgramScopeSnapshot(self.snapshot.payload_json)
        if (binding.expected_program_id != snapshot.program_id
                or binding.expected_platform != snapshot.platform
                or binding.expected_snapshot_id != snapshot.snapshot_id
                or binding.expected_scope_fingerprint != snapshot.scope_fingerprint):
            raise SnapshotValidationError("active context binding mismatch")

    @classmethod
    def resolve(cls, store: SnapshotStore, designation: OperationBinding) -> ActiveContext:
        if type(store) is not SnapshotStore or type(designation) is not OperationBinding:
            raise SnapshotValidationError("snapshot store and explicit designation required")
        snapshot = store.resolve_operation(
            designation.operation_id,
            expected_program_id=designation.expected_program_id,
            expected_platform=designation.expected_platform,
            expected_snapshot_id=designation.expected_snapshot_id,
            expected_scope_fingerprint=designation.expected_scope_fingerprint,
        )
        return cls(designation, snapshot)

    def _private_validator(self) -> ScopeValidator:
        validator = ScopeValidator()
        validator.load_scope(self.snapshot.to_scope())
        return validator

    def to_dict(self) -> dict:
        snapshot = self.snapshot.to_dict()
        return {
            "operation_binding": self.binding.to_dict(),
            "snapshot_id": snapshot["snapshot_id"],
            "snapshot_version": snapshot["snapshot_version"],
            "policy_version": snapshot["policy_version"],
            "program_id": snapshot["program_id"],
            "platform": snapshot["platform"],
            "scope_fingerprint": snapshot["scope_fingerprint"],
            "semantics_version": snapshot["scope"]["semantics_version"],
            "origin": snapshot["origin"],
        }


@dataclass(frozen=True, slots=True)
class OfflineResearchPresentation:
    """Context envelope around the existing canonical immutable research result."""

    active_context: ActiveContext
    source_identity: ObservedLinkResearchContext
    research_result: ObservedLinkResearchResult

    def __post_init__(self) -> None:
        if (type(self.active_context) is not ActiveContext
                or type(self.source_identity) is not ObservedLinkResearchContext
                or type(self.research_result) is not ObservedLinkResearchResult):
            raise SnapshotValidationError("canonical presentation records required")
        evidence = self.research_result.source_evidence
        snapshot = self.active_context.snapshot
        source = self.source_identity
        if (source.program_id != snapshot.program_id
                or evidence.program_id != snapshot.program_id
                or evidence.scope_fingerprint != snapshot.scope_fingerprint
                or evidence.source_result_id != source.expected_source_result_id
                or evidence.source_result_digest != source.expected_source_result_digest
                or evidence.source_url_digest != hashlib.sha256(
                    source.source_url.encode("utf-8")).hexdigest()):
            raise SnapshotValidationError("presentation provenance mismatch")

    def to_dict(self) -> dict:
        return {
            "presentation_version": PRESENTATION_VERSION,
            "context": self.active_context.to_dict(),
            "source_identity": {
                "source_result_id": self.source_identity.expected_source_result_id,
                "source_result_digest": self.source_identity.expected_source_result_digest,
                "source_url_digest": self.research_result.source_evidence.source_url_digest,
            },
            "research": self.research_result.to_dict(),
        }

    def to_json(self) -> str:
        text = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False)
        if len(text.encode("utf-8")) > MAX_PRESENTATION_BYTES:
            raise SnapshotValidationError("presentation exceeds output budget")
        return text


def present_offline_research(
    *, snapshot_store: SnapshotStore, designation: OperationBinding,
    observed_link_store: ObservedLinkStore, source: ObservedLinkResearchContext,
) -> OfflineResearchPresentation:
    """Resolve exact context, independently validate source, classify, return, STOP."""
    active = ActiveContext.resolve(snapshot_store, designation)
    if (type(source) is not ObservedLinkResearchContext
            or source.program_id != active.snapshot.program_id):
        raise SnapshotValidationError("independent source program mismatch")
    result = OfflineObservedLinkResearch(observed_link_store).classify(
        source.expected_source_result_digest, context=source,
        scope_validator=active._private_validator(),
    )
    presentation = OfflineResearchPresentation(active, source, result)
    presentation.to_json()  # Enforce the same output budget for API and CLI callers.
    return presentation


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("snapshot-root", "observed-link-root", "operation-id", "program-id",
                 "platform", "snapshot-id", "scope-fingerprint", "source-result-id",
                 "source-result-digest", "source-url"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    try:
        designation = OperationBinding.designate(
            operation_id=args.operation_id, expected_program_id=args.program_id,
            expected_platform=args.platform, expected_snapshot_id=args.snapshot_id,
            expected_scope_fingerprint=args.scope_fingerprint,
        )
        source = ObservedLinkResearchContext(
            program_id=args.program_id, expected_source_result_id=args.source_result_id,
            expected_source_result_digest=args.source_result_digest,
            source_url=args.source_url,
        )
        result = present_offline_research(
            snapshot_store=SnapshotStore(args.snapshot_root), designation=designation,
            observed_link_store=ObservedLinkStore(args.observed_link_root), source=source,
        )
        sys.stdout.write(result.to_json() + "\n")
    except (SnapshotError, ObservedLinkConsumerError, ValueError, OSError, RecursionError):
        # Never echo untrusted records, filesystem paths, or source URL values.
        sys.stderr.write("Offline research refused: invalid or unavailable pinned input.\n")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
