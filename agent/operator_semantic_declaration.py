"""Operator-declared semantic declarations: persistence and replay (Blocker 3).

Spec sections 0, 16, 19 and 32 require that an observation of which duplicate
occurrence a server bound is NEVER inferred -- not from response text, not from
a parameter name, not from a URL, and not from an AI statement.  It is an
explicit declaration made by an authorized operator against one exact admitted
record.  :func:`agent.trusted_semantic_producers.derive_duplicate_parameter_semantics`
has been the fail-closed producer for that declaration since the semantic
capability completion phase; what the architecture lacked was anywhere to PUT
one so that a later replay could read it back.  This module is that place, and
nothing more.

Three properties are preserved exactly:

* OBSERVATION != SEMANTIC DECLARATION != VULNERABILITY.  Publishing a
  declaration produces a ``SemanticStatus.RECORDED`` artifact carrying the
  ``parameter_pollution`` capability.  It suppresses exactly one
  ``duplicate_parameter_semantics_unavailable`` gap for the anchor it names.  It
  is NOT a finding, NOT a candidate, and NOT a vulnerability classification; a
  real differential under an authorized duplicate-request test case is still
  required before any vulnerability may be asserted.
* Never inferred from a GET.  This module exposes NO function that builds a
  declaration from a record.  Every declaration is constructed explicitly from
  operator-supplied fields, and the only automatic behaviour on replay is
  re-derivation of the artifact from (record, declaration) through the existing
  producer, which re-checks every identity itself.
* Two origins never cross.  A declaration carrying ``SYNTHETIC_TEST_ONLY`` can
  only ever produce a ``TRUSTED_TEST_FIXTURE`` artifact; a declaration without
  it can only ever produce a ``RECORDED_EVIDENCE`` artifact pinned to a verified
  Phase 31 record.

Determinism: every identity is content-derived over canonical JSON, output is
canonical and sorted, and the same retained (record, declaration) pair yields a
byte-identical artifact on every replay.  Provenance: each declaration records
the program, pinned scope, snapshot and operation it was declared under, and the
artifact carries the record fingerprint in its provenance reference.
Fail-closed: any missing field, any digest mismatch, any scope divergence, any
declaration citing an unknown or unadmitted record refuses rather than degrading.
"""
from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
from pathlib import Path
from typing import Mapping, Sequence, Tuple

from agent.offline_snapshots import (
    SnapshotConflictError, SnapshotCorruptError, SnapshotMissingError,
    SnapshotStorageError, SnapshotValidationError, _canonical, _digest, _publish,
    _read,
)
from agent.trusted_semantic_producers import (
    DUPLICATE_SCHEMA_VERSION, SYNTHETIC_MARKER, DuplicateParameterBinding,
    derive_duplicate_parameter_semantics,
)

DECLARATION_SCHEMA_VERSION = "bbh-operator-semantic-declaration-v1"
DECLARATION_POLICY_VERSION = "operator-declared-duplicate-binding-v1"
DECLARATION_DERIVATION_RULE = "operator_declared_duplicate_binding"
DECLARATION_DERIVATION_RULE_VERSION = "operator-declared-binding-v1"

_DECLARATION_KEYS = frozenset({
    "schema_version", "policy_version", "declaration_id", "program_id",
    "scope_fingerprint", "snapshot_id", "operation_id", "binding",
    "declaration_binding_digest",
})


class DeclarationRefusal(str, Enum):
    """Every refusal reason is auditable; none is silently degraded."""

    NOT_A_DECLARATION = "payload is not an operator semantic declaration"
    SCHEMA_MISMATCH = "declaration schema version is unsupported"
    IDENTITY_INCOMPLETE = "declaration requires complete program, scope, snapshot and operation identity"
    FORGED_DECLARATION = "declaration identity or digest does not match its content"
    CROSS_PROGRAM = "declaration belongs to another program"
    UNRELATED_EVIDENCE = "declaration cites a record that is not admitted under this program"
    SYNTHETIC_MARKER_CONFLICT = "synthetic marker conflicts with the declaration's real origin"


@dataclass(frozen=True)
class DeclaredDuplicateBinding:
    """One persisted operator declaration, tamper-evident and replayable.

    The payload is canonical JSON; the declaration id and the binding digest are
    both content-derived over that payload, so any mutation of a stored file is
    detected on load instead of being trusted.
    """

    payload_json: bytes

    def __post_init__(self) -> None:
        data = json.loads(self.payload_json.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError(DeclarationRefusal.NOT_A_DECLARATION.value)
        if set(data) != _DECLARATION_KEYS:
            raise ValueError(DeclarationRefusal.SCHEMA_MISMATCH.value)
        if data["schema_version"] != DECLARATION_SCHEMA_VERSION:
            raise ValueError(DeclarationRefusal.SCHEMA_MISMATCH.value)
        if data["policy_version"] != DECLARATION_POLICY_VERSION:
            raise ValueError(DeclarationRefusal.SCHEMA_MISMATCH.value)
        for field_name in ("program_id", "scope_fingerprint", "snapshot_id",
                           "operation_id"):
            if not isinstance(data[field_name], str) or not data[field_name]:
                raise ValueError(
                    DeclarationRefusal.IDENTITY_INCOMPLETE.value)
        binding = DuplicateParameterBinding(**data["binding"])
        if binding.program_id != data["program_id"]:
            raise ValueError(DeclarationRefusal.CROSS_PROGRAM.value)
        if binding.synthetic_marker and binding.synthetic_marker != SYNTHETIC_MARKER:
            raise ValueError(
                DeclarationRefusal.SYNTHETIC_MARKER_CONFLICT.value)
        # Both identities are recomputed from the content; a stored file whose
        # ids were edited or recomputed under a different rule is refused.
        expected = _declaration_identity(data)
        if data["declaration_id"] != expected["declaration_id"]:
            raise SnapshotValidationError(
                DeclarationRefusal.FORGED_DECLARATION.value)
        if data["declaration_binding_digest"] != expected["declaration_binding_digest"]:
            raise SnapshotValidationError(
                DeclarationRefusal.FORGED_DECLARATION.value)

    def to_dict(self) -> dict:
        return json.loads(self.payload_json.decode("utf-8"))

    @property
    def declaration_id(self) -> str:
        return self.to_dict()["declaration_id"]

    @property
    def program_id(self) -> str:
        return self.to_dict()["program_id"]

    @property
    def scope_fingerprint(self) -> str:
        return self.to_dict()["scope_fingerprint"]

    @property
    def snapshot_id(self) -> str:
        return self.to_dict()["snapshot_id"]

    @property
    def operation_id(self) -> str:
        return self.to_dict()["operation_id"]

    @property
    def binding(self) -> DuplicateParameterBinding:
        return DuplicateParameterBinding(**self.to_dict()["binding"])

    @property
    def is_synthetic(self) -> bool:
        return self.binding.synthetic_marker == SYNTHETIC_MARKER


def _declaration_identity(data: Mapping[str, object]) -> dict:
    """Content-derived declaration id and tamper-evident digest.

    Both cover exactly the declaration body minus the digest itself, so editing
    any field -- including the binding's occurrence or occurrence count -- makes
    both ids stale.
    """
    body = {
        "schema_version": data["schema_version"],
        "policy_version": data["policy_version"],
        "program_id": data["program_id"],
        "scope_fingerprint": data["scope_fingerprint"],
        "snapshot_id": data["snapshot_id"],
        "operation_id": data["operation_id"],
        "binding": data["binding"],
    }
    canonical = _canonical(body)
    digest = sha256(canonical).hexdigest()
    # Bare content-derived digest, matching the store contract of every other
    # retained record (ObservedLinkSet, PassiveResearchSummary, ...): the key IS
    # the digest, so a stored file whose content was edited fails key lookup and
    # digest verification on load.
    return {"declaration_id": digest, "declaration_binding_digest": digest}


def declare_duplicate_binding(*, program_id: str, scope_fingerprint: str,
                              snapshot_id: str, operation_id: str,
                              binding: DuplicateParameterBinding) -> DeclaredDuplicateBinding:
    """Construct ONE declaration from operator-supplied fields.

    This is the ONLY constructor.  There is deliberately no ``from_record``:
    a declaration states which occurrence the server bound, and no retained GET
    can supply that statement, so the architecture never derives it (spec 19).
    """
    if not isinstance(binding, DuplicateParameterBinding):
        raise ValueError(DeclarationRefusal.NOT_A_DECLARATION.value)
    if binding.program_id != program_id:
        raise ValueError(DeclarationRefusal.CROSS_PROGRAM.value)
    body = {
        "schema_version": DECLARATION_SCHEMA_VERSION,
        "policy_version": DECLARATION_POLICY_VERSION,
        "program_id": program_id,
        "scope_fingerprint": scope_fingerprint,
        "snapshot_id": snapshot_id,
        "operation_id": operation_id,
        "binding": binding.to_dict(),
    }
    identity = _declaration_identity(body)
    body.update(identity)
    return DeclaredDuplicateBinding(_canonical(body))


class DeclaredDuplicateBindingStore:
    """Append-only content-keyed declarations; constructing/loading never mkdirs.

    Mirrors the established store contract (ObservedLinkStore,
    PassiveSummaryStore, SemanticBindingStore): explicit publish only, fsynced
    unique temp file plus atomic hard-link create-if-absent, no overwrite
    fallback, trusted local filesystem assumed.
    """

    def __init__(self, base_dir: str | Path):
        self.base_dir = Path(base_dir)

    def _path(self, declaration_id: str) -> Path:
        _digest(declaration_id)
        return self.base_dir / (declaration_id + ".json")

    def publish(self, declaration: DeclaredDuplicateBinding) -> DeclaredDuplicateBinding:
        if type(declaration) is not DeclaredDuplicateBinding:
            raise SnapshotValidationError("canonical declaration required")
        declaration = DeclaredDuplicateBinding(declaration.payload_json)
        _publish(self._path(declaration.declaration_id), declaration)
        return declaration

    def load(self, declaration_id: str, *, active_context) -> DeclaredDuplicateBinding:
        """Load and context-bind one declaration.

        The declaration must have been made under this exact program, pinned
        scope, snapshot and operation; a declaration from another campaign is
        refused rather than replayed.
        """
        from agent.offline_research_presentation import ActiveContext

        if type(active_context) is not ActiveContext:
            raise SnapshotValidationError("explicit active context required")
        declaration = _read(self._path(declaration_id), DeclaredDuplicateBinding)
        if declaration.declaration_id != declaration_id:
            raise SnapshotCorruptError("declaration key mismatch")
        snapshot = active_context.snapshot.to_dict()
        if (declaration.program_id != snapshot["program_id"]
                or declaration.scope_fingerprint != snapshot["scope_fingerprint"]
                or declaration.snapshot_id != snapshot["snapshot_id"]
                or declaration.operation_id != active_context.binding.operation_id):
            raise SnapshotConflictError("declaration is not bound to this operation")
        return declaration

    def load_all(self, program_id: str) -> Tuple[DeclaredDuplicateBinding, ...]:
        """Every declaration for one program, deterministic order. Never mkdirs."""
        if not self.base_dir.is_dir():
            return ()
        found = []
        for entry in sorted(self.base_dir.iterdir()):
            if entry.suffix != ".json" or not entry.is_file():
                continue
            try:
                declaration = _read(entry, DeclaredDuplicateBinding)
            except SnapshotMissingError:
                continue
            if declaration.program_id == program_id:
                found.append(declaration)
        return tuple(sorted(found, key=lambda item: item.declaration_id))


def replay_declared_duplicate_semantics(
        *, declarations: Sequence[DeclaredDuplicateBinding],
        repository, program_id: str, scope_fingerprint: str,
        snapshot_id: str) -> Tuple:
    """Re-derive the trusted duplicate-parameter artifacts for declarations.

    Reads only the retained repository and the declaration store.  Nothing is
    trusted because this process assembled it: each artifact is re-derived
    through :func:`derive_duplicate_parameter_semantics`, which re-runs the
    Phase 31 classifier, re-checks record/binding identity agreement, and
    re-checks that the record's scope digest prefixes the pinned scope.

    A declaration citing a record that is not retained under this program is
    refused (fail closed) -- a declaration against unrelated evidence
    establishes nothing and must never silently degrade to a weaker source.

    Two origins, never crossed (spec section 32): a real declaration (no
    synthetic marker) must cite an ADMITTED Phase 31 record, while a synthetic
    declaration must cite a record that is NOT admitted evidence.  The producer
    enforces both directions itself; this lookup only selects which record family
    the declaration may address, so the two can never meet.
    """
    from agent.trusted_semantic_producers import TrustedSemanticArtifact

    if repository.program_id != program_id:
        raise ValueError(DeclarationRefusal.CROSS_PROGRAM.value)
    admitted, non_admitted = {}, {}
    for record in repository.load_records():
        record_id = str(record.get("record_id", ""))
        if record.get("status") == "admitted":
            admitted[record_id] = record
        else:
            non_admitted[record_id] = record
    artifacts = []
    seen = set()
    for declaration in declarations:
        if declaration.program_id != program_id:
            raise ValueError(DeclarationRefusal.CROSS_PROGRAM.value)
        if declaration.snapshot_id != snapshot_id:
            raise ValueError(DeclarationRefusal.IDENTITY_INCOMPLETE.value)
        pool = non_admitted if declaration.is_synthetic else admitted
        record = pool.get(declaration.binding.record_id)
        if record is None:
            raise ValueError(DeclarationRefusal.UNRELATED_EVIDENCE.value)
        artifact = derive_duplicate_parameter_semantics(
            record, declaration.binding, scope_fingerprint, snapshot_id)
        if artifact.artifact_id in seen:
            raise ValueError("duplicate declared semantic artifact")
        seen.add(artifact.artifact_id)
        artifacts.append(artifact)
    return tuple(sorted(artifacts, key=lambda item: item.artifact_id))


def _parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    publish_parser = sub.add_parser(
        "publish", help="persist ONE operator-declared duplicate binding")
    for name in ("declaration-root", "program-id", "scope-fingerprint",
                 "snapshot-id", "operation-id", "target-url", "parameter-name",
                 "record-id", "evidence-result-id", "endpoint-id"):
        publish_parser.add_argument("--" + name, required=True)
    publish_parser.add_argument("--submitted-occurrences", type=int, required=True)
    publish_parser.add_argument("--bound-occurrence", required=True,
                                choices=sorted({"first", "last", "combined"}))
    publish_parser.add_argument("--synthetic", action="store_true",
                                help="mark the declaration SYNTHETIC_TEST_ONLY; the "
                                     "artifact can then only ever be a test fixture")
    args = parser.parse_args(argv)
    return parser, args


def main(argv: list[str] | None = None) -> int:
    """Explicit operator entry point.  Never infers a binding from a record."""
    parser, args = _parse_args(argv)
    binding = DuplicateParameterBinding(
        program_id=args.program_id, target_url=args.target_url,
        parameter_name=args.parameter_name,
        submitted_occurrences=args.submitted_occurrences,
        bound_occurrence=args.bound_occurrence, record_id=args.record_id,
        evidence_result_id=args.evidence_result_id, endpoint_id=args.endpoint_id,
        synthetic_marker=SYNTHETIC_MARKER if args.synthetic else "")
    declaration = declare_duplicate_binding(
        program_id=args.program_id, scope_fingerprint=args.scope_fingerprint,
        snapshot_id=args.snapshot_id, operation_id=args.operation_id,
        binding=binding)
    published = DeclaredDuplicateBindingStore(args.declaration_root).publish(declaration)
    print(json.dumps({
        "declaration_id": published.declaration_id,
        "program_id": published.program_id,
        "snapshot_id": published.snapshot_id,
        "operation_id": published.operation_id,
        "schema_version": DECLARATION_SCHEMA_VERSION,
        "policy_version": DECLARATION_POLICY_VERSION,
        "derivation_rule": DECLARATION_DERIVATION_RULE,
        "derivation_rule_version": DECLARATION_DERIVATION_RULE_VERSION,
        "duplicate_schema_version": DUPLICATE_SCHEMA_VERSION,
        "synthetic": published.is_synthetic,
        "binding": published.binding.to_dict(),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
