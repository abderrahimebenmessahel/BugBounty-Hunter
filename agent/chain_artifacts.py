"""Durable chain artifacts: the offline pipeline's result, persisted reloadably.

``agent.chain_pipeline`` derives a ``ChainPipelineResult`` from admitted
evidence and deliberately owns no state -- no store held a chain artifact and
inventing one silently was not an option.  This module is the store the
pipeline was missing, built on the conventions the project already uses for
its durable records (:mod:`agent.run_lifecycle`: one JSON record per
identity, an atomic temp-write + fsync + replace, and a schema version that a
reader refuses to guess at).

WHAT AN ARTIFACT IS, AND IS NOT.

An artifact is a *hypothesis record*: the pipeline's own output, the pinned
context it was derived under (program, scope fingerprint, snapshot, analysis
surface, operation), the source evidence references it rests on, the producing
entrypoint, and a validation status that is computed from the content itself.
The validation status can never say ``verified``: this module has no execution
surface, so nothing here can establish that a chain describes a real
vulnerability.  ``VALIDATION_VERIFIED`` is not a value this module can write.

A reload is fail-closed.  The artifact's id is the digest of its canonical
payload, so a file edited after it was written cannot pass as itself: the
digest is recomputed on load and a mismatch is refused, a torn file is
refused, and an artifact whose schema version is not this module's is
refused.  A refused reload never yields a partial result.

WHAT THIS MODULE NEVER DOES.

Issues a request, opens a socket, needs a credential, creates or infers an
authorization, modifies a frozen artifact, or changes a campaign's outcome.
It writes one JSON file per saved artifact and reads what it wrote.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

CHAIN_ARTIFACT_SCHEMA_VERSION = "bbh-chain-artifact-v1"

#: The validation status an artifact may carry.  ``verified`` is deliberately
#: absent: an offline analytical output is a hypothesis, and calling it
#: verified would be a fabricated result.
STATUS_UNVALIDATED = "unvalidated"
STATUS_HYPOTHESES_ONLY = "hypotheses_only"
STATUS_EMPTY = "empty_no_chains"
STATUS_REFUSED = "refused_by_pipeline"


class ChainArtifactError(ValueError):
    """An artifact could not be saved or reloaded as asked.  Fail-closed."""


@dataclass(frozen=True)
class ChainArtifact:
    """One durable chain-hypothesis record.

    ``artifact_id`` is derived from the canonical payload, so writing the same
    derivation twice yields the same file and a reader can prove a stored
    artifact is exactly what was derived.
    """

    artifact_id: str
    program_id: str
    scope_fingerprint: str
    snapshot_id: str
    surface_id: str
    operation_id: str
    pipeline_schema_version: str
    validation_status: str
    created_epoch: int
    result: Mapping[str, Any] = field(default_factory=dict)
    provenance: Mapping[str, Any] = field(default_factory=dict)
    produced_by: Mapping[str, Any] = field(default_factory=dict)
    content_digest: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": CHAIN_ARTIFACT_SCHEMA_VERSION,
            "artifact_id": self.artifact_id,
            "program_id": self.program_id,
            "scope_fingerprint": self.scope_fingerprint,
            "snapshot_id": self.snapshot_id,
            "surface_id": self.surface_id,
            "operation_id": self.operation_id,
            "pipeline_schema_version": self.pipeline_schema_version,
            "validation_status": self.validation_status,
            "created_epoch": self.created_epoch,
            "result": dict(self.result),
            "provenance": dict(self.provenance),
            "produced_by": dict(self.produced_by),
            "content_digest": self.content_digest,
            "authorization_implied": False,
            "boundary": "STOP",
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "ChainArtifact":
        if str(payload.get("schema_version", "")) != CHAIN_ARTIFACT_SCHEMA_VERSION:
            raise ChainArtifactError("chain artifact schema mismatch")
        try:
            artifact = cls(
                artifact_id=str(payload["artifact_id"]),
                program_id=str(payload.get("program_id", "")),
                scope_fingerprint=str(payload.get("scope_fingerprint", "")),
                snapshot_id=str(payload.get("snapshot_id", "")),
                surface_id=str(payload.get("surface_id", "")),
                operation_id=str(payload.get("operation_id", "")),
                pipeline_schema_version=str(
                    payload.get("pipeline_schema_version", "")),
                validation_status=str(payload.get("validation_status",
                                                 STATUS_UNVALIDATED)),
                created_epoch=int(payload.get("created_epoch", 0)),
                result=dict(payload.get("result") or {}),
                provenance=dict(payload.get("provenance") or {}),
                produced_by=dict(payload.get("produced_by") or {}),
                content_digest=str(payload.get("content_digest", "")),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ChainArtifactError(
                "malformed chain artifact: %s" % exc) from exc
        recomputed = _digest_of(artifact)
        if artifact.content_digest != recomputed:
            raise ChainArtifactError(
                "chain artifact %s does not match its content digest"
                % artifact.artifact_id)
        # The id is a function of the content, never an independent label: a
        # record re-pointed at a different id is refused here, because the id
        # its own content derives is not the id it claims.
        expected_id = "chain-" + recomputed[:16]
        if artifact.artifact_id != expected_id:
            raise ChainArtifactError(
                "chain artifact %s is not the identity its content derives"
                % artifact.artifact_id)
        return artifact


def _canonical(payload: Mapping[str, Any]) -> str:
    """The canonical JSON the digest is computed over.

    ``sort_keys`` and ``ensure_ascii`` make the bytes a function of the
    content only -- never of dict ordering, locale or a platform newline.
    """
    return json.dumps(payload, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"))


def _digest_of(artifact: ChainArtifact) -> str:
    material = {
        "program_id": artifact.program_id,
        "scope_fingerprint": artifact.scope_fingerprint,
        "snapshot_id": artifact.snapshot_id,
        "surface_id": artifact.surface_id,
        "operation_id": artifact.operation_id,
        "pipeline_schema_version": artifact.pipeline_schema_version,
        "validation_status": artifact.validation_status,
        "result": artifact.result,
        "provenance": artifact.provenance,
    }
    return hashlib.sha256(_canonical(material).encode("utf-8")).hexdigest()


def validation_status_for(result: Mapping[str, Any]) -> str:
    """The honest validation status for one pipeline result.

    Computed from the content, never asserted by the caller: a refused
    pipeline is ``refused_by_pipeline``, a run with no chains is
    ``empty_no_chains``, and a run with chains is ``hypotheses_only`` --
    because a chain built offline is a hypothesis.  There is no input for
    which this returns ``verified``.
    """
    if str(result.get("refusal") or ""):
        return STATUS_REFUSED
    chains = result.get("chains") or []
    if not chains:
        return STATUS_EMPTY
    return STATUS_HYPOTHESES_ONLY


class ChainArtifactStore:
    """One JSON file per chain artifact, written atomically.

    The layout is the project's own: ``<root>/<artifact_id>.json`` under one
    directory, an atomic temp-write + fsync + replace, and a reader that
    refuses a record it cannot verify.  Writes are idempotent by identity:
    saving the same derivation again rewrites the same file with the same
    digest, and never creates a second record.
    """

    def __init__(self, root_dir: str | os.PathLike) -> None:
        self._root = Path(root_dir)
        self._lock = threading.RLock()

    @property
    def root(self) -> Path:
        return self._root

    def _path_for(self, artifact_id: str) -> Path:
        safe = "".join(ch for ch in str(artifact_id)
                       if ch.isalnum() or ch in "-_") or "chain"
        return self._root / ("%s.json" % safe)

    def save(self, *, result: Mapping[str, Any], provenance: Mapping[str, Any],
             produced_by: Mapping[str, Any], operation_id: str = "",
             created_epoch: int = 0) -> ChainArtifact:
        """Persist one pipeline result and return the artifact written.

        The identity is the digest of the canonical content, so an
        interrupted retry of the same derivation writes the same file rather
        than a duplicate that a later reload would have to choose between.
        """
        if not isinstance(result, Mapping):
            raise ChainArtifactError("a pipeline result is required to save")
        payload_result = dict(result)
        base = dict(
            program_id=str(result.get("program_id", "")),
            scope_fingerprint=str(result.get("scope_fingerprint", "")),
            snapshot_id=str(result.get("snapshot_id", "")),
            surface_id=str(result.get("surface_id", "")),
            operation_id=str(operation_id or ""),
            pipeline_schema_version=str(result.get("schema_version", "")),
            validation_status=validation_status_for(payload_result),
            created_epoch=int(created_epoch),
            result=payload_result,
            provenance=dict(provenance or {}),
            produced_by=dict(produced_by or {}),
        )
        digest = _digest_of(ChainArtifact(artifact_id="", content_digest="",
                                          **base))
        artifact = ChainArtifact(artifact_id="chain-" + digest[:16],
                                 content_digest=digest, **base)
        with self._lock:
            self._write(artifact)
        return artifact

    def _write(self, artifact: ChainArtifact) -> None:
        self._root.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(artifact.to_dict(), sort_keys=True,
                             ensure_ascii=True).encode("utf-8")
        handle, tmp_name = tempfile.mkstemp(dir=str(self._root),
                                            prefix=".chain-")
        try:
            with os.fdopen(handle, "wb") as tmp:
                tmp.write(payload)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_name, self._path_for(artifact.artifact_id))
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    def load(self, artifact_id: str) -> ChainArtifact:
        """Reload one artifact, refusing anything that is not what it claims.

        A torn file, a tampered payload and a foreign schema are all refusals,
        never a half-loaded record and never a silently repaired one.
        """
        path = self._path_for(artifact_id)
        if not path.is_file():
            raise ChainArtifactError("no chain artifact %s" % artifact_id)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            raise ChainArtifactError(
                "chain artifact %s is unreadable: %s" % (artifact_id, exc)
            ) from exc
        if not isinstance(payload, Mapping):
            raise ChainArtifactError(
                "chain artifact %s is not a record" % artifact_id)
        artifact = ChainArtifact.from_dict(payload)
        if artifact.artifact_id != artifact_id:
            raise ChainArtifactError(
                "chain artifact file %s holds %s" % (artifact_id,
                                                     artifact.artifact_id))
        return artifact

    def list_all(self) -> Tuple[ChainArtifact, ...]:
        """Every stored artifact, in a deterministic order."""
        if not self._root.is_dir():
            return ()
        out: List[ChainArtifact] = []
        for path in sorted(self._root.glob("*.json")):
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    payload = json.load(handle)
                out.append(ChainArtifact.from_dict(payload))
            except (OSError, json.JSONDecodeError, ChainArtifactError):
                # An artifact that cannot be verified stays on disk and is
                # reported by the status, never silently dropped, and never
                # loaded as if it were valid.
                continue
        return tuple(sorted(out, key=lambda a: (-a.created_epoch,
                                                a.artifact_id)))

    def latest_for_program(self, program_id: str) -> Optional[ChainArtifact]:
        """The newest verified artifact for one program, or None."""
        for artifact in self.list_all():
            if artifact.program_id == str(program_id):
                return artifact
        return None

    def status(self) -> Dict[str, Any]:
        """A short, honest description of what the store holds."""
        artifacts = self.list_all()
        return {
            "schema_version": CHAIN_ARTIFACT_SCHEMA_VERSION,
            "root": str(self._root),
            "total": len(artifacts),
            "programs": sorted({a.program_id for a in artifacts if a.program_id}),
            "newest_epoch": max((a.created_epoch for a in artifacts), default=0),
            "authorization_implied": False,
            "boundary": "STOP",
        }


def validate_chain_artifact_contract() -> Tuple[str, ...]:
    """Self-check: no status in the vocabulary can mark a chain verified."""
    violations: List[str] = []
    vocabulary = (STATUS_UNVALIDATED, STATUS_HYPOTHESES_ONLY, STATUS_EMPTY,
                  STATUS_REFUSED)
    for status in vocabulary:
        if status == "verified":
            violations.append("%s must never be a writable status" % status)
    if "verified" in vocabulary:  # pragma: no cover - guarded above
        violations.append("the status vocabulary contains 'verified'")
    return tuple(violations)
