"""Acquisition runtime integration — W4 at the preparation/discovery seams.

Thin **integration** layer for `bbh-acquisition-v1`.  It creates no adapter, no
candidate, no execution class and no dispatch of its own: every producer and
every refusal belongs to `agent.acquisition_contracts`,
`agent.browser_discovery`, `agent.browser_workflow`,
`agent.openapi_acquisition`, `agent.graphql_acquisition` and
`agent.schemathesis_planning`.

What it adds is exactly the binding Model 1 owes W4
(`docs/engineering/ACQUISITION_EXECUTION_CLASSES.md` §5.2):

1. **Persist an accepted bundle through the existing surface path.**
   `bundle.to_surface_record()` is written to
   ``<root>/application_surfaces/<digest>.json`` — the location
   ``agent.application_surface.load_application_surfaces`` already globs — so
   the existing surface follow-up derivation consumes it with no change.
2. **Consult and mark a `DiscoveryCheckpoint`** before/after a pass, keyed by
   ``completion_key(kind, program_id, asset, scope)``, so a restart never
   repeats a completed discovery.
3. **Dispatch through the one W4 entry point**
   ``browser_discovery.execute_authorized_browser_acquisition``, which honours
   ``workflow_plan.json`` and otherwise runs the existing journey
   byte-for-byte.
4. **Project provenance and candidate/action fingerprints** for the semantic
   evidence layer (Model 2) and the comparison layer (Model 3), in public form
   only.

Blocked classes stay blocked here too: nothing in this module can submit test
data, issue a GraphQL mutation, fetch an external ``$ref``, or drive an
arbitrary browser action, because no such capability is reachable from these
helpers.  Schemathesis is not a dispatcher: no helper calls it.

Offline: this module performs no I/O of its own beyond writing the surface
record and the checkpoint marker inside the prepared root it is given.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple

ACQUISITION_RUNTIME_SCHEMA_VERSION = "bbh-acquisition-runtime-v1"

#: The record schema `bundle.to_surface_record()` emits and the existing
#: reader consumes.  Re-asserted here so a mismatched bundle is refused at the
#: boundary rather than written and silently ignored.
SURFACE_RECORD_SCHEMA = "bbh-application-surface-v1"

#: Provenance fields that may appear in a public projection.  ``source_reference``
#: is deliberately excluded: it points at retained bytes and is not a public
#: field (W2 guide §1.5).
_PUBLIC_PROVENANCE_FIELDS = (
    "evidence_id", "operation_fingerprint", "principal_handle", "principal_ref",
    "observed_epoch", "transport", "provenance_class", "retention_schema",
    "retention_kind", "retention_status", "redaction",
)


class AcquisitionRuntimeError(ValueError):
    """An integration precondition is not met.  Each raise names the rule."""

    __test__ = False  # a domain name, not a pytest test case


def surface_directory(root: Path) -> Path:
    """Where the existing surface reader looks, for one prepared root."""
    return Path(root) / "application_surfaces"


def _atomic_write(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", dir=str(path.parent), delete=False,
        prefix=".tmp-", suffix=".json")
    try:
        json.dump(dict(payload), handle, indent=1, sort_keys=True)
        handle.flush()
        os.fsync(handle.fileno())
        handle.close()
        os.replace(handle.name, path)
    except BaseException:
        try:
            handle.close()
        finally:
            if os.path.exists(handle.name):
                os.unlink(handle.name)
        raise


def _bundle_digest(bundle: Any, record: Mapping[str, Any]) -> str:
    """The deterministic identity for idempotent storage.

    ``AcquisitionBundle`` exposes ``digest`` (sha256 over candidates+blocked);
    the surface *record* intentionally carries no identity field of its own, so
    the bundle's digest is the name.  Falling back to a record field keeps a
    future record-with-identity working without a code change.
    """
    for key in ("surface_id", "digest", "record_digest"):
        value = str(record.get(key, "") or "").strip()
        if value:
            return value
    return str(getattr(bundle, "digest", "") or "").strip()


def persist_bundle(root: Path, bundle: Any) -> Path:
    """Persist one accepted bundle's surface record.  Idempotent by digest.

    The file name is the bundle's own digest, so re-running the same
    acquisition rewrites the same record instead of accumulating copies, and
    two different bundles can never overwrite one another.
    """
    if not hasattr(bundle, "to_surface_record"):
        raise AcquisitionRuntimeError(
            "only an AcquisitionBundle with to_surface_record() can be "
            "persisted; got %r" % (type(bundle).__name__,))
    record = dict(bundle.to_surface_record())
    schema = str(record.get("schema_version", ""))
    if schema != SURFACE_RECORD_SCHEMA:
        raise AcquisitionRuntimeError(
            "the surface record declares schema %r; the existing reader only "
            "accepts %r" % (schema, SURFACE_RECORD_SCHEMA))
    if not str(record.get("program_id", "")).strip():
        raise AcquisitionRuntimeError(
            "a surface record must name its program_id")
    digest = _bundle_digest(bundle, record)
    if not digest:
        raise AcquisitionRuntimeError(
            "the bundle carries no digest, so its surface record cannot be "
            "stored idempotently")
    safe = "".join(ch for ch in digest if ch.isalnum() or ch in "-_")[:64]
    if not safe:
        raise AcquisitionRuntimeError("the record digest is not usable as a name")
    path = surface_directory(root) / ("%s.json" % safe)
    _atomic_write(path, record)
    return path


# ---------------------------------------------------------------------------
# Discovery checkpoints
# ---------------------------------------------------------------------------


def _checkpoint(root: Path, *, program_id: str, asset: str) -> Any:
    from agent.acquisition_contracts import DiscoveryCheckpoint
    return DiscoveryCheckpoint(Path(root), program_id=str(program_id),
                               asset=str(asset))


def _key(*, kind: str, program_id: str, asset: str, scope: str) -> str:
    from agent.acquisition_contracts import completion_key
    return completion_key(kind, program_id=str(program_id),
                          asset=str(asset), scope=str(scope))


def completed_discovery(root: Path, *, kind: str, program_id: str,
                        asset: str, scope: str) -> Optional[Dict[str, Any]]:
    """The durable marker for this exact discovery, or ``None``.

    A caller checks this BEFORE starting a pass; a non-``None`` result means
    the pass already ran and must not be repeated.
    """
    checkpoint = _checkpoint(root, program_id=program_id, asset=asset)
    return checkpoint.completed(_key(kind=kind, program_id=program_id,
                                     asset=asset, scope=scope))


def mark_discovery(root: Path, *, kind: str, program_id: str, asset: str,
                   scope: str, bundle: Any) -> Dict[str, Any]:
    """Mark a completed pass with the bundle's own digest and request count."""
    record = dict(bundle.to_surface_record()) if hasattr(
        bundle, "to_surface_record") else {}
    digest = ""
    for candidate_key in ("surface_id", "digest", "record_digest"):
        digest = str(record.get(candidate_key, "") or "").strip()
        if digest:
            break
    if not digest:
        digest = str(getattr(bundle, "digest", "") or "").strip()
    if not digest:
        raise AcquisitionRuntimeError(
            "a completed discovery must carry a digest to mark")
    checkpoint = _checkpoint(root, program_id=program_id, asset=asset)
    return checkpoint.mark(
        _key(kind=kind, program_id=program_id, asset=asset, scope=scope),
        result_digest=digest,
        requests_made=int(getattr(bundle, "requests_made", 0) or 0))


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------


def run_acquisition(root: Path, **kwargs: Any) -> Dict[str, Any]:
    """Run one acquisition through W4's single dispatch point, then persist.

    ``workflow_plan.json`` inside the prepared root selects the workflow entry;
    otherwise the existing journey runs.  Every boundary check is the callee's
    — this function adds no permission of its own.

    **Consult before dispatch.** When ``kind``, ``program_id``, ``asset`` and
    ``scope`` are supplied, a completed pass for that exact key short-circuits
    the call: the marker is returned and nothing is dispatched.  That is what
    makes a restart after a completed discovery safe instead of repeating it.
    """
    root = Path(root)
    kind = str(kwargs.get("kind", "") or "")
    program_id = str(kwargs.get("program_id", "") or "")
    asset = str(kwargs.get("asset", "") or "")
    scope = str(kwargs.get("scope", "") or "")
    if kind and program_id and asset:
        done = completed_discovery(root, kind=kind, program_id=program_id,
                                   asset=asset, scope=scope)
        if done is not None:
            return {
                "schema_version": ACQUISITION_RUNTIME_SCHEMA_VERSION,
                "dispatched": False,
                "skipped": True,
                "detail": ("this discovery already completed for this exact "
                           "scope; a completed pass is never repeated"),
                "marker": done,
            }

    from agent.browser_discovery import (
        execute_authorized_browser_acquisition)

    outcome = execute_authorized_browser_acquisition(root, **kwargs)
    result: Dict[str, Any] = {
        "schema_version": ACQUISITION_RUNTIME_SCHEMA_VERSION,
        "dispatched": True,
        "skipped": False,
        "raw_keys": sorted(str(k) for k in (outcome or {})),
    }
    if not isinstance(outcome, Mapping):
        result.update({"persisted": None, "marked": None,
                       "detail": "the acquisition returned no mapping"})
        return result

    bundle = outcome.get("bundle")
    if bundle is None:
        # The existing journey returns its own dict; it is passed through
        # untouched so its behaviour is byte-for-byte what it was.
        result.update({"persisted": None, "marked": None,
                       "journey": dict(outcome)})
        return result

    path = persist_bundle(root, bundle)
    marker = None
    bundle_program = str(getattr(bundle, "program_id", "") or "")
    bundle_asset = str(getattr(bundle, "asset", "") or "")
    if bundle_program and bundle_asset:
        marker = mark_discovery(
            root,
            kind=str(getattr(bundle, "source_kind", "") or "unknown"),
            program_id=bundle_program, asset=bundle_asset, scope=scope,
            bundle=bundle)
    result.update({"persisted": str(path), "marked": marker})
    return result


# ---------------------------------------------------------------------------
# Projections for W2 / W3
# ---------------------------------------------------------------------------


def provenance_projection(bundle: Any) -> Tuple[Dict[str, Any], ...]:
    """Public C3 projections for every candidate, in deterministic order.

    ``source_reference`` is never projected; only the fields a public record
    may carry are.
    """
    rows = []
    for candidate in getattr(bundle, "candidates", ()) or ():
        provenance = dict(getattr(candidate, "provenance", {}) or {})
        projected = {key: provenance[key] for key in _PUBLIC_PROVENANCE_FIELDS
                     if key in provenance}
        projected["candidate_id"] = str(
            getattr(candidate, "candidate_id", "") or "")
        projected["kind"] = str(getattr(candidate, "kind", "") or "")
        projected["validated"] = bool(getattr(candidate, "validated", False))
        rows.append(projected)
    return tuple(rows)


def _execution_dict(candidate: Any) -> Dict[str, Any]:
    """``candidate.execution`` is an ``ExecutionContract``, not a mapping."""
    execution = getattr(candidate, "execution", None)
    if execution is None:
        return {}
    if isinstance(execution, Mapping):
        return dict(execution)
    to_dict = getattr(execution, "to_dict", None)
    if callable(to_dict):
        try:
            return dict(to_dict())
        except (TypeError, ValueError):
            return {}
    return {}


def candidate_fingerprints(bundle: Any) -> Tuple[Dict[str, Any], ...]:
    """`candidate_id` / `dedupe_key` / `action_fingerprint` for W3.

    A ``None`` or empty ``action_fingerprint`` is reported as ``None`` rather
    than dropped: "no action fingerprint" is information the comparison layer
    must be able to see.
    """
    rows = []
    for candidate in getattr(bundle, "candidates", ()) or ():
        execution = _execution_dict(candidate)
        fingerprint = str(execution.get("action_fingerprint", "") or "")
        rows.append({
            "candidate_id": str(getattr(candidate, "candidate_id", "") or ""),
            "dedupe_key": str(getattr(candidate, "dedupe_key", "") or ""),
            "action_fingerprint": fingerprint or None,
            "kind": str(getattr(candidate, "kind", "") or ""),
            "method": str(getattr(candidate, "method", "") or ""),
            "route_template": str(getattr(candidate, "route_template", "") or ""),
            "validated": bool(getattr(candidate, "validated", False)),
            "permitted": bool(execution.get("permitted", False)),
        })
    return tuple(rows)


def refused_projection(bundle: Any) -> Tuple[Dict[str, Any], ...]:
    """The refusals with their codes: "not tested" stays distinguishable.

    ``refused_candidates()`` yields ``AcquisitionCandidate`` objects; each is
    serialized through its own ``to_dict`` so the refusal codes travel with it.
    """
    refused = getattr(bundle, "refused_candidates", None)
    rows = refused() if callable(refused) else ()
    out = []
    for row in rows or ():
        to_dict = getattr(row, "to_dict", None)
        if callable(to_dict):
            try:
                out.append(dict(to_dict()))
                continue
            except (TypeError, ValueError):
                pass
        if isinstance(row, Mapping):
            out.append(dict(row))
    return tuple(out)


def validate_acquisition_runtime() -> Tuple[str, ...]:
    """Self-check: the delegated entry points exist and the schema matches."""
    violations = []
    from agent import application_surface as surface
    from agent.browser_discovery import (
        execute_authorized_browser_acquisition)  # noqa: F401
    from agent.acquisition_contracts import (  # noqa: F401
        AcquisitionBundle, DiscoveryCheckpoint, completion_key)

    if getattr(surface, "SURFACE_SCHEMA_VERSION", "") != SURFACE_RECORD_SCHEMA:
        violations.append("the surface reader's schema differs from %r"
                          % SURFACE_RECORD_SCHEMA)
    return tuple(violations)
