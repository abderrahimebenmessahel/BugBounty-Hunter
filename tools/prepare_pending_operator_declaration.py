"""Prepare the operator's bound-occurrence declaration as PENDING only.

The operator directly compared three browser responses and declared that the
duplicated ``page`` parameter bound to its SECOND occurrence (``last``).  This
tool prepares that declaration without attaching it to anything historical and
without executing anything:

1. verifies the declared fields are structurally valid (``last`` is an allowed
   bound occurrence, the occurrence count is a real duplicate, every declared
   identity field is complete);
2. proves the producer REFUSES to bind the declaration to the historical
   retained record, because that record is not an admitted Phase 31 record and
   its authorization is expired;
3. proves the producer WOULD accept ``last`` once a NEW admitted record exists,
   by projecting exactly one such record in memory -- the projection is never
   persisted, never executed and never represented as retained evidence;
4. persists the declaration as a PENDING operator observation whose
   ``record_id`` and ``evidence_result_id`` are unresolved by construction;
5. re-reads the persisted declaration and proves it cannot be classified as
   Phase 31 controlled external evidence;
6. confirms the historical record is byte-identical before and after and that
   its authorization is still expired.

Zero requests are executed, zero authorization is issued, zero budget is
consumed, and no production evidence repository is modified.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import time
from pathlib import Path
from typing import Any, Dict, Mapping

from agent.authorized_operation_capabilities import CAPABILITY_INDEX
from agent.external_controlled_evidence_admission import _scope_fingerprint
from agent.phase64_campaign_integrity import scope_fingerprint
from agent.trusted_semantic_producers import (
    SYNTHETIC_MARKER,
    DuplicateParameterBinding,
    ProducerRefusal,
    _BOUND_OCCURRENCES,
    derive_duplicate_parameter_semantics,
)
from agent.trusted_semantic_sources import (
    ProvenanceClassification,
    classify_phase31_controlled_external,
)
from models.program import Program

# ---------------------------------------------------------------------------
# The exact operator requirement.  Nothing here is derived or inferred: the
# bound occurrence is the operator's declared observation, the ids are left
# unresolved because no NEW admitted record exists yet.
# ---------------------------------------------------------------------------

PID = "13291"
TARGET = "https://help.nextcloud.com/latest?page=1&page=2"
PARAMETER_NAME = "page"
SUBMITTED_OCCURRENCES = 2
DECLARED_BOUND_OCCURRENCE = "last"
ENDPOINT_ID = "endpoint-help-nextcloud-latest"
CAPABILITY_ID = "controlled_duplicate_parameter_observation"
CAMPAIGN_ID = "camp-fc7b9d3f25e4f4d3"

HISTORICAL_RESULT_PATH = Path(
    "data/campaign/operations/authorized_duplicate_parameter_result.json")
HISTORICAL_ANALYSIS_PATH = Path(
    "data/campaign/operations/duplicate_parameter_analysis.json")
HISTORICAL_AUTH_PATH = Path("data/campaign/live_authorization.json")

#: Identifiers of the historical (expired, closed) attempt.  A pending
#: declaration must never bind to any of these: they belong to a campaign whose
#: authorization has expired and whose single-request budget is consumed.
HISTORICAL_AUTH_ID = "lauth-59d8bac023898400"
HISTORICAL_REQUEST_ID = "req-fc7b9d3f25e4"
HISTORICAL_RESULT_IDS = frozenset({
    "res-13291-dup",
    "res-req-fc7b9d3f25e4-http_get_evidence_check",
})
HISTORICAL_IDS = HISTORICAL_RESULT_IDS | frozenset({
    HISTORICAL_AUTH_ID, HISTORICAL_REQUEST_ID})

PENDING_SCHEMA_VERSION = "bbh-pending-operator-declaration-v1"
PENDING_STORE = Path("data/operator_declarations")
PENDING_FILENAME = "pending-13291-duplicate-parameter-page.json"

#: The Phase 31 record schema a NEW authorized operation must produce.  Used
#: only to build an in-memory projection that proves the producer's behaviour;
#: never written anywhere.
PROJECTED_SCHEMA_VERSION = "bbh-external-controlled-evidence-v1"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_scope_fingerprints() -> Dict[str, str]:
    """Recompute both scope digests from the real program record."""
    payload = json.loads(Path("data/programs/13291.json").read_text(encoding="utf-8"))
    scope = Program(**payload).scope
    full = scope_fingerprint(scope)
    prefix = _scope_fingerprint(scope)
    if not full.startswith(prefix):
        raise AssertionError("scope fingerprint forms disagree: %s vs %s" % (full, prefix))
    return {"canonical_64": full, "admission_16": prefix}


def historical_record_is_temporally_invalid(now_epoch: int) -> Dict[str, Any]:
    """The historical attempt's authorization must still be expired."""
    auth = json.loads(HISTORICAL_AUTH_PATH.read_text(encoding="utf-8"))
    auth_id = auth.get("auth_id", "")
    expiration = int(auth.get("expiration_epoch", 0))
    return {
        "auth_id": auth_id,
        "matches_historical_auth_id": auth_id == HISTORICAL_AUTH_ID,
        "expiration_epoch": expiration,
        "now_epoch": now_epoch,
        "expired": now_epoch > expiration,
        "expired_by_hours": round((now_epoch - expiration) / 3600.0, 1),
    }


def validate_declared_fields() -> Dict[str, Any]:
    """Check every constraint the binding dataclass enforces on the DECLARED
    fields, without minting a record_id or evidence_result_id.

    A pending declaration deliberately cannot be constructed as a
    ``DuplicateParameterBinding`` yet: the dataclass requires both id fields to
    be non-empty, and supplying values now would be fabricating evidence ids.
    So the declared fields are validated directly against the same rules.
    """
    declared = {
        "program_id": PID,
        "target_url": TARGET,
        "parameter_name": PARAMETER_NAME,
        "endpoint_id": ENDPOINT_ID,
        "bound_occurrence": DECLARED_BOUND_OCCURRENCE,
    }
    missing = [name for name, value in declared.items() if not value]
    return {
        "declared_fields_complete": not missing,
        "missing_declared_fields": missing,
        "submitted_occurrences": SUBMITTED_OCCURRENCES,
        "is_an_authorized_duplicate": SUBMITTED_OCCURRENCES >= 2,
        "bound_occurrence": DECLARED_BOUND_OCCURRENCE,
        "bound_occurrence_allowed": DECLARED_BOUND_OCCURRENCE in _BOUND_OCCURRENCES,
        "allowed_bound_occurrences": sorted(_BOUND_OCCURRENCES),
    }


def producer_refuses_the_historical_record(scope_fp_full: str) -> Dict[str, Any]:
    """Prove the declaration cannot bind to the historical retained record.

    The historical operation result is the retained sanitized evidence of the
    expired attempt.  Presenting the operator's declaration against it must be
    refused: the record is not an admitted Phase 31 record at all, and even a
    re-admitted one would be temporally invalid because its authorization has
    expired.
    """
    retained = json.loads(HISTORICAL_RESULT_PATH.read_text(encoding="utf-8"))
    evidence = retained.get("evidence", {})
    shadow_target = str(evidence.get("target", ""))
    scope_decision = evidence.get("scope_decision") or {}
    authoritative_target = str((scope_decision or {}).get("target") or shadow_target)

    historical_record = {
        "record_id": "external-evidence-dup-001",
        "evidence_result_id": sorted(HISTORICAL_RESULT_IDS)[0],
        "program_id": PID,
        "target_url": TARGET,
        "method": "GET",
        "response_status": 200,
        "status": "verified_live",
        "schema_version": "bbh-live-validation-v1",
        "scope_fingerprint": scope_fp_full[:16],
    }
    binding = DuplicateParameterBinding(
        program_id=PID,
        target_url=TARGET,
        parameter_name=PARAMETER_NAME,
        submitted_occurrences=SUBMITTED_OCCURRENCES,
        bound_occurrence=DECLARED_BOUND_OCCURRENCE,
        record_id=historical_record["record_id"],
        evidence_result_id=historical_record["evidence_result_id"],
        endpoint_id=ENDPOINT_ID,
    )
    try:
        derive_duplicate_parameter_semantics(
            historical_record, binding, scope_fp_full, "snap-dup-001")
        refused, reason = False, None
    except ValueError as exc:
        refused, reason = True, str(exc)

    return {
        "historical_result_target_shadow": shadow_target,
        "historical_result_target_authoritative": authoritative_target,
        "authoritative_target_is_query_bearing": authoritative_target == TARGET,
        "shadow_target_strips_the_query": shadow_target != TARGET,
        "producer_refused": refused,
        "refusal_reason": reason,
        "refusal_is_a_classification_failure": refused and reason == (
            "source is not verified Phase 31 controlled external evidence"),
    }


def _projected_new_record(scope_fp_full: str) -> Dict[str, Any]:
    """Build ONE in-memory NEW admitted record to test the producer's contract.

    This is a projection, not evidence: it is never persisted, never executed
    and carries no body.  It exists only to answer "would the producer accept
    the declaration once a NEW admitted record exists".  Its ids are obviously
    placeholder-free only in the sense that they are NEW by construction and
    share nothing with the historical attempt.
    """
    record = {
        "record_id": "external-evidence-NEW-RECORD-ONLY",
        "evidence_result_id": "res-NEW-RESULT-ONLY",
        "program_id": PID,
        "target_url": TARGET,
        "method": "GET",
        "response_status": 200,
        "status": "admitted",
        "schema_version": PROJECTED_SCHEMA_VERSION,
        "provenance_classification": ProvenanceClassification.EXECUTION_AUTHORIZED.value,
        "scope_fingerprint": scope_fp_full[:16],
    }
    material = {k: v for k, v in record.items() if k != "fingerprint"}
    record["fingerprint"] = hashlib.sha256(
        json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:16]
    return record


def producer_accepts_the_declaration_for_a_new_record(
        scope_fp_full: str) -> Dict[str, Any]:
    """Prove the producer accepts ``last`` once a NEW admitted record exists."""
    record = _projected_new_record(scope_fp_full)
    binding = DuplicateParameterBinding(
        program_id=PID,
        target_url=TARGET,
        parameter_name=PARAMETER_NAME,
        submitted_occurrences=SUBMITTED_OCCURRENCES,
        bound_occurrence=DECLARED_BOUND_OCCURRENCE,
        record_id=record["record_id"],
        evidence_result_id=record["evidence_result_id"],
        endpoint_id=ENDPOINT_ID,
        synthetic_marker="",
    )
    try:
        artifact = derive_duplicate_parameter_semantics(
            record, binding, scope_fp_full, "snap-dup-001")
        accepted = True
        detail = {
            "artifact_id": artifact.artifact_id,
            "semantic_type": artifact.semantic_type.value,
            "capability": artifact.capability,
            "source": artifact.source.value,
            "provenance_reference": artifact.provenance_reference,
            "scope_fingerprint": artifact.scope_fingerprint,
        }
        error = None
    except ValueError as exc:
        accepted, detail, error = False, None, str(exc)
    return {
        "producer_accepted_for_new_record": accepted,
        "artifact": detail,
        "error": error,
        "bound_occurrence_declared": DECLARED_BOUND_OCCURRENCE,
        "projected_record_id": record["record_id"],
        "projected_result_id": record["evidence_result_id"],
        "projection_persisted": False,
    }


def _is_historical_id(value: Any) -> bool:
    return str(value or "") in HISTORICAL_IDS


def finalise_declaration(pending: Mapping[str, Any],
                         new_record: Mapping[str, Any]) -> DuplicateParameterBinding:
    """Bind a pending declaration to a NEW admitted Phase 31 record.

    This is the ONLY sanctioned route from a pending declaration to a real
    ``DuplicateParameterBinding``, and it refuses unless the caller supplies a
    record that independently passes the Phase 31 classifier AND whose ids are
    not the historical ones.  It is provided so the deferral is enforced by code
    rather than by convention; calling it now is impossible because no such
    record exists.
    """
    record_id = str(new_record.get("record_id", ""))
    result_id = str(new_record.get("evidence_result_id", ""))
    for supplied, label in ((record_id, "record_id"), (result_id, "evidence_result_id")):
        if not supplied:
            raise ValueError("finalisation requires a NEW %s" % label)
        if _is_historical_id(supplied):
            raise ValueError(
                "%s %s belongs to the expired historical attempt; the "
                "declaration must bind to a NEW record only"
                % (label, supplied))
    classify_phase31_controlled_external(new_record)
    if str(new_record.get("program_id", "")) != str(pending["program_id"]):
        raise ValueError("new record belongs to a different program")
    if str(new_record.get("target_url", "")).strip() != str(pending["target_url"]):
        raise ValueError("new record does not cite the exact query-bearing target")
    return DuplicateParameterBinding(
        program_id=str(pending["program_id"]),
        target_url=str(pending["target_url"]),
        parameter_name=str(pending["parameter_name"]),
        submitted_occurrences=int(pending["submitted_occurrences"]),
        bound_occurrence=str(pending["bound_occurrence"]),
        record_id=record_id,
        evidence_result_id=result_id,
        endpoint_id=str(pending["endpoint_id"]),
        synthetic_marker="",
    )


def build_pending_declaration(scope: Dict[str, str], now_epoch: int) -> Dict[str, Any]:
    """The pending operator observation, with both evidence ids unresolved."""
    return {
        "schema_version": PENDING_SCHEMA_VERSION,
        "declaration_status": "pending",
        "program_id": PID,
        "target_url": TARGET,
        "parameter_name": PARAMETER_NAME,
        "submitted_occurrences": SUBMITTED_OCCURRENCES,
        "bound_occurrence": DECLARED_BOUND_OCCURRENCE,
        "endpoint_id": ENDPOINT_ID,
        "synthetic_marker": "",
        "record_id": None,
        "evidence_result_id": None,
        "operator_observation": (
            "Direct three-way browser comparison: /latest?page=1 (content set A), "
            "/latest?page=2 (content set B), /latest?page=1&page=2 matched the "
            "page=2 observation.  The duplicate query behaved as the second "
            "occurrence.  Declared by the operator from direct observation; not "
            "inferred by the agent from parameter order, the URL or a name."
        ),
        "scope_fingerprint_canonical_64": scope["canonical_64"],
        "scope_fingerprint_admission_16": scope["admission_16"],
        "capability_id": CAPABILITY_ID,
        "capability_contract_fingerprint": CAPABILITY_INDEX[CAPABILITY_ID].contract_fingerprint(),
        "campaign_id_of_expired_attempt": CAMPAIGN_ID,
        "declared_epoch": now_epoch,
        "unresolved_until": (
            "a NEW legitimately authorized operation produces a NEW admitted "
            "Phase 31 evidence record for this exact target; then record_id and "
            "evidence_result_id may be filled from that record and only from it"
        ),
        "must_never_bind_to": sorted(HISTORICAL_IDS),
    }


def persist_pending_declaration(pending: Dict[str, Any]) -> Dict[str, Any]:
    """Write the pending declaration to a store that is not an evidence repo."""
    PENDING_STORE.mkdir(parents=True, exist_ok=True)
    path = PENDING_STORE / PENDING_FILENAME
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(pending, indent=1, sort_keys=True) + "\n",
                   encoding="utf-8")
    tmp.replace(path)
    return {"path": str(path), "bytes": path.stat().st_size}


def reloaded_declaration_is_not_evidence() -> Dict[str, Any]:
    """Prove the persisted declaration cannot be classified as Phase 31."""
    path = PENDING_STORE / PENDING_FILENAME
    reloaded = json.loads(path.read_text(encoding="utf-8"))
    try:
        classify_phase31_controlled_external(reloaded)
        classified, reason = True, None
    except ValueError as exc:
        classified, reason = False, str(exc)
    return {
        "reload_succeeded": True,
        "declaration_status": reloaded["declaration_status"],
        "record_id_unresolved": reloaded["record_id"] is None,
        "evidence_result_id_unresolved": reloaded["evidence_result_id"] is None,
        "synthetic_marker_empty": reloaded["synthetic_marker"] == "",
        "classified_as_phase31_evidence": classified,
        "classification_refusal_reason": reason,
        "cannot_be_mistaken_for_evidence": not classified,
    }


def run(now_epoch: int | None = None) -> Dict[str, Any]:
    now_epoch = int(time.time()) if now_epoch is None else now_epoch
    before = {str(p): _sha256(p) for p in (HISTORICAL_RESULT_PATH,
                                           HISTORICAL_ANALYSIS_PATH,
                                           HISTORICAL_AUTH_PATH)}

    scope = load_scope_fingerprints()
    fields = validate_declared_fields()
    historical = historical_record_is_temporally_invalid(now_epoch)
    refusal = producer_refuses_the_historical_record(scope["canonical_64"])
    acceptance = producer_accepts_the_declaration_for_a_new_record(scope["canonical_64"])

    pending = build_pending_declaration(scope, now_epoch)
    persisted = persist_pending_declaration(pending)
    reloaded = reloaded_declaration_is_not_evidence()

    after = {str(p): _sha256(p) for p in (HISTORICAL_RESULT_PATH,
                                          HISTORICAL_ANALYSIS_PATH,
                                          HISTORICAL_AUTH_PATH)}
    historical_untouched = before == after

    return {
        "now_epoch": now_epoch,
        "scope_fingerprints": scope,
        "declared_fields": fields,
        "historical_authorization": historical,
        "producer_vs_historical_record": refusal,
        "producer_vs_new_record_projection": acceptance,
        "pending_declaration_persisted": persisted,
        "reloaded_declaration": reloaded,
        "historical_files_untouched": historical_untouched,
        "historical_file_digests_before": before,
        "target_requests_executed": 0,
        "authorizations_issued": 0,
        "budget_consumed": 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--now-epoch", type=int, default=None,
                        help="override the current epoch (offline verification)")
    args = parser.parse_args()
    report = run(now_epoch=args.now_epoch)
    print(json.dumps(report, indent=1, sort_keys=True))
    ok = (
        report["declared_fields"]["declared_fields_complete"]
        and report["declared_fields"]["is_an_authorized_duplicate"]
        and report["declared_fields"]["bound_occurrence_allowed"]
        and report["historical_authorization"]["expired"]
        and report["producer_vs_historical_record"]["producer_refused"]
        and report["producer_vs_new_record_projection"]["producer_accepted_for_new_record"]
        and report["reloaded_declaration"]["cannot_be_mistaken_for_evidence"]
        and report["reloaded_declaration"]["record_id_unresolved"]
        and report["reloaded_declaration"]["evidence_result_id_unresolved"]
        and report["historical_files_untouched"]
    )
    print("PREPARATION_OK" if ok else "PREPARATION_FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
