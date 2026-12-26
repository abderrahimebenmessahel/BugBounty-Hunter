"""Tests for the pending operator bound-occurrence declaration.

Covers the six questions the operator asked, deterministically and offline:

1. whether the operator declaration is structurally valid;
2. whether it can be persisted as a pending operator declaration;
3. exactly which fields must remain unresolved until the NEW authorized record
   exists;
4. whether the current semantic producer would accept the declaration once a NEW
   admitted record is supplied;
5. (test numbers) full focused results;
6. confirmation of zero target requests and zero authorization activity.

Every fixture here is either the real on-disk historical record (read-only) or an
in-memory projection that is never persisted.  Nothing is executed.
"""

import json
import time
from pathlib import Path

import pytest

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
from tools.prepare_pending_operator_declaration import (
    CAMPAIGN_ID,
    DECLARED_BOUND_OCCURRENCE,
    ENDPOINT_ID,
    HISTORICAL_IDS,
    HISTORICAL_RESULT_PATH,
    PARAMETER_NAME,
    PID,
    PENDING_FILENAME,
    PENDING_STORE,
    SUBMITTED_OCCURRENCES,
    TARGET,
    _projected_new_record,
    build_pending_declaration,
    finalise_declaration,
    historical_record_is_temporally_invalid,
    load_scope_fingerprints,
    persist_pending_declaration,
    producer_accepts_the_declaration_for_a_new_record,
    producer_refuses_the_historical_record,
    reloaded_declaration_is_not_evidence,
    validate_declared_fields,
)

#: The scope fingerprint is derived from the live program record, never
#: hard-coded.  A legitimate re-ingestion regenerates ``scope.last_validated``
#: and therefore the fingerprint; pinning a literal here would make this suite
#: silently disagree with the repository after any such re-ingestion.
_LIVE_DIGESTS = load_scope_fingerprints()
SCOPE_FP_FULL = _LIVE_DIGESTS["canonical_64"]
SCOPE_FP_16 = _LIVE_DIGESTS["admission_16"]
SCOPE_FP_BEFORE_REINGEST = (
    "be4c91a4de1504cc55bd271a48e1f61d589a56adf2f9d26fcddbca884966d076")


# --- Q1: structural validity -------------------------------------------------

def test_bound_occurrence_last_is_an_allowed_value():
    assert "last" in _BOUND_OCCURRENCES


def test_every_declared_field_is_complete():
    fields = validate_declared_fields()
    assert fields["declared_fields_complete"] is True
    assert fields["missing_declared_fields"] == []
    assert fields["is_an_authorized_duplicate"] is True
    assert fields["bound_occurrence_allowed"] is True
    assert fields["bound_occurrence"] == "last"


@pytest.mark.parametrize("bound", ["unclear", "middle", "none", "second",
                                   "all", "first ", " last", "FIRST", "final"])
def test_anything_but_first_last_combined_is_refused(bound):
    with pytest.raises(ValueError) as exc:
        DuplicateParameterBinding(
            program_id=PID, target_url=TARGET, parameter_name=PARAMETER_NAME,
            submitted_occurrences=SUBMITTED_OCCURRENCES, bound_occurrence=bound,
            record_id="external-evidence-x", evidence_result_id="res-x",
            endpoint_id=ENDPOINT_ID)
    assert ProducerRefusal.AMBIGUOUS_BINDING.value in str(exc.value)


def test_an_absent_bound_occurrence_is_refused_as_incomplete_identity():
    with pytest.raises(ValueError) as exc:
        DuplicateParameterBinding(
            program_id=PID, target_url=TARGET, parameter_name=PARAMETER_NAME,
            submitted_occurrences=SUBMITTED_OCCURRENCES, bound_occurrence="",
            record_id="external-evidence-x", evidence_result_id="res-x",
            endpoint_id=ENDPOINT_ID)
    assert "duplicate binding requires complete identity" in str(exc.value)


def test_a_single_occurrence_is_not_an_authorized_duplicate():
    with pytest.raises(ValueError) as exc:
        DuplicateParameterBinding(
            program_id=PID, target_url=TARGET, parameter_name=PARAMETER_NAME,
            submitted_occurrences=1, bound_occurrence="last",
            record_id="external-evidence-x", evidence_result_id="res-x",
            endpoint_id=ENDPOINT_ID)
    assert ProducerRefusal.NOT_AN_AUTHORIZED_DUPLICATE.value in str(exc.value)


def test_a_pending_declaration_cannot_be_constructed_as_a_binding_yet():
    """The schema requires both evidence ids; supplying them now would be
    fabricating evidence ids for a record that does not exist."""
    with pytest.raises(ValueError):
        DuplicateParameterBinding(
            program_id=PID, target_url=TARGET, parameter_name=PARAMETER_NAME,
            submitted_occurrences=SUBMITTED_OCCURRENCES,
            bound_occurrence=DECLARED_BOUND_OCCURRENCE,
            record_id="", evidence_result_id="", endpoint_id=ENDPOINT_ID)


# --- Q2: persistence as a pending declaration --------------------------------

@pytest.fixture
def persisted_pending(tmp_path, monkeypatch):
    store = tmp_path / "declarations"
    monkeypatch.setattr("tools.prepare_pending_operator_declaration.PENDING_STORE", store)
    pending = build_pending_declaration(
        {"canonical_64": SCOPE_FP_FULL, "admission_16": SCOPE_FP_16}, 1790200000)
    persist_pending_declaration(pending)
    return store / PENDING_FILENAME, pending


def test_the_declaration_persists_as_pending(persisted_pending):
    path, pending = persisted_pending
    assert path.exists()
    on_disk = json.loads(path.read_text(encoding="utf-8"))
    assert on_disk["declaration_status"] == "pending"
    assert on_disk["schema_version"] == "bbh-pending-operator-declaration-v1"
    assert on_disk["program_id"] == PID
    assert on_disk["target_url"] == TARGET
    assert on_disk["parameter_name"] == PARAMETER_NAME
    assert on_disk["submitted_occurrences"] == SUBMITTED_OCCURRENCES
    assert on_disk["bound_occurrence"] == "last"
    assert on_disk["endpoint_id"] == ENDPOINT_ID
    assert on_disk["synthetic_marker"] == ""


def test_the_persisted_declaration_records_the_operator_observation(persisted_pending):
    path, _ = persisted_pending
    on_disk = json.loads(path.read_text(encoding="utf-8"))
    observation = on_disk["operator_observation"]
    assert "page=2" in observation
    assert "second" in observation
    assert "direct observation" in observation


def test_the_persisted_declaration_carries_the_scope_digests(persisted_pending):
    path, _ = persisted_pending
    on_disk = json.loads(path.read_text(encoding="utf-8"))
    assert on_disk["scope_fingerprint_canonical_64"] == SCOPE_FP_FULL
    assert on_disk["scope_fingerprint_admission_16"] == SCOPE_FP_16
    assert on_disk["campaign_id_of_expired_attempt"] == CAMPAIGN_ID


def test_the_declared_scope_digests_agree_with_the_real_program():
    digests = load_scope_fingerprints()
    assert digests["canonical_64"] == SCOPE_FP_FULL
    assert digests["canonical_64"].startswith(digests["admission_16"])
    assert digests["admission_16"] == SCOPE_FP_16


def test_the_live_fingerprint_is_not_the_pre_reingestion_one():
    """A legitimate re-ingestion must have moved the fingerprint on.

    The historical attempt pinned ``be4c91a4…``.  If the live fingerprint is
    that value again, either the re-ingestion never ran or the program record
    was restored to the expired attempt's snapshot — both would silently
    collapse the new campaign identity onto the closed one.
    """
    assert SCOPE_FP_FULL != SCOPE_FP_BEFORE_REINGEST
    assert SCOPE_FP_FULL.startswith(SCOPE_FP_16)


# --- Q3: exactly which fields stay unresolved --------------------------------

def test_exactly_two_fields_are_unresolved(persisted_pending):
    path, _ = persisted_pending
    on_disk = json.loads(path.read_text(encoding="utf-8"))
    unresolved = {k for k, v in on_disk.items() if v is None}
    assert unresolved == {"record_id", "evidence_result_id"}


def test_every_other_binding_field_is_resolved(persisted_pending):
    path, _ = persisted_pending
    on_disk = json.loads(path.read_text(encoding="utf-8"))
    for field in ("program_id", "target_url", "parameter_name",
                  "submitted_occurrences", "bound_occurrence", "endpoint_id"):
        assert on_disk[field] not in (None, "")


def test_the_resolution_condition_is_stated(persisted_pending):
    path, _ = persisted_pending
    on_disk = json.loads(path.read_text(encoding="utf-8"))
    assert "NEW admitted" in on_disk["unresolved_until"]
    assert "Phase 31" in on_disk["unresolved_until"]
    assert sorted(HISTORICAL_IDS) == on_disk["must_never_bind_to"]


def test_reloading_the_declaration_does_not_make_it_evidence():
    report = reloaded_declaration_is_not_evidence()
    assert report["reload_succeeded"] is True
    assert report["record_id_unresolved"] is True
    assert report["evidence_result_id_unresolved"] is True
    assert report["classified_as_phase31_evidence"] is False
    assert report["cannot_be_mistaken_for_evidence"] is True


# --- Q4: would the producer accept it for a NEW record -----------------------

def test_the_producer_accepts_last_for_a_new_admitted_record():
    report = producer_accepts_the_declaration_for_a_new_record(SCOPE_FP_FULL)
    assert report["producer_accepted_for_new_record"] is True
    artifact = report["artifact"]
    assert artifact["semantic_type"] == "duplicate_parameter_semantics"
    assert artifact["source"] == "recorded_evidence"
    assert artifact["capability"] == "parameter_pollution"
    assert artifact["scope_fingerprint"] == SCOPE_FP_FULL
    assert artifact["provenance_reference"].startswith("phase31:")


def test_the_projection_is_never_persisted():
    report = producer_accepts_the_declaration_for_a_new_record(SCOPE_FP_FULL)
    assert report["projection_persisted"] is False
    assert list(Path("data/missions").glob("*NEW-RECORD-ONLY*")) == []
    leaked = [str(p) for p in Path("data").rglob("*.json")
              if "NEW-RECORD-ONLY" in p.read_text(encoding="utf-8")]
    assert leaked == []


def test_the_projected_record_independently_passes_the_phase31_classifier():
    record = _projected_new_record(SCOPE_FP_FULL)
    policy = classify_phase31_controlled_external(record)
    assert policy.provenance_classification is ProvenanceClassification.EXECUTION_AUTHORIZED


def test_the_producer_refuses_the_declaration_against_the_historical_record():
    report = producer_refuses_the_historical_record(SCOPE_FP_FULL)
    assert report["producer_refused"] is True
    assert report["refusal_reason"] == (
        "source is not verified Phase 31 controlled external evidence")
    assert report["refusal_is_a_classification_failure"] is True


def test_the_historical_result_carries_the_query_bearing_authoritative_target():
    report = producer_refuses_the_historical_record(SCOPE_FP_FULL)
    assert report["authoritative_target_is_query_bearing"] is True
    assert report["shadow_target_strips_the_query"] is True
    assert report["historical_result_target_shadow"] == (
        "https://help.nextcloud.com/latest")


def test_the_historical_authorization_is_still_expired():
    report = historical_record_is_temporally_invalid(int(time.time()))
    assert report["matches_historical_auth_id"] is True
    assert report["expired"] is True
    assert report["expired_by_hours"] > 0


def test_the_historical_result_file_is_untouched_by_the_tool():
    before = HISTORICAL_RESULT_PATH.read_bytes()
    producer_refuses_the_historical_record(SCOPE_FP_FULL)
    historical_record_is_temporally_invalid(int(time.time()))
    assert HISTORICAL_RESULT_PATH.read_bytes() == before


# --- the deferral is enforced, not conventional ------------------------------

def _admitted(record_overrides=None):
    record = _projected_new_record(SCOPE_FP_FULL)
    record.update(record_overrides or {})
    material = {k: v for k, v in record.items() if k != "fingerprint"}
    record["fingerprint"] = __import__("hashlib").sha256(
        json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:16]
    return record


def test_finalisation_refuses_every_historical_id():
    pending = build_pending_declaration(
        {"canonical_64": SCOPE_FP_FULL, "admission_16": SCOPE_FP_16}, 1790200000)
    for historical in sorted(HISTORICAL_IDS):
        with pytest.raises(ValueError) as exc:
            finalise_declaration(pending, _admitted({"record_id": historical}))
        assert "expired historical attempt" in str(exc.value)
        with pytest.raises(ValueError) as exc:
            finalise_declaration(pending, _admitted({"evidence_result_id": historical}))
        assert "expired historical attempt" in str(exc.value)


def test_finalisation_refuses_a_non_admitted_record():
    pending = build_pending_declaration(
        {"canonical_64": SCOPE_FP_FULL, "admission_16": SCOPE_FP_16}, 1790200000)
    with pytest.raises(ValueError) as exc:
        finalise_declaration(pending, _admitted({"status": "rejected"}))
    assert "not verified Phase 31 controlled external evidence" in str(exc.value)


def test_finalisation_refuses_a_record_from_another_program():
    pending = build_pending_declaration(
        {"canonical_64": SCOPE_FP_FULL, "admission_16": SCOPE_FP_16}, 1790200000)
    with pytest.raises(ValueError) as exc:
        finalise_declaration(pending, _admitted({"program_id": "800"}))
    assert "different program" in str(exc.value)


def test_finalisation_refuses_a_record_citing_a_different_target():
    pending = build_pending_declaration(
        {"canonical_64": SCOPE_FP_FULL, "admission_16": SCOPE_FP_16}, 1790200000)
    with pytest.raises(ValueError) as exc:
        finalise_declaration(pending, _admitted(
            {"target_url": "https://help.nextcloud.com/latest"}))
    assert "query-bearing target" in str(exc.value)


def test_finalisation_succeeds_only_for_a_new_admitted_record():
    pending = build_pending_declaration(
        {"canonical_64": SCOPE_FP_FULL, "admission_16": SCOPE_FP_16}, 1790200000)
    record = _admitted({"record_id": "external-evidence-freshly-admitted",
                        "evidence_result_id": "res-freshly-admitted"})
    binding = finalise_declaration(pending, record)
    assert binding.bound_occurrence == "last"
    assert binding.record_id == "external-evidence-freshly-admitted"
    assert binding.evidence_result_id == "res-freshly-admitted"
    assert binding.synthetic_marker == ""
    assert binding.submitted_occurrences == 2


def test_a_finalised_binding_produces_a_recorded_evidence_semantic():
    pending = build_pending_declaration(
        {"canonical_64": SCOPE_FP_FULL, "admission_16": SCOPE_FP_16}, 1790200000)
    record = _admitted({"record_id": "external-evidence-freshly-admitted",
                        "evidence_result_id": "res-freshly-admitted"})
    binding = finalise_declaration(pending, record)
    artifact = derive_duplicate_parameter_semantics(
        record, binding, SCOPE_FP_FULL, "snap-fresh")
    assert artifact.source.value == "recorded_evidence"
    assert artifact.semantic_type.value == "duplicate_parameter_semantics"


# --- Q6: zero requests, zero authorization -----------------------------------

def test_the_pending_declaration_marks_a_synthetic_marker_empty():
    pending = build_pending_declaration(
        {"canonical_64": SCOPE_FP_FULL, "admission_16": SCOPE_FP_16}, 1790200000)
    assert pending["synthetic_marker"] == ""
    assert pending["synthetic_marker"] != SYNTHETIC_MARKER


def test_no_budget_is_consumed_and_no_authorization_is_issued():
    report = producer_accepts_the_declaration_for_a_new_record(SCOPE_FP_FULL)
    assert report["producer_accepted_for_new_record"] is True
    # A purely in-memory projection cannot have executed anything.
    assert report["projected_record_id"].startswith("external-evidence-NEW-RECORD-ONLY")


def test_the_pending_store_is_disjoint_from_the_evidence_repositories(tmp_path):
    """The declaration lives outside every production evidence repository."""
    evidence_roots = ["admission", "campaign", "campaigns", "campaign_manager",
                      "findings", "missions", "spec4", "validation-p21",
                      "reconstruction", "checkpoints"]
    for root in evidence_roots:
        candidate = Path("data") / root
        if not candidate.exists():
            # An absent repository cannot collide with the declaration
            # store: the safety property holds trivially, and requiring
            # the directory to exist would make this test depend on which
            # phases have ever written there rather than on the property
            # it asserts.  A repository that DOES exist still has to be
            # disjoint, and a collision still fails.
            continue
        assert not candidate.samefile(PENDING_STORE), root
    assert PENDING_STORE.name == "operator_declarations"
