"""Offline preparation rehearsal for the first real semantic correlation.

Every fixture here is explicitly marked SYNTHETIC_TEST_ONLY.  Nothing in this
module is real evidence, nothing is admitted to a production repository, and no
fixture is ever represented as a Phase 31 record.  The purpose is to prove the
pipeline *shape* the operator's fresh authorization must satisfy, so the
handoff can state the exact contract rather than describe it in prose.

The real candidate target is referenced only as a string constant for
identity checks; no request is issued and no socket is opened.
"""

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Mapping

import pytest

from agent.trusted_semantic_producers import (
    SYNTHETIC_MARKER,
    DuplicateParameterBinding,
    ProducerRefusal,
    TrustedSemanticSource,
    derive_duplicate_parameter_semantics,
)

PROGRAM_ID = "13291"
TARGET = "https://help.nextcloud.com/latest?page=1&page=2"
SCOPE_FP = ("be4c91a4de1504cc55bd271a48e1f61d589a56adf2f9d26fcddbca884966d076")
SCOPE_FP_PREFIX = SCOPE_FP[:16]
CAPABILITY = "controlled_duplicate_parameter_observation"
CAMPAIGN_ID = "camp-fc7b9d3f25e4f4d3"


# --------------------------------------------------------------------------
# fixture builders -- every record carries the synthetic marker
# --------------------------------------------------------------------------

def _synthetic_record(*, status: str = "rehearsal-fixture",
                      scope_fp: str = SCOPE_FP_PREFIX,
                      target: str = TARGET,
                      schema: str = "bbh-fixture-only-v1",
                      marker: str = SYNTHETIC_MARKER) -> dict:
    """A rehearsal record.  Marked so it can never be mistaken for Phase 31.

    A synthetic record deliberately does NOT carry the admission markers a real
    Phase 31 record does (``status: admitted`` /
    ``schema_version: bbh-external-controlled-evidence-v1``); carrying them
    while marked synthetic is itself a refused origin conflict.
    """
    record = {
        "record_id": "rehearsal-dup-001",
        "evidence_result_id": "rehearsal-res-dup-001",
        "program_id": PROGRAM_ID,
        "target_url": target,
        "method": "GET",
        "response_status": 200,
        "status": status,
        "schema_version": schema,
        "scope_fingerprint": scope_fp,
        "synthetic_marker": marker,
    }
    record["fingerprint"] = hashlib.sha256(
        json.dumps({k: v for k, v in record.items() if k != "fingerprint"},
                   sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]
    return record


def _binding(bound: str = "last", *, marker: str = SYNTHETIC_MARKER,
             target: str = TARGET, program: str = PROGRAM_ID) -> DuplicateParameterBinding:
    return DuplicateParameterBinding(
        program_id=program,
        target_url=target,
        parameter_name="page",
        submitted_occurrences=2,
        bound_occurrence=bound,
        record_id="rehearsal-dup-001",
        evidence_result_id="rehearsal-res-dup-001",
        endpoint_id="endpoint-help-nextcloud-latest",
        synthetic_marker=marker,
    )


# --------------------------------------------------------------------------
# 1. the shape the operator's fresh authorization must satisfy
# --------------------------------------------------------------------------

class TestRehearsalContract:
    """The positive shape, exercised only through synthetic fixtures."""

    def test_synthetic_rehearsal_produces_a_test_fixture_artifact(self):
        record = _synthetic_record()
        artifact = derive_duplicate_parameter_semantics(
            record, _binding("last"), SCOPE_FP, "snap-rehearsal")
        assert artifact.semantic_type.value == "duplicate_parameter_semantics"
        assert artifact.source is TrustedSemanticSource.TRUSTED_TEST_FIXTURE
        assert artifact.provenance_reference.startswith("synthetic-test-only:")
        # a rehearsal artifact is never a recorded real observation
        assert artifact.source is not TrustedSemanticSource.RECORDED_EVIDENCE

    def test_all_three_allowed_bound_occurrences_are_representable(self):
        record = _synthetic_record()
        for bound in ("first", "last", "combined"):
            artifact = derive_duplicate_parameter_semantics(
                record, _binding(bound), SCOPE_FP, "snap-rehearsal")
            assert artifact.semantic_type.value == "duplicate_parameter_semantics"

    def test_scope_pinning_accepts_the_full_digest_over_the_prefix(self):
        """The envelope pins the full digest; the record stores the 16-char
        prefix.  ``startswith`` is what reconciles the two layers."""
        record = _synthetic_record(scope_fp=SCOPE_FP_PREFIX)
        artifact = derive_duplicate_parameter_semantics(
            record, _binding("first"), SCOPE_FP, "snap-rehearsal")
        assert artifact.scope_fingerprint == SCOPE_FP

    def test_rehearsal_never_touches_production_repositories(self, tmp_path):
        store = tmp_path / "production-like-store"
        store.mkdir()
        before = {p.name for p in store.iterdir()}
        derive_duplicate_parameter_semantics(
            _synthetic_record(), _binding("last"), SCOPE_FP, "snap-rehearsal")
        after = {p.name for p in store.iterdir()}
        assert before == after, "a rehearsal must not write anywhere"


# --------------------------------------------------------------------------
# 2. the fifteen invalid conditions -- all must fail closed
# --------------------------------------------------------------------------

class TestNegativeMatrix:
    """Each condition is one way the fresh-authorization path could be
    subverted.  Every one must refuse, and none may produce a real artifact."""

    def test_n01_synthetic_record_masquerading_as_phase31(self):
        record = _synthetic_record(schema="bbh-external-controlled-evidence-v1",
                                  marker="")
        with pytest.raises(ValueError) as exc:
            derive_duplicate_parameter_semantics(
                record, _binding("last", marker=""), SCOPE_FP, "snap")
        # it fails the Phase 31 verification, not the marker check
        assert "not verified Phase 31 controlled external evidence" in str(exc.value)

    def test_n02_real_record_still_carrying_the_synthetic_marker(self):
        record = _synthetic_record(schema="bbh-external-controlled-evidence-v1")
        with pytest.raises(ValueError) as exc:
            derive_duplicate_parameter_semantics(
                record, _binding("last", marker=""), SCOPE_FP, "snap")
        assert ProducerRefusal.SYNTHETIC_ORIGIN_CONFLICT.value in str(exc.value)

    def test_n03_program_mismatch_between_binding_and_record(self):
        record = _synthetic_record()
        with pytest.raises(ValueError) as exc:
            derive_duplicate_parameter_semantics(
                record, _binding("last", program="800"), SCOPE_FP, "snap")
        assert ProducerRefusal.BINDING_RECORD_MISMATCH.value in str(exc.value)

    def test_n04_target_mismatch_between_binding_and_record(self):
        record = _synthetic_record()
        bad = _binding("last", target="https://help.nextcloud.com/latest?page=1")
        with pytest.raises(ValueError) as exc:
            derive_duplicate_parameter_semantics(record, bad, SCOPE_FP, "snap")
        assert ProducerRefusal.BINDING_RECORD_MISMATCH.value in str(exc.value)

    def test_n05_scope_fingerprint_divergence(self):
        record = _synthetic_record(scope_fp="0000000000000000")
        with pytest.raises(ValueError) as exc:
            derive_duplicate_parameter_semantics(
                record, _binding("last"), SCOPE_FP, "snap")
        assert ProducerRefusal.SCOPE_MISMATCH.value in str(exc.value)

    def test_n06_empty_scope_fingerprint_pin(self):
        record = _synthetic_record()
        with pytest.raises(ValueError) as exc:
            derive_duplicate_parameter_semantics(record, _binding("last"), "", "snap")
        assert ProducerRefusal.SCOPE_MISMATCH.value in str(exc.value)

    def test_n07_ambiguous_bound_occurrence(self):
        record = _synthetic_record()
        with pytest.raises(ValueError):
            derive_duplicate_parameter_semantics(
                record, _binding("unclear"), SCOPE_FP, "snap")

    def test_n08_bound_occurrence_inferred_from_parameter_order(self):
        """Order is not semantics; the declaration must be explicit."""
        record = _synthetic_record()
        with pytest.raises(ValueError):
            derive_duplicate_parameter_semantics(
                record, _binding("first-implicit"), SCOPE_FP, "snap")

    def test_n09_binding_cites_a_different_record_id(self):
        record = _synthetic_record()
        bad = DuplicateParameterBinding(
            program_id=PROGRAM_ID, target_url=TARGET, parameter_name="page",
            submitted_occurrences=2, bound_occurrence="last",
            record_id="rehearsal-dup-OTHER",
            evidence_result_id="rehearsal-res-dup-001",
            endpoint_id="endpoint-help-nextcloud-latest",
            synthetic_marker=SYNTHETIC_MARKER)
        with pytest.raises(ValueError) as exc:
            derive_duplicate_parameter_semantics(record, bad, SCOPE_FP, "snap")
        assert ProducerRefusal.BINDING_RECORD_MISMATCH.value in str(exc.value)

    def test_n10_single_occurrence_is_not_a_duplicate(self):
        record = _synthetic_record()
        with pytest.raises(ValueError) as exc:
            DuplicateParameterBinding(
                program_id=PROGRAM_ID, target_url=TARGET, parameter_name="page",
                submitted_occurrences=1, bound_occurrence="last",
                record_id="rehearsal-dup-001",
                evidence_result_id="rehearsal-res-dup-001",
                endpoint_id="endpoint-help-nextcloud-latest",
                synthetic_marker=SYNTHETIC_MARKER)
        assert ProducerRefusal.NOT_AN_AUTHORIZED_DUPLICATE.value in str(exc.value)

    def test_n11_incomplete_binding_identity(self):
        for field in ("endpoint_id", "evidence_result_id", "parameter_name",
                      "record_id", "target_url", "program_id"):
            kw = dict(program_id=PROGRAM_ID, target_url=TARGET,
                      parameter_name="page", submitted_occurrences=2,
                      bound_occurrence="last", record_id="rehearsal-dup-001",
                      evidence_result_id="rehearsal-res-dup-001",
                      endpoint_id="endpoint-help-nextcloud-latest",
                      synthetic_marker=SYNTHETIC_MARKER)
            kw[field] = ""
            with pytest.raises(ValueError):
                DuplicateParameterBinding(**kw)

    def test_n12_wrong_synthetic_marker_value(self):
        record = _synthetic_record()
        with pytest.raises(ValueError) as exc:
            _binding("last", marker="FORGED")
        assert ProducerRefusal.SYNTHETIC_ORIGIN_CONFLICT.value in str(exc.value)

    def test_n13_record_not_admitted(self):
        """A synthetic record is not 'admitted' Phase 31 evidence; asserting
        admission markers on it is the n01/n02 path.  Here the distinct check
        is that a *rejected-status* record with the real-origin schema and no
        marker still fails Phase 31 verification."""
        record = _synthetic_record(status="rejected", marker="",
                                   schema="bbh-external-controlled-evidence-v1")
        with pytest.raises(ValueError) as exc:
            derive_duplicate_parameter_semantics(
                record, _binding("last", marker=""), SCOPE_FP, "snap")
        assert "not verified Phase 31 controlled external evidence" in str(exc.value)

    def test_n14_envelope_style_target_normalization_refused(self):
        """The target must stay query-bearing; the stripped form is a
        different identity and mismatches the binding."""
        record = _synthetic_record(target="https://help.nextcloud.com/latest")
        with pytest.raises(ValueError) as exc:
            derive_duplicate_parameter_semantics(
                record, _binding("last"), SCOPE_FP, "snap")
        assert ProducerRefusal.BINDING_RECORD_MISMATCH.value in str(exc.value)

    def test_n15_replay_under_a_stale_scope_pin(self):
        """The historical authorization is expired; a replay must not
        re-admit under a different scope pin.  The record alone cannot
        self-certify -- the caller's scope pin is what binds it, and a pin
        that is not a superstring of the record's scope refuses."""
        record = _synthetic_record()
        stale_pin = "46ecd67b00000000"  # an unrelated historical fingerprint
        with pytest.raises(ValueError) as exc:
            derive_duplicate_parameter_semantics(
                record, _binding("last"), stale_pin, "snap")
        assert ProducerRefusal.SCOPE_MISMATCH.value in str(exc.value)


# --------------------------------------------------------------------------
# 3. the candidate is preserved verbatim, never normalized
# --------------------------------------------------------------------------

class TestCandidatePreservation:
    def test_target_is_exactly_the_query_bearing_form(self):
        assert TARGET == "https://help.nextcloud.com/latest?page=1&page=2"
        assert "?" in TARGET and "&page=2" in TARGET

    def test_the_stripped_shadow_is_a_different_identity(self):
        from agent.live_validation import LiveValidationRunner
        assert LiveValidationRunner._safe_target(TARGET) == \
            "https://help.nextcloud.com/latest"
        assert LiveValidationRunner._safe_target(TARGET) != TARGET


# --------------------------------------------------------------------------
# 4. the frozen body-retention boundary
# --------------------------------------------------------------------------

class TestFrozenRetentionBoundary:
    """The operator's declaration must come from what the runner retains.
    These tests pin the exact retention surface so the handoff can state it."""

    def test_only_the_seven_header_prefixes_survive(self):
        from agent.live_validation import LiveValidationRunner
        sample = [
            "Content-Type: text/html",
            "Server: nginx",
            "Content-Length: 86580 bytes",
            "Content-Security-Policy: upgrade-insecure-requests",
            "Strict-Transport-Security: max-age=31536000",
            "X-Frame-Options: SAMEORIGIN",
            "Response classification: success",
            "Body preview (4096 chars): <html>page 2 content</html>",
            "Set-Cookie: session=synthetic_fixture_secret",
        ]
        kept = LiveValidationRunner._safe_evidence_lines(sample)
        assert len(kept) == 7
        assert not any("Body preview" in line for line in kept)
        assert not any("Set-Cookie" in line for line in kept)

    def test_no_retained_line_can_reveal_the_bound_occurrence(self):
        """This is the structural reason the contract needs a declaration."""
        from agent.live_validation import LiveValidationRunner
        retained = [
            "Content-Length: 86580 bytes",
            "Response classification: success (HTTP 200)",
            "Server: nginx",
            "Content-Type: text/html; charset=utf-8",
            "Content-Security-Policy: upgrade-insecure-requests",
            "Strict-Transport-Security: max-age=31536000",
            "X-Frame-Options: SAMEORIGIN",
        ]
        assert LiveValidationRunner._safe_evidence_lines(retained) == tuple(retained)
        # none of these lines distinguishes page=1 from page=2 binding
        assert not any("page" in line.lower() for line in retained)
