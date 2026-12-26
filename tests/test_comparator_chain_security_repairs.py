"""Focused offline regressions for comparator and chain security repairs."""

from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence, Tuple

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.candidate_finding import derive_candidate_finding  # noqa: E402
from agent.chain_composer import compose_chains  # noqa: E402
from agent.chain_discovery import (  # noqa: E402
    KnowledgeRecord, compact_edge_dict, expand_edge_dict,
    generate_candidate_edges, suggest_candidate_edges, validate_candidate_edge)
from agent.independent_reproduction import (  # noqa: E402
    BLOCKED, INCONCLUSIVE, SUPPORTED, _compare,
    execute_candidate_reproduction, verification_request_for_candidate)
from agent.response_observation import (  # noqa: E402
    _response_payload_digest, capture_response_observation,
    compare_response_observations, load_response_observations)

CAPABILITY = "controlled_principal_differential_observation"
TARGET = "https://alpha.example.com/account"
ORIGINAL_REFERENCES = {
    "approval_reference": ["approve-original"],
    "authorization_reference": ["authorize-original"],
    "final_approval_reference": ["final-original"],
}
SECOND_REFERENCES = {
    "approval_reference": "approve-independent",
    "authorization_reference": "authorize-independent",
    "final_approval_reference": "final-independent",
}


def _records(
        *, normalized: Sequence[str] = ("n" * 64, "n" * 64),
        statuses: Sequence[int] = (200, 200),
        lengths: Sequence[int] = (128, 128),
        raw_digests: Sequence[str] = ("a" * 64, "b" * 64)
        ) -> List[KnowledgeRecord]:
    records = []
    for index, label in enumerate(("a", "b")):
        records.append(KnowledgeRecord(
            record_id="obs-principal-" + label,
            asset="alpha.example.com", capability_id=CAPABILITY,
            kind="observation", statement="an authorized principal response",
            provenance="authorized offline fixture", confidence="observed",
            supported=True, semantic_family="differential_pair",
            detail={
                "authorization_id": "lauth-" + label,
                "credential_reference": "credential-ref-" + label,
                "response_observation": {
                    "target_url": TARGET,
                    "status_code": statuses[index],
                    "body_length": lengths[index],
                    "body_digest": raw_digests[index],
                    "normalized_body_digest": normalized[index],
                },
            }))
    return records


def _candidate_parts(records: Sequence[KnowledgeRecord]
                     ) -> Tuple[Dict[str, Any], List[Dict[str, Any]],
                                List[Dict[str, str]]]:
    observations = []
    for record in records:
        response = record.detail["response_observation"]
        observations.append({
            "observation_id": record.record_id,
            "asset": record.asset,
            "capability_id": record.capability_id,
            "kind": "observation",
            "request_cost": 1,
            "authorization_id": record.detail["authorization_id"],
            "response_status": str(response["status_code"]),
            "body_digest": response["body_digest"],
            "normalized_body_digest": response["normalized_body_digest"],
            "body_length": response["body_length"],
            "target_url": response["target_url"],
            "target_inputs": {},
            "application_provenance": {
                "source_evidence": "req-principal-" + record.record_id,
                "extraction_method": "authorized_operation",
                "confidence": 1.0,
                "eligibility_reason": "the program evidence named this "
                                      "principal endpoint and input",
            },
            "method": "GET",
            "credential_reference": record.detail["credential_reference"],
        })
    chain = {
        "chain_id": "chain-principal-test",
        "campaign_id": "camp-comparator-test",
        "title": "principal differential",
        "impact": "authorization_context",
        "status": "demonstrated",
        "transitions": [{
            "source": records[0].record_id,
            "target": records[1].record_id,
            "edge_type": "principal_differential",
            "precondition": "two principals",
            "evidence_refs": [record.record_id for record in records],
            "demonstrated": True,
        }],
    }
    authorizations = [{
        "auth_id": record.detail["authorization_id"]} for record in records]
    return chain, observations, authorizations


def _derive_for(records: Sequence[KnowledgeRecord]) -> Any:
    chain, observations, authorizations = _candidate_parts(records)
    return derive_candidate_finding(
        chain=chain, observations=observations, authorizations=authorizations,
        campaign_id="camp-comparator-test", program_id="prog-comparator-test")


def _principal_validation(records: Sequence[KnowledgeRecord]) -> Any:
    edge = next(edge for edge in generate_candidate_edges(records)
                if edge.relationship == "principal_differential")
    return validate_candidate_edge(edge, records)


def _valid_candidate() -> Dict[str, Any]:
    candidate = _derive_for(_records(normalized=("n" * 64, "m" * 64)))
    assert candidate is not None
    assert candidate["comparison"]["fields"] == ["normalized_body_digest"]
    return candidate


def _request(candidate: Mapping[str, Any]) -> Dict[str, Any]:
    return verification_request_for_candidate(
        campaign_id="camp-comparator-test", candidate=candidate,
        original_references=ORIGINAL_REFERENCES, attempt_nonce="offline-test")


def _reproduction_step(auth_id: str, *, normalized: str,
                       status: int = 200, length: int = 128,
                       raw_digest: str = "r" * 64) -> Dict[str, Any]:
    return {
        "auth_id": auth_id,
        "response": {
            "status_code": status,
            "body_digest": raw_digest,
            "normalized_body_digest": normalized,
            "body_length": length,
        },
    }


@pytest.mark.parametrize(
    "records",
    [
        _records(statuses=(200, 201)),
        _records(lengths=(128, 129)),
    ],
    ids=("status-only", "nonce-length-only"),
)
def test_principal_pair_requires_normalized_content_delta(
        records: Sequence[KnowledgeRecord]) -> None:
    """Status/length changes and raw nonce bytes are not content deltas."""
    validation = _principal_validation(records)
    assert validation.status == "hypothetical"
    assert "normalized body content is indistinguishable" in validation.reasons[0]
    assert _derive_for(records) is None


def test_real_normalized_content_delta_remains_actionable() -> None:
    records = _records(normalized=("n" * 64, "m" * 64))
    validation = _principal_validation(records)
    assert validation.status == "supported", validation
    candidate = _derive_for(records)
    assert candidate is not None
    assert candidate["comparison"]["fields"] == ["normalized_body_digest"]


@pytest.mark.parametrize("legacy_fields", [
    ["response_status"],
    ["normalized_body_digest", "body_length"],
], ids=("legacy-status-only", "legacy-nonce-length"))
def test_independent_reproduction_refuses_comparison_without_original_delta(
        legacy_fields: Sequence[str], tmp_path: Path) -> None:
    """Persisted legacy comparators fail closed before any request or I/O."""
    candidate = _valid_candidate()
    candidate["comparison"]["fields"] = list(legacy_fields)
    candidate["evidence"][1]["normalized_body_digest"] = (
        candidate["evidence"][0]["normalized_body_digest"])
    candidate["evidence"][0]["response_status"] = "200"
    candidate["evidence"][1]["response_status"] = "201"
    candidate["evidence"][1]["body_length"] += 1
    unused_data_dir = tmp_path / "reproduction-must-not-start"
    outcome = execute_candidate_reproduction(
        request=_request(candidate), data_dir=unused_data_dir,
        program={}, scope_evidence=None, current_epoch=1_700_000_000,
        **SECOND_REFERENCES)
    assert outcome["status"] == BLOCKED
    assert outcome["requests_executed"] == 0
    assert "normalized" in outcome["reason"]
    assert not unused_data_dir.exists()


def test_independent_support_requires_fresh_normalized_content_delta() -> None:
    candidate = _valid_candidate()
    steps = [
        _reproduction_step("lauth-new-a", normalized="x" * 64),
        _reproduction_step("lauth-new-b", normalized="y" * 64),
    ]
    outcome = _compare(candidate, _request(candidate), steps,
                       current_epoch=1_700_000_000, requests_executed=2)
    assert outcome["status"] == SUPPORTED


def test_independent_nonce_length_only_delta_is_not_supported() -> None:
    candidate = _valid_candidate()
    candidate["comparison"]["fields"] = [
        "normalized_body_digest", "body_length"]
    steps = [
        _reproduction_step("lauth-new-a", normalized="x" * 64,
                           length=128, raw_digest="a" * 64),
        _reproduction_step("lauth-new-b", normalized="x" * 64,
                           length=129, raw_digest="b" * 64),
    ]
    outcome = _compare(candidate, _request(candidate), steps,
                       current_epoch=1_700_000_000, requests_executed=2)
    assert outcome["status"] == INCONCLUSIVE
    assert outcome["status"] != SUPPORTED


class _DependsOnProvider:
    name = "offline-model"
    model = "fixture"

    def available(self) -> bool:
        return True

    def complete(self, system: str, prompt: str, **kwargs: Any) -> Any:
        class Reply:
            success = True
            error = ""
            content = json.dumps({"edges": [{
                "source": "obs-principal-a", "target": "obs-principal-b",
                "relationship": "depends_on",
                "rationale": "an advisory model proposal",
            }]})
        return Reply()


def _compose_record_edge(edge: Any, validation: Any,
                         records: Sequence[KnowledgeRecord]) -> List[Dict[str, Any]]:
    return compose_chains(
        edges=[edge.to_dict()], validations=[validation.to_dict()],
        semantic_by_record={record.record_id: "authorization_context"
                            for record in records},
        asset_by_record={record.record_id: record.asset for record in records},
        demonstrated_records={record.record_id for record in records},
        observation_records={record.record_id for record in records},
        asset_records=set(),
        capability_id_by_record={record.record_id: record.capability_id
                                 for record in records},
        program_id="prog-comparator-test", campaign_id="camp-comparator-test")


def test_model_depends_on_never_promotes_and_compaction_is_exact() -> None:
    records = _records(normalized=("n" * 64, "m" * 64))
    records[1] = dataclasses.replace(records[1], asset="beta.example.com")
    edges, _note = suggest_candidate_edges(
        records, _DependsOnProvider(),
        eligible_assets=["alpha.example.com", "beta.example.com"])
    assert len(edges) == 1
    edge = edges[0]
    assert edge.origin == "model"
    full = edge.to_dict()
    compact = compact_edge_dict(full)
    assert compact["origin"] == "model"
    assert compact["preconditions"] == full["preconditions"]
    assert compact["missing_evidence"] == full["missing_evidence"]
    expanded = expand_edge_dict(compact)
    for field in (
            "edge_id", "origin", "model_provenance", "preconditions",
            "missing_evidence", "contradictions", "confidence_explanation",
            "requires_authorization"):
        assert expanded[field] == full[field]

    validation = validate_candidate_edge(edge, records)
    assert validation.status == "hypothetical"
    chains = _compose_record_edge(edge, validation, records)
    assert len(chains) == 1
    assert chains[0]["status"] == "hypothesis"
    assert not chains[0]["transitions"][0]["demonstrated"]
    _chain, observations, authorizations = _candidate_parts(records)
    assert derive_candidate_finding(
        chain=chains[0], observations=observations,
        authorizations=authorizations, campaign_id="camp-comparator-test",
        program_id="prog-comparator-test") is None

    # Even a stale or forged SUPPORTED validation cannot promote model output.
    stale_validation = dict(validation.to_dict(), status="supported", observed=True)
    stale_chains = compose_chains(
        edges=[full], validations=[stale_validation],
        semantic_by_record={record.record_id: "authorization_context"
                            for record in records},
        asset_by_record={record.record_id: record.asset for record in records},
        demonstrated_records={record.record_id for record in records},
        observation_records={record.record_id for record in records},
        asset_records=set(), capability_id_by_record={},
        program_id="prog-comparator-test", campaign_id="camp-comparator-test")
    assert len(stale_chains) == 1
    assert stale_chains[0]["status"] == "hypothesis"
    assert not stale_chains[0]["transitions"][0]["demonstrated"]


def test_parallel_relationship_types_have_distinct_chain_ids() -> None:
    edges = [
        {"edge_id": "edge-dependency", "source_id": "obs-a",
         "target_id": "obs-b", "relationship": "depends_on",
         "confidence": 0.8},
        {"edge_id": "edge-differential", "source_id": "obs-a",
         "target_id": "obs-b", "relationship": "principal_differential",
         "confidence": 0.8},
    ]
    validations = [
        {"edge_id": "edge-dependency", "status": "supported", "reasons": []},
        {"edge_id": "edge-differential", "status": "supported", "reasons": []},
    ]
    chains = compose_chains(
        edges=edges, validations=validations,
        semantic_by_record={"obs-a": "authorization", "obs-b": "object"},
        asset_by_record={"obs-a": "alpha.example.com",
                         "obs-b": "alpha.example.com"},
        demonstrated_records={"obs-a", "obs-b"},
        observation_records={"obs-a", "obs-b"}, asset_records=set(),
        capability_id_by_record={}, program_id="prog-comparator-test",
        campaign_id="camp-comparator-test")
    assert len(chains) == 2, chains
    assert len({chain["chain_id"] for chain in chains}) == 2
    assert {chain["transitions"][0]["edge_type"] for chain in chains} == {
        "depends_on", "principal_differential"}


def _response(**overrides: Any) -> Dict[str, Any]:
    response = {
        "status_code": 200,
        "differential_signature": "dsig-shared",
        "content_type": "text/html",
        "content_length": 128,
        "redirect_target": "",
        "body_length": 128,
        "body_digest": "a" * 64,
        "normalized_body_digest": "n" * 64,
        "response_classification": "success",
        "structural_markers": ["html_document"],
    }
    response.update(overrides)
    return response


@pytest.mark.parametrize("left,right", [
    ("", "dsig-shared"),
    ("dsig-shared", ""),
    ("", ""),
    ("   ", "dsig-shared"),
])
def test_response_comparison_requires_nonempty_signatures(
        left: str, right: str) -> None:
    result = compare_response_observations(
        _response(differential_signature=left),
        _response(differential_signature=right))
    assert result["verdict"] == "INDETERMINATE"
    assert "nonempty differential signature" in result["reason"]


@pytest.mark.parametrize("field", [
    "content_type", "content_length", "body_length", "body_digest",
    "normalized_body_digest", "response_classification", "structural_markers",
])
def test_response_comparison_asymmetric_facts_are_indeterminate(
        field: str) -> None:
    baseline = _response()
    probe = _response()
    if field in ("content_length", "body_length"):
        baseline[field] = 0
    elif field == "structural_markers":
        baseline.pop(field)
    else:
        baseline[field] = ""
    result = compare_response_observations(baseline, probe)
    assert result["verdict"] == "INDETERMINATE", (field, result)
    assert "only one" in result["reason"]


def test_asymmetric_missing_fact_dominates_another_known_delta() -> None:
    baseline = _response(content_type="")
    probe = _response(status_code=201)
    result = compare_response_observations(baseline, probe)
    assert result["verdict"] == "INDETERMINATE"


@pytest.mark.parametrize("field", ["body_digest", "normalized_body_digest"])
def test_response_comparison_includes_body_digests(field: str) -> None:
    result = compare_response_observations(
        _response(), _response(**{field: "z" * 64}))
    assert result["verdict"] == "DELTA"
    assert [delta["field"] for delta in result["field_deltas"]] == [field]


def test_response_comparison_same_when_all_comparable_facts_agree() -> None:
    complete = compare_response_observations(_response(), _response())
    assert complete["verdict"] == "SAME"

    # Facts absent from BOTH observations are not asymmetric missing evidence.
    minimal = {"status_code": 200, "differential_signature": "dsig-shared"}
    symmetric_absence = compare_response_observations(minimal, dict(minimal))
    assert symmetric_absence["verdict"] == "SAME"


def _captured_response(tmp_path: Path) -> Tuple[Dict[str, Any], Path]:
    record = capture_response_observation(
        tmp_path, asset="alpha.example.com", capability_id=CAPABILITY,
        target_url=TARGET, request_id="req-integrity",
        mission_id="msn-integrity", authorization_id="lauth-integrity",
        program_id="prog-comparator-test",
        evidence_lines=[
            "GET /account -> 200 OK",
            "Content-Length: 128 bytes",
            "Response classification: successful_response",
            "Content-Type: text/html",
            "Body preview (128 chars): <html>principal fixture</html>",
        ])
    assert record is not None
    return record, Path(record["record"])


def _stored_payload(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_payload(path: Path, payload: Mapping[str, Any]) -> None:
    path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")


def test_new_capture_has_full_verifiable_payload_digest(tmp_path: Path) -> None:
    record, path = _captured_response(tmp_path)
    digest = record["response_payload_digest"]
    assert len(digest) == 64
    assert digest == _response_payload_digest(_stored_payload(path))
    loaded = load_response_observations(tmp_path)
    assert len(loaded) == 1
    assert loaded[0]["response_payload_digest"] == digest
    assert loaded[0]["response_payload_integrity"] == "verified"


@pytest.mark.parametrize("field,value", [
    ("schema_version", "bbh-response-observation-v0"),
    ("status_code", 201),
    ("normalized_body_digest", "z" * 64),
    ("authorization_id", "lauth-tampered"),
    ("program_id", "prog-tampered"),
    ("capability_id", "controlled_duplicate_parameter_observation"),
    ("target_url", "https://beta.example.com/other"),
    ("response_payload_digest", "0" * 64),
])
def test_load_rejects_tampered_signed_response(
        field: str, value: Any, tmp_path: Path) -> None:
    _record, path = _captured_response(tmp_path)
    payload = _stored_payload(path)
    payload[field] = value
    _write_payload(path, payload)
    assert load_response_observations(tmp_path) == []
    assert load_response_observations(tmp_path, include_legacy=True) == []


@pytest.mark.parametrize("field", [
    "asset", "capability_id", "target_url", "request_id", "mission_id",
    "authorization_id", "program_id", "differential_signature",
    "observation_digest",
])
def test_load_requires_every_response_binding_field(
        field: str, tmp_path: Path) -> None:
    _record, path = _captured_response(tmp_path)
    payload = _stored_payload(path)
    payload.pop(field)
    # Re-signing cannot compensate for a missing required provenance field.
    payload["response_payload_digest"] = _response_payload_digest(payload)
    _write_payload(path, payload)
    assert load_response_observations(tmp_path, include_legacy=True) == []


def test_load_rejects_filename_observation_digest_mismatch(
        tmp_path: Path) -> None:
    _record, path = _captured_response(tmp_path)
    wrong = path.with_name("robs-00000000000000000000.json")
    path.rename(wrong)
    assert load_response_observations(tmp_path, include_legacy=True) == []


def test_resigning_cannot_forge_observation_identity(tmp_path: Path) -> None:
    _record, path = _captured_response(tmp_path)
    payload = _stored_payload(path)
    forged = "robs-00000000000000000000"
    payload["observation_digest"] = forged
    payload["response_payload_digest"] = _response_payload_digest(payload)
    path.unlink()
    _write_payload(path.with_name(forged + ".json"), payload)
    assert load_response_observations(tmp_path, include_legacy=True) == []


def test_resigning_cannot_forge_target_signature_binding(
        tmp_path: Path) -> None:
    _record, path = _captured_response(tmp_path)
    payload = _stored_payload(path)
    payload["target_url"] = "https://beta.example.com/other"
    payload["response_payload_digest"] = _response_payload_digest(payload)
    _write_payload(path, payload)
    assert load_response_observations(tmp_path, include_legacy=True) == []


def test_unsigned_legacy_record_is_quarantined_by_default(
        tmp_path: Path) -> None:
    _record, path = _captured_response(tmp_path)
    payload = _stored_payload(path)
    payload.pop("response_payload_digest")
    _write_payload(path, payload)

    assert load_response_observations(tmp_path) == []
    legacy = load_response_observations(tmp_path, include_legacy=True)
    assert len(legacy) == 1
    assert legacy[0]["response_payload_integrity"] == "legacy_unsigned"
    assert "response_payload_digest" not in legacy[0]
