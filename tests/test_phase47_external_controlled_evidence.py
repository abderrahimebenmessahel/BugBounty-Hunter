"""Offline tests for the Phase 31 external-evidence admission boundary."""
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent.controlled_evidence import EvidenceResultStatus
from agent.external_controlled_evidence_admission import (
    ExternalAdmissionStatus, ExternalControlledEvidenceRecord, _evidence_fingerprint,
    admit_external_controlled_evidence, replay_admitted_external_evidence)
from agent.live_authorization import validate_live_authorization
from agent.live_validation import LiveEvidenceRecord, LiveValidationStatus
from agent.mission_control import MissionPlan, MissionProvenance, MissionState, MissionStateEnum
from agent.research_state_kernel import ResearchStateRepository
from agent.trusted_semantic_sources import (SemanticSourceKind, classify_phase31_controlled_external,
                                             POLICIES)
from ingestion.transport import PROVENANCE_TOKEN_FACTORY, ProvenanceClassification
from models.scope import Scope, ScopeAsset

P = "phase47-program"
URL = "https://example.test/first-observation"


class Evidence:
    result_id = "result-47"; controlled_request_id = "request-47"; program_id = P
    status = EvidenceResultStatus.COMPLETED; evidence_collected = ("safe",)
    def to_dict(self):
        return {"result_id": self.result_id, "controlled_request_id": self.controlled_request_id,
                "program_id": self.program_id, "status": self.status.value, "evidence_collected": list(self.evidence_collected)}


def artifacts(tmp_path):
    scope = Scope(program_id=P, in_scope=[ScopeAsset(value="example.test")])
    auth = validate_live_authorization(P, "test-47", "excessive_data_exposure", "example.test", "auth-ref-47",
                                      allowed_paths=("/first-observation",), max_requests=1,
                                      human_approval_recorded=True, expiration_epoch=200, current_epoch=100)
    provenance = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "prov-47")
    request = SimpleNamespace(request_id="request-47", program_id=P, provenance_token=provenance,
                              test_parameters={"test_case_id": "test-47"})
    mission = MissionState(MissionPlan("mission-47", P, URL, "example.test", MissionProvenance.LIVE_REAL,
                                       {"requests": 1}, ("one request",), "operator-47"),
                           MissionStateEnum.EXECUTABLE, ())
    live = LiveEvidenceRecord("bbh-live-validation-v1", auth.auth_id, P, "test-47",
                              "excessive_data_exposure", URL, "GET", LiveValidationStatus.VERIFIED_LIVE.value,
                              1, 1, {"scope": "authorized"}, "completed", ("safe",))
    evidence = Evidence()
    record = ExternalControlledEvidenceRecord.create(
        program_id=P, scope=scope, asset_value="example.test", target_url=URL, method="GET",
        test_case_id="test-47", controlled_request_id="request-47", mission_id="mission-47",
        authorization=auth, approval_reference="approval-47", execution_epoch=100, provenance=provenance,
        evidence_result_id=evidence.result_id, live_evidence=live,
        evidence_fingerprint=_evidence_fingerprint(evidence), response_status="200",
        safe_response_metadata={"Content-Type": "text/plain"}, bounded_preview="safe", valid_until_epoch=200)
    return scope, auth, provenance, request, mission, live, evidence, record


def admit(tmp_path, record=None, **changes):
    scope, auth, provenance, request, mission, live, evidence, original = artifacts(tmp_path)
    record = record or original
    values = {"scope": scope, "authorization": auth, "mission": mission, "controlled_request": request,
              "evidence_result": evidence, "live_evidence": live, "current_epoch": 100}
    values.update(changes)
    repo = ResearchStateRepository(Path(tmp_path), P)
    return admit_external_controlled_evidence(repository=repo, record=record, **values), repo


def test_valid_phase31_record_is_admitted_and_replayable(tmp_path):
    decision, repo = admit(tmp_path)
    assert decision.status is ExternalAdmissionStatus.ADMITTED
    assert repo.load_snapshot() == decision.snapshot
    records = repo.load_records()
    assert records[0]["transport_type"] == "HttpBugcrowdTransport"
    admitted = replay_admitted_external_evidence(repo, P)
    assert len(admitted) == 1
    assert classify_phase31_controlled_external(admitted[0]).kind is SemanticSourceKind.PHASE31_CONTROLLED_EXTERNAL
    with pytest.raises(ValueError):
        classify_phase31_controlled_external({"record_id": "external-evidence-forged"})


@pytest.mark.parametrize("mutation", [
    lambda r: replace(r, fingerprint="forged"),
    lambda r: replace(r, transport_type="UnknownTransport"),
    lambda r: replace(r, provenance_classification=ProvenanceClassification.ARCHITECTURE_ONLY.value),
    lambda r: replace(r, program_id="foreign"),
    lambda r: replace(r, asset_value="other.test"),
    lambda r: replace(r, target_url="https://outside.test/first-observation"),
    lambda r: replace(r, method="POST"),
    lambda r: replace(r, path="/other"),
    lambda r: replace(r, test_case_id="other-case"),
    lambda r: replace(r, controlled_request_id="other-request"),
    lambda r: replace(r, mission_id="other-mission"),
    lambda r: replace(r, live_authorization_reference="other-auth"),
    lambda r: replace(r, approval_reference=""),
    lambda r: replace(r, evidence_result_id="other-result"),
    lambda r: replace(r, live_evidence_fingerprint="forged"),
    lambda r: replace(r, evidence_fingerprint="forged"),
    lambda r: replace(r, valid_until_epoch=99),
])
def test_mismatches_fail_closed(tmp_path, mutation):
    original = artifacts(tmp_path)[-1]
    decision, _ = admit(tmp_path, mutation(original))
    assert decision.status is ExternalAdmissionStatus.REJECTED
    assert decision.execution_authorized is False


def test_wrong_scope_request_and_live_evidence_fail_closed(tmp_path):
    record = artifacts(tmp_path)[-1]
    foreign_scope = Scope(program_id=P, in_scope=[ScopeAsset(value="foreign.test")])
    decision, _ = admit(tmp_path, record, scope=foreign_scope)
    assert decision.status is ExternalAdmissionStatus.REJECTED
    bad_request = SimpleNamespace(request_id="request-47", program_id=P,
                                  provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "p"),
                                  test_parameters={"test_case_id": "other"})
    decision, _ = admit(tmp_path, record, controlled_request=bad_request)
    assert decision.status is ExternalAdmissionStatus.REJECTED
    bad_live = replace(artifacts(tmp_path)[5], target="https://example.test/other")
    decision, _ = admit(tmp_path, record, live_evidence=bad_live)
    assert decision.status is ExternalAdmissionStatus.REJECTED


def test_duplicate_replay_and_policy_preservation(tmp_path):
    scope, auth, provenance, request, mission, live, evidence, record = artifacts(tmp_path)
    repo = ResearchStateRepository(Path(tmp_path), P)
    decision = admit_external_controlled_evidence(repository=repo, record=record, scope=scope, authorization=auth,
        mission=mission, controlled_request=request, evidence_result=evidence, live_evidence=live, current_epoch=100)
    assert decision.status is ExternalAdmissionStatus.ADMITTED
    second = admit_external_controlled_evidence(repository=repo, record=record, scope=scope, authorization=auth,
        mission=mission, controlled_request=request, evidence_result=evidence, live_evidence=live, current_epoch=100)
    assert second.status is ExternalAdmissionStatus.REJECTED
    assert POLICIES[SemanticSourceKind.FUTURE_EXTERNAL].admitted is False
    assert POLICIES[SemanticSourceKind.LOCAL_ARCHITECTURE_FIXTURE].provenance_classification is ProvenanceClassification.ARCHITECTURE_ONLY


def test_admission_module_has_no_execution_surface():
    import agent.external_controlled_evidence_admission as module
    source = Path(module.__file__).read_text(encoding="utf-8")
    for forbidden in ("import requests", "import httpx", "import socket", "import dns", "subprocess",
                      "LiveAuthorization(", "ControlledExecutionGate(", "HttpGetEvidenceAdapter("):
        assert forbidden not in source
