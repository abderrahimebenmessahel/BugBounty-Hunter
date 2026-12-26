"""Query-bearing target identity in the Phase 31 admission boundary.

Regression coverage for the target-identity conjunction repaired in
``agent/external_controlled_evidence_admission.py``.

The frozen ``LiveValidationRunner._safe_target`` strips the query string from
``LiveEvidenceRecord.target`` while the frozen scope gate retains the exact
authorized URL inside ``scope_decision['target']``.  The admission gate
compares the record's ``target_url`` against that authoritative decision form
so a query-bearing target can satisfy both the mission-reference check and the
live-evidence identity check.  These tests pin both directions: the repair
admits the legitimate query-bearing record and still rejects every mismatch.
"""
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent.controlled_evidence import (ControlledOperationCategory, EvidenceResult,
                                       EvidenceResultStatus)
from agent.external_controlled_evidence_admission import (
    ExternalAdmissionStatus, ExternalControlledEvidenceRecord, _evidence_fingerprint,
    admit_external_controlled_evidence)
from agent.live_authorization import validate_live_authorization
from agent.live_validation import LiveEvidenceRecord, LiveValidationStatus
from agent.mission_control import (MissionPlan, MissionProvenance, MissionState,
                                   MissionStateEnum)
from agent.research_state_kernel import ResearchStateRepository
from ingestion.transport import PROVENANCE_TOKEN_FACTORY
from models.scope import Scope, ScopeAsset

P = "qbt-program"
MISSION_URL = "https://example.test/latest?page=1&page=2"
STRIPPED_URL = "https://example.test/latest"


def _scope():
    return Scope(program_id=P, in_scope=[ScopeAsset(value="example.test")])


def _auth():
    return validate_live_authorization(
        P, "tc-query-bearing", "http_get_evidence", "example.test", "auth-ref-qbt",
        allowed_paths=("/latest",), permitted_methods=frozenset({"GET"}), max_requests=1,
        human_approval_recorded=True, expiration_epoch=200, current_epoch=100)


def _provenance():
    return PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "prov-qbt")


def _evidence_result(request_id):
    return EvidenceResult(
        result_id="res-" + request_id, controlled_request_id=request_id,
        bounded_plan_id="plan-qbt", program_id=P,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="one authorized GET", status=EvidenceResultStatus.COMPLETED,
        status_rationale="completed", evidence_collected=["safe"], reviewer="operator",
        title="query-bearing", description="query-bearing admission check",
        category="security_test_execution", priority="low", rationale="r",
        evidence_references=[], authorized_scope_summary="https://example.test",
        applicable_restrictions=["read only"], test_parameters={"test_case_id": "tc-query-bearing"})


def _live(scope_target, top_target=STRIPPED_URL, scope_decision=None, auth_id=None):
    """Build a live evidence record mimicking the frozen runner's split:
    ``target`` is the query-stripped shadow, ``scope_decision`` carries the
    exact URL the frozen scope gate authorized."""
    auth_id = auth_id if auth_id is not None else _auth().auth_id
    decision = scope_decision if scope_decision is not None else {
        "authorized": True, "reason": "authorized", "auth_id": auth_id,
        "target": scope_target, "method": "GET"}
    return LiveEvidenceRecord(
        "bbh-live-validation-v1", auth_id, P, "tc-query-bearing", "http_get_evidence",
        top_target, "GET", LiveValidationStatus.VERIFIED_LIVE.value, 1, 1, decision,
        "completed", ("safe",))


def _admit(tmp_path, target_url, live, record_target=None, mission_url=MISSION_URL,
           scope_decision=None):
    scope = _scope(); auth = _auth(); prov = _provenance()
    request_id = "req-qbt"
    request = SimpleNamespace(request_id=request_id, program_id=P, provenance_token=prov,
                              test_parameters={"test_case_id": "tc-query-bearing"})
    mission = MissionState(MissionPlan("mission-qbt", P, mission_url, "example.test",
                                       MissionProvenance.LIVE_REAL, {"requests": 1},
                                       ("one request",), "operator-qbt"),
                           MissionStateEnum.EXECUTABLE, ())
    evidence = _evidence_result(request_id)
    record = ExternalControlledEvidenceRecord.create(
        program_id=P, scope=scope, asset_value="example.test",
        target_url=record_target if record_target is not None else target_url, method="GET",
        test_case_id="tc-query-bearing", controlled_request_id=request_id,
        mission_id="mission-qbt", authorization=auth, approval_reference="approval-qbt",
        execution_epoch=100, provenance=prov, evidence_result_id=evidence.result_id,
        live_evidence=live, evidence_fingerprint=_evidence_fingerprint(evidence),
        response_status="200", safe_response_metadata={"Content-Type": "text/plain"},
        bounded_preview="safe", valid_until_epoch=200)
    repo = ResearchStateRepository(Path(tmp_path), P)
    return admit_external_controlled_evidence(
        repository=repo, record=record, scope=scope, authorization=auth, mission=mission,
        controlled_request=request, evidence_result=evidence, live_evidence=live,
        current_epoch=100), repo


def test_query_bearing_target_admitted(tmp_path):
    """The repaired conjunction: query-bearing target_url matches both the
    query-bearing mission reference and the frozen scope decision target."""
    live = _live(MISSION_URL)
    decision, _ = _admit(tmp_path, MISSION_URL, live)
    assert decision.status is ExternalAdmissionStatus.ADMITTED


def test_query_stripped_record_still_rejected(tmp_path):
    """A stripped target_url cannot match the query-bearing mission reference;
    identity is preserved, not relaxed to a path-only comparison."""
    live = _live(MISSION_URL)
    decision, _ = _admit(tmp_path, STRIPPED_URL, live)
    assert decision.status is ExternalAdmissionStatus.REJECTED
    assert decision.reason == "execution_invalid"


def test_scope_decision_mismatch_rejected(tmp_path):
    """The authoritative decision target must agree with the record's
    target_url; a divergent query is an identity failure, not a warning."""
    live = _live("https://example.test/latest?page=3&page=4")
    decision, _ = _admit(tmp_path, MISSION_URL, live)
    assert decision.status is ExternalAdmissionStatus.REJECTED
    assert decision.reason == "evidence_invalid"


def test_fallback_when_decision_carries_no_target(tmp_path):
    """Historical compatibility: records whose scope decision carries no
    target still compare against the sanitized shadow, as before the repair."""
    live = _live(None, top_target=MISSION_URL, scope_decision={"scope": "authorized"})
    decision, _ = _admit(tmp_path, MISSION_URL, live)
    assert decision.status is ExternalAdmissionStatus.ADMITTED


def test_query_bearing_replay_round_trips(tmp_path):
    """An admitted query-bearing record replays with its query intact and its
    fingerprint verified, so downstream consumers see the exact identity."""
    from agent.external_controlled_evidence_admission import replay_admitted_external_evidence
    live = _live(MISSION_URL)
    _, repo = _admit(tmp_path, MISSION_URL, live)
    records = replay_admitted_external_evidence(repo, P)
    assert len(records) == 1
    assert records[0]["target_url"] == MISSION_URL
    assert "page=1&page=2" in records[0]["target_url"]


def test_admission_issues_no_network_requests(tmp_path):
    """Every admission stays offline: the gate is post-execution only."""
    import socket
    live = _live(MISSION_URL)
    blocked = []
    real_connect = socket.socket.connect

    def guard(self, address):
        blocked.append(address)
        raise OSError("admission must not open sockets")

    socket.socket.connect = guard
    try:
        decision, _ = _admit(tmp_path, MISSION_URL, live)
    finally:
        socket.socket.connect = real_connect
    assert not blocked
    assert decision.status is ExternalAdmissionStatus.ADMITTED
