"""Offline-only security tests for the sanctioned Phase 31 Bearer lease."""
from __future__ import annotations

import json
import time
from unittest import mock

import pytest

from agent.approval_gate import AuthorizationDecision, DecisionType
from agent.authenticated_execution_context import (
    AuthenticatedExecutionContext, AuthenticatedExecutionError, _LIVE_VALIDATION_SEAL)
from agent.controlled_evidence import ControlledEvidenceExecutor
from agent.controlled_execution import ControlledOperationCategory, ControlledResearchRequest
from agent.credential_source_production import HumanSuppliedCredentialSource
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
from agent.live_authorization import CredentialPolicy, validate_live_authorization
from agent.live_validation import LiveValidationRunner, LiveValidationStatus
from agent.mission_control import (MissionPlan, MissionProvenance, MissionStateEnum,
    create_live_mission_state, derive_mission_id, transition_mission_state)
from agent.research_planning import EvidenceReference, EvidenceType
from ingestion.transport import PROVENANCE_TOKEN_FACTORY
from models.scope import Scope, ScopeAsset
from scope_validator import ScopeValidator

PROGRAM, URL, SECRET = "auth-phase31", "https://auth-phase31.test/", "never-serialize-this-secret"


class _Response:
    status_code = 200
    headers = {"Content-Type": "text/html"}
    def iter_content(self, chunk_size):
        yield b"<html>offline fixture</html>"
    def close(self):
        return None


def _auth(**changes):
    data = dict(program_id=PROGRAM, test_case_id="tc-auth", capability="http_get_evidence_check",
        hostname="auth-phase31.test", authorization_reference="operator-approval",
        allowed_paths=("/",), human_approval_recorded=True, max_requests=1,
        expiration_epoch=int(time.time()) + 300,
        credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY,
        credential_reference="opaque-ref-1")
    data.update(changes)
    return validate_live_authorization(**data)


def _mission(auth):
    plan = MissionPlan(derive_mission_id(PROGRAM, URL, MissionProvenance.LIVE_REAL), PROGRAM,
        URL, "exact fixture scope", MissionProvenance.LIVE_REAL, {"max_requests": 1},
        ("operator stop",), "operator")
    state = create_live_mission_state(plan)
    for nxt in (MissionStateEnum.APPROVAL_REQUIRED, MissionStateEnum.APPROVED,
                MissionStateEnum.AUTHORIZATION_REQUIRED, MissionStateEnum.AUTHORIZED,
                MissionStateEnum.EXECUTABLE):
        state = transition_mission_state(state, nxt, "fixture")
    return state


def _request():
    return ControlledResearchRequest(
        request_id="req-auth", bounded_plan_id="plan-auth", program_id=PROGRAM,
        decision=DecisionType.APPROVED, reviewer="operator", decision_rationale="approved",
        authorization_decision=AuthorizationDecision.AUTHORIZED, authorization_rationale="approved",
        title="fixture", description="offline", category="security_test_execution", priority="low",
        rationale="fixture", operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={"test_case_id": "tc-auth"},
        evidence_references=[EvidenceReference(EvidenceType.SOURCE_FACT, "url", URL, PROGRAM)],
        authorized_scope_summary="exact", applicable_restrictions=["read only"],
        provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "auth"))


def _executor():
    scope = ScopeValidator()
    scope.load_scope(Scope(program_id=PROGRAM, in_scope=[ScopeAsset(value="auth-phase31.test")]))
    return ControlledEvidenceExecutor([HttpGetEvidenceAdapter(scope_validator=scope)])


def _lease(auth, mission, request, **changes):
    values = dict(program_id=PROGRAM, mission_id=mission.plan.mission_id,
        authorization_id=auth.auth_id, request_id=request.request_id, method="GET",
        canonical_url_digest=AuthenticatedExecutionContext.url_digest(URL),
        credential_reference="opaque-ref-1", expires_epoch=int(time.time()) + 120,
        source=HumanSuppliedCredentialSource({"opaque-ref-1": SECRET}))
    values.update(changes)
    return AuthenticatedExecutionContext(**values)


def test_authenticated_runner_uses_only_fixed_bearer_and_disposes_material():
    auth, request = _auth(), _request()
    mission, executor = _mission(auth), _executor()
    lease = _lease(auth, mission, request)
    with mock.patch("agent.http_get_evidence_adapter.requests.get", return_value=_Response()) as get:
        status, evidence, audit = LiveValidationRunner(auth).run(URL, mission_state=mission,
            controlled_request=request, evidence_executor=executor, authenticated_execution=lease)
    assert status == LiveValidationStatus.VERIFIED_LIVE.value, audit.execution_status
    headers = get.call_args.kwargs["headers"]
    assert headers["Authorization"] == "Bearer " + SECRET
    assert set(headers) <= {"User-Agent", "Accept", "Accept-Language", "Authorization"}
    assert lease.state == "consumed"
    for value in (repr(lease), audit.to_dict(), evidence.to_dict(), executor.last_evidence_result.to_dict()):
        assert SECRET not in str(value)
    with pytest.raises(Exception):
        json.dumps(lease, default=lambda obj: obj.to_dict())


@pytest.mark.parametrize("change", [
    {"program_id": "other"}, {"mission_id": "other"}, {"authorization_id": "other"},
    {"request_id": "other"},
    {"canonical_url_digest": "0" * 64}, {"expires_epoch": 0},
])
def test_lease_binding_mismatch_fails_before_transport(change):
    auth, request = _auth(), _request()
    mission, lease = _mission(auth), None
    lease = _lease(auth, mission, request, **change)
    with mock.patch("agent.http_get_evidence_adapter.requests.get") as get:
        status, _, _ = LiveValidationRunner(auth).run(URL, mission_state=mission,
            controlled_request=request, evidence_executor=_executor(), authenticated_execution=lease)
    assert status == LiveValidationStatus.BLOCKED_APPROVAL.value
    get.assert_not_called()


def test_authorization_and_execution_credential_references_must_match_before_transport():
    auth, request = _auth(credential_reference="opaque-ref-a"), _request()
    mission = _mission(auth)
    lease = _lease(auth, mission, request, credential_reference="opaque-ref-b",
                   source=HumanSuppliedCredentialSource({"opaque-ref-b": SECRET}))
    with mock.patch("agent.http_get_evidence_adapter.requests.get") as get:
        status, _, _ = LiveValidationRunner(auth).run(URL, mission_state=mission,
            controlled_request=request, evidence_executor=_executor(), authenticated_execution=lease)
    assert status == LiveValidationStatus.BLOCKED_APPROVAL.value
    get.assert_not_called()


def test_absent_context_and_none_policy_cannot_authenticate():
    auth, request, mission = _auth(), _request(), None
    mission = _mission(auth)
    with mock.patch("agent.http_get_evidence_adapter.requests.get") as get:
        status, _, _ = LiveValidationRunner(auth).run(URL, mission_state=mission,
            controlled_request=request, evidence_executor=_executor())
    assert status == LiveValidationStatus.BLOCKED_APPROVAL.value
    get.assert_not_called()


def test_none_policy_preserves_canonical_unauthenticated_headers():
    none_auth = _auth(credential_policy=CredentialPolicy.NONE, credential_reference=None)
    mission, request = _mission(none_auth), _request()
    with mock.patch("agent.http_get_evidence_adapter.requests.get", return_value=_Response()) as get:
        status, _, _ = LiveValidationRunner(none_auth).run(URL, mission_state=mission,
            controlled_request=request, evidence_executor=_executor())
    assert status == LiveValidationStatus.VERIFIED_LIVE.value
    assert "Authorization" not in get.call_args.kwargs["headers"]
    assert "credential_reference" not in none_auth.to_dict()
    none_auth = _auth(credential_policy=CredentialPolicy.NONE, credential_reference=None)
    none_lease = _lease(none_auth, _mission(none_auth), request)
    with mock.patch("agent.http_get_evidence_adapter.requests.get") as get:
        status, _, _ = LiveValidationRunner(none_auth).run(URL, mission_state=_mission(none_auth),
            controlled_request=request, evidence_executor=_executor(), authenticated_execution=none_lease)
    assert status == LiveValidationStatus.BLOCKED_APPROVAL.value
    get.assert_not_called()


def test_revoked_and_reused_leases_fail_closed_without_transport():
    auth, request, mission = _auth(), _request(), None
    mission = _mission(auth)
    lease = _lease(auth, mission, request)
    lease.revoke()
    with pytest.raises(AuthenticatedExecutionError):
        lease._claim_from_live_validation(program_id=PROGRAM, mission_id=mission.plan.mission_id,
            authorization_id=auth.auth_id, request_id=request.request_id, method="GET", url=URL,
            authorization_credential_reference=auth.credential_reference,
            live_validation_seal=_LIVE_VALIDATION_SEAL)
    assert lease.state == "revoked"
    live = _lease(auth, mission, request)
    material = live._claim_from_live_validation(program_id=PROGRAM, mission_id=mission.plan.mission_id,
        authorization_id=auth.auth_id, request_id=request.request_id, method="GET", url=URL,
        authorization_credential_reference=auth.credential_reference,
        live_validation_seal=_LIVE_VALIDATION_SEAL)
    live.finalize(material)
    with pytest.raises(AuthenticatedExecutionError):
        live._claim_from_live_validation(program_id=PROGRAM, mission_id=mission.plan.mission_id,
            authorization_id=auth.auth_id, request_id=request.request_id, method="GET", url=URL,
            authorization_credential_reference=auth.credential_reference,
            live_validation_seal=_LIVE_VALIDATION_SEAL)


def test_in_flight_lease_rejects_concurrent_claim_without_second_material():
    auth, request = _auth(), _request()
    mission = _mission(auth)
    lease = _lease(auth, mission, request)
    material = lease._claim_from_live_validation(program_id=PROGRAM, mission_id=mission.plan.mission_id,
        authorization_id=auth.auth_id, request_id=request.request_id, method="GET", url=URL,
        authorization_credential_reference=auth.credential_reference,
        live_validation_seal=_LIVE_VALIDATION_SEAL)
    with pytest.raises(AuthenticatedExecutionError):
        lease._claim_from_live_validation(program_id=PROGRAM, mission_id=mission.plan.mission_id,
            authorization_id=auth.auth_id, request_id=request.request_id, method="GET", url=URL,
            authorization_credential_reference=auth.credential_reference,
            live_validation_seal=_LIVE_VALIDATION_SEAL)
    lease.finalize(material)
    assert lease.state == "consumed"


def test_private_runner_seal_is_required_to_issue_a_transport_permit():
    auth, request = _auth(), _request()
    mission, lease = _mission(auth), _lease(auth, _mission(auth), request)
    with pytest.raises(AuthenticatedExecutionError):
        lease._claim_from_live_validation(program_id=PROGRAM, mission_id=mission.plan.mission_id,
            authorization_id=auth.auth_id, request_id=request.request_id, method="GET", url=URL,
            authorization_credential_reference=auth.credential_reference,
            live_validation_seal=object())


def test_transport_exception_still_consumes_and_disposes_authenticated_lease():
    import requests
    auth, request = _auth(), _request()
    mission, lease = _mission(auth), None
    lease = _lease(auth, mission, request)
    with mock.patch("agent.http_get_evidence_adapter.requests.get",
                    side_effect=requests.exceptions.ConnectionError("fixture")) as get:
        status, evidence, audit = LiveValidationRunner(auth).run(URL, mission_state=mission,
            controlled_request=request, evidence_executor=_executor(), authenticated_execution=lease)
    assert status == LiveValidationStatus.INCONCLUSIVE.value
    assert evidence is not None
    assert lease.state == "consumed"
    assert SECRET not in str(audit.to_dict())
    get.assert_called_once()


def test_direct_material_injection_into_executor_is_rejected_before_transport():
    request = _request()
    with mock.patch("agent.http_get_evidence_adapter.requests.get") as get:
        with pytest.raises(TypeError):
            _executor().collect_evidence(request, credential_material={"Authorization": "Bearer x"})
    get.assert_not_called()


def test_credential_reference_cannot_carry_secret_shaped_material():
    with pytest.raises(Exception):
        _auth(credential_reference="Bearer should-never-be-a-reference")
    with pytest.raises(Exception):
        HumanSuppliedCredentialSource({"token=not-a-reference": "fixture-value"})


@pytest.mark.parametrize("bad", [
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.signature", "a" * 80,
    "Authorization: Bearer fake", "https://example.test/?token=x", "token=value",
    "opaque ref", "opaque-ref-a\n", "opaque-ref-" + "a" * 60,
])
def test_credential_reference_requires_sanctioned_identifier_grammar(bad):
    with pytest.raises(Exception):
        _auth(credential_reference=bad)
    with pytest.raises(Exception):
        HumanSuppliedCredentialSource({bad: "fixture-value"})


def test_secret_bearing_transport_exception_is_sanitized_everywhere():
    import requests
    auth, request = _auth(), _request()
    mission, lease = _mission(auth), _lease(auth, _mission(auth), request)
    secret_error = "Authorization: Bearer " + SECRET
    with mock.patch("agent.http_get_evidence_adapter.requests.get",
                    side_effect=requests.exceptions.ConnectionError(secret_error)):
        status, evidence, audit = LiveValidationRunner(auth).run(URL, mission_state=mission,
            controlled_request=request, evidence_executor=_executor(), authenticated_execution=lease)
    assert status == LiveValidationStatus.INCONCLUSIVE.value
    assert evidence is not None
    for item in (evidence.to_dict(), audit.to_dict(), str(evidence), str(audit)):
        assert SECRET not in str(item)
        assert secret_error not in str(item)
    assert evidence.classification_rationale == "AUTH_TRANSPORT_ERROR"


def test_authenticated_response_echo_cannot_leak_into_evidence_or_carrier():
    auth, request = _auth(), _request()
    mission, lease = _mission(auth), _lease(auth, _mission(auth), request)

    class EchoResponse(_Response):
        headers = {"Content-Type": "text/html", "Server": "Bearer " + SECRET}
        def iter_content(self, chunk_size):
            yield ("<html>Bearer " + SECRET + "</html>").encode()

    executor = _executor()
    with mock.patch("agent.http_get_evidence_adapter.requests.get", return_value=EchoResponse()):
        status, evidence, audit = LiveValidationRunner(auth).run(URL, mission_state=mission,
            controlled_request=request, evidence_executor=executor, authenticated_execution=lease)
    assert status == LiveValidationStatus.VERIFIED_LIVE.value
    result = executor.last_evidence_result
    assert result is not None and result.discovery_input is not None
    for item in (evidence.to_dict(), audit.to_dict(), result.to_dict(),
                 result.discovery_input.body_prefix, repr(result), str(result)):
        assert SECRET not in str(item)
