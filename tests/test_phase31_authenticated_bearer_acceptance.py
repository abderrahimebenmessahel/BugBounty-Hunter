"""Offline acceptance test for the complete sanctioned Phase 31 Bearer path.

Every transport is mocked.  Socket/DNS primitives are hard-refused so this
suite can never turn a structural acceptance run into external I/O.
"""
from __future__ import annotations

import json
import socket
import tempfile
from pathlib import Path
from unittest import mock

import pytest

from agent.authenticated_execution_context import AuthenticatedExecutionContext
from agent.credential_resolution import (
    CredentialMaterialHandle, CredentialSourceKind, CredentialTransportType,
    build_transport_material)
from agent.credential_source_production import HumanSuppliedCredentialSource
from agent.live_authorization import CredentialPolicy
from agent.live_validation import LiveValidationRunner, LiveValidationStatus
from agent.controlled_evidence import ControlledEvidenceExecutor
from agent.workflow_orchestration import ResearchWorkflow
from state.workflow_repository import WorkflowRepository
from tests.test_phase31_authenticated_bearer import (
    PROGRAM, URL, _Response, _auth, _executor, _lease, _mission, _request)


# Test-only value. It is intentionally never printed by this module.
_SYNTHETIC_SECRET = "FAKE_BEARER_ACCEPTANCE_TEST_ONLY"
_SECRET_REF = "opaque-ref-acceptance"


def _acceptance_setup():
    auth = _auth(credential_reference=_SECRET_REF)
    request = _request()
    mission = _mission(auth)
    source = HumanSuppliedCredentialSource({_SECRET_REF: _SYNTHETIC_SECRET})
    lease = _lease(auth, mission, request, credential_reference=_SECRET_REF,
                   source=source)
    return auth, request, mission, source, lease, _executor()


def test_complete_authenticated_acceptance_path_is_network_isolated_and_persistable():
    auth, request, mission, source, lease, executor = _acceptance_setup()
    with mock.patch("agent.http_get_evidence_adapter.requests.get", return_value=_Response()) as get, \
         mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS forbidden")), \
         mock.patch.object(socket, "create_connection", side_effect=AssertionError("socket forbidden")):
        status, evidence, audit = LiveValidationRunner(auth).run(
            URL, mission_state=mission, controlled_request=request,
            evidence_executor=executor, authenticated_execution=lease)

    assert status == LiveValidationStatus.VERIFIED_LIVE.value
    get.assert_called_once()
    assert get.call_args.kwargs["headers"]["Authorization"] == "Bearer " + _SYNTHETIC_SECRET
    assert source.exhausted and lease.state == "consumed"
    result = executor.last_evidence_result
    assert result is not None

    # Exercise the ordinary workflow persistence path and inspect every test
    # artifact, not merely the in-memory EvidenceResult.
    with tempfile.TemporaryDirectory() as directory:
        repo = WorkflowRepository(directory)
        repo.create(ResearchWorkflow(workflow_id="auth-acceptance", program_id=PROGRAM,
                                     evidence_result=result))
        Path(directory, "audit.json").write_text(json.dumps(audit.to_dict()), encoding="utf-8")
        persisted = "\n".join(path.read_text(encoding="utf-8")
                                for path in Path(directory).rglob("*") if path.is_file())
    assert _SYNTHETIC_SECRET not in persisted
    assert _SYNTHETIC_SECRET not in json.dumps(evidence.to_dict())
    assert _SYNTHETIC_SECRET not in json.dumps(audit.to_dict())


def test_direct_raw_material_and_fabricated_permit_cannot_reach_transport():
    request, executor = _request(), _executor()
    raw = build_transport_material(CredentialMaterialHandle(
        value=_SYNTHETIC_SECRET, source_kind=CredentialSourceKind.HUMAN_SUPPLIED,
        transport_type=CredentialTransportType.BEARER_TOKEN))
    with mock.patch("agent.http_get_evidence_adapter.requests.get") as get:
        with pytest.raises(TypeError):
            executor.collect_evidence(request, credential_material=raw)
        with pytest.raises(ValueError):
            executor.collect_authenticated_evidence(request, authenticated_permit=raw)
    get.assert_not_called()


@pytest.mark.parametrize("change", [
    {"program_id": "other-program"}, {"mission_id": "other-mission"},
    {"authorization_id": "other-authorization"}, {"request_id": "other-request"},
    {"canonical_url_digest": "0" * 64}, {"expires_epoch": 0},
])
def test_acceptance_binding_matrix_blocks_before_transport(change):
    auth, request, mission, _, _, executor = _acceptance_setup()
    source = HumanSuppliedCredentialSource({_SECRET_REF: _SYNTHETIC_SECRET})
    lease = _lease(auth, mission, request, credential_reference=_SECRET_REF,
                   source=source, **change)
    with mock.patch("agent.http_get_evidence_adapter.requests.get") as get:
        status, _, _ = LiveValidationRunner(auth).run(
            URL, mission_state=mission, controlled_request=request,
            evidence_executor=executor, authenticated_execution=lease)
    assert status == LiveValidationStatus.BLOCKED_APPROVAL.value
    get.assert_not_called()


def test_none_policy_acceptance_needs_no_context_and_never_adds_authorization():
    auth = _auth(credential_policy=CredentialPolicy.NONE, credential_reference=None)
    request, mission = _request(), _mission(auth)
    with mock.patch("agent.http_get_evidence_adapter.requests.get", return_value=_Response()) as get:
        status, _, _ = LiveValidationRunner(auth).run(
            URL, mission_state=mission, controlled_request=request,
            evidence_executor=_executor())
    assert status == LiveValidationStatus.VERIFIED_LIVE.value
    assert "Authorization" not in get.call_args.kwargs["headers"]
    assert "credential_reference" not in auth.to_dict()
