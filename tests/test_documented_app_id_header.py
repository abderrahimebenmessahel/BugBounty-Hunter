"""Documented application-identifier header channel (Privy campaign).

The Privy API rejects an authenticated request that carries only the Bearer
with HTTP 400 ``missing_or_invalid_privy_app_id`` and names the header it
requires: ``privy-app-id``.  The adapter exposes this as a FIXED-NAME channel
modelled on the policy research handle -- only an operator-declared value is
accepted, so no caller-controlled name/value pair is ever attached to a
request, and the app id never touches the one-take Bearer material.

These tests exercise the real header-construction path by patching the
transport, so the mock adapter in test_v64 (which overrides collect_evidence)
cannot cover them.
"""

from __future__ import annotations

import types

import pytest

from agent.controlled_execution import (
    ControlledExecutionGate,
    ControlledOperationCategory,
    ControlledResearchRequest,
)
from agent.approval_gate import (
    AuthorizationDecision,
    BoundedResearchPlan,
    DecisionType,
)
from agent.research_planning import EvidenceReference, EvidenceType
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
from ingestion.transport import PROVENANCE_TOKEN_FACTORY, ProvenanceClassification
from scope_validator import AuthorizationResult, ScopeValidator

PROGRAM_ID = "73506"
URL = "https://dashboard.privy.io/v1/accounts"


def _plan():
    token = PROVENANCE_TOKEN_FACTORY.create(
        "HttpHackerOneProgramTransport", request_id="app-id-header-test")
    assert token.classification is ProvenanceClassification.EXECUTION_AUTHORIZED
    return BoundedResearchPlan(
        task_id="tc-app-id-header",
        program_id=PROGRAM_ID,
        decision=DecisionType.APPROVED,
        reviewer="human-operator",
        decision_rationale="operator directive",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="in-scope dashboard.privy.io GET",
        title="app id header test",
        description="app id header test",
        category="reconnaissance",
        priority="high",
        rationale="app id header test",
        operation_category="live_validation",
        evidence_references=[EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="url",
            source_value=URL, program_id=PROGRAM_ID)],
        authorized_scope_summary="hostname dashboard.privy.io, GET, port 443",
        applicable_restrictions=["no crawling", "no fuzzing"],
        provenance_token=token,
    )


def _request(test_parameters: dict) -> ControlledResearchRequest:
    gate = ControlledExecutionGate()
    request = gate.create_controlled_request(
        _plan(), ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="app id header test")
    object.__setattr__(request, "test_parameters", dict(test_parameters))
    return request


class _FakeResponse:
    def __init__(self):
        self.closed = False

    def iter_content(self, chunk_size=8192):
        yield b'{"data": [], "total": 0}'

    def close(self):
        self.closed = True

    headers = {"Content-Type": "application/json"}

    status_code = 200


@pytest.fixture
def transport(monkeypatch):
    """Patch requests.get in the adapter module and record the headers sent."""
    seen = {}

    def fake_get(url, **kwargs):
        seen["url"] = url
        seen["headers"] = dict(kwargs.get("headers") or {})
        return _FakeResponse()

    monkeypatch.setattr(
        "agent.http_get_evidence_adapter.requests.get", fake_get)
    monkeypatch.setattr(
        HttpGetEvidenceAdapter, "rate_limiter",
        types.SimpleNamespace(try_acquire=lambda host: (True, "ok")),
        raising=False)
    monkeypatch.setattr(
        ScopeValidator, "validate",
        lambda self, program_id, host: AuthorizationResult.AUTHORIZED)
    monkeypatch.setattr(
        ScopeValidator, "validate_url",
        lambda self, program_id, url: AuthorizationResult.AUTHORIZED)
    return seen


def _adapter():
    return HttpGetEvidenceAdapter(scope_validator=ScopeValidator())


def test_documented_app_id_is_sent_on_the_fixed_header(transport):
    adapter = _adapter()
    result, _ = adapter.collect_evidence(
        _request({"test_case_id": "tc-1",
                  "documented_app_id": "cmuoyfs4201eo0dlf42kide34"}))
    assert transport["headers"]["privy-app-id"] == "cmuoyfs4201eo0dlf42kide34"
    assert result.status.name == "COMPLETED"


def test_absent_app_id_means_no_header_and_request_proceeds(transport):
    """The channel is opt-in; a program that does not document the header is
    unaffected."""
    adapter = _adapter()
    result, _ = adapter.collect_evidence(_request({"test_case_id": "tc-2"}))
    assert "privy-app-id" not in transport["headers"]
    assert result.status.name == "COMPLETED"


@pytest.mark.parametrize("bad", [
    "", "   ", "x" * 129, "injected\r\nX-Other: 1", "line\nbreak",
    "tab\tseparated", 1234, None,
])
def test_declared_but_unusable_app_id_blocks_before_any_request(transport, bad):
    """A malformed app id fails closed: no request is issued."""
    adapter = _adapter()
    adapter.collect_evidence(_request(
        {"test_case_id": "tc-3", "documented_app_id": bad}))
    assert "url" not in transport, \
        "no request may be issued for a malformed documented app id"


def test_the_header_name_is_fixed_and_cannot_be_overridden(transport):
    """A caller attempting an arbitrary header via test_parameters cannot
    attach one; only the fixed privy-app-id name is ever used."""
    adapter = _adapter()
    adapter.collect_evidence(_request({
        "test_case_id": "tc-4",
        "documented_app_id": "cmuoyfs4201eo0dlf42kide34",
        "X-Evil-Header": "value",
        "headers": {"X-Evil-Header": "value"},
        "privy-app-id": "attacker-controlled",
    }))
    assert transport["headers"]["privy-app-id"] == "cmuoyfs4201eo0dlf42kide34"
    assert "X-Evil-Header" not in transport["headers"]


def test_the_app_id_is_not_credential_material(transport):
    """The documented app id rides alongside the Bearer as a separate,
    non-secret identifier; the credential guard still admits the request and
    the two never share a channel."""
    adapter = _adapter()
    adapter.collect_evidence(_request({
        "test_case_id": "tc-5",
        "documented_app_id": "cmuoyfs4201eo0dlf42kide34",
    }))
    headers = transport["headers"]
    assert headers["privy-app-id"] == "cmuoyfs4201eo0dlf42kide34"
    assert "Authorization" not in headers, \
        "no Bearer is attached to an unauthenticated observation"
