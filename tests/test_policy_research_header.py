"""Policy-mandated research header channel (Phase: Wolt campaign).

Wolt's program policy requires `X-HackerOne-Research: [H1 username]` on every
testing request and states that reports from testing without it can forfeit
bounty eligibility.  The adapter exposes this as a FIXED-NAME channel: only the
operator-declared researcher handle is accepted as the value, so no
caller-controlled name/value pair is ever attached to a request.

These tests exercise the real header-construction path by patching the
transport, so the mock adapter in test_v64 (which overrides collect_evidence)
cannot cover it.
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

PROGRAM_ID = "114418"
URL = "https://wolt.com/"


def _plan():
    token = PROVENANCE_TOKEN_FACTORY.create(
        "HttpHackerOneProgramTransport", request_id="policy-header-test")
    assert token.classification is ProvenanceClassification.EXECUTION_AUTHORIZED
    return BoundedResearchPlan(
        task_id="tc-policy-header",
        program_id=PROGRAM_ID,
        decision=DecisionType.APPROVED,
        reviewer="human-operator",
        decision_rationale="operator directive",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="in-scope wolt.com GET",
        title="policy header test",
        description="policy header test",
        category="reconnaissance",
        priority="high",
        rationale="policy header test",
        operation_category="live_validation",
        evidence_references=[EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="url",
            source_value=URL, program_id=PROGRAM_ID)],
        authorized_scope_summary="hostname wolt.com, GET, port 443",
        applicable_restrictions=["no crawling", "no fuzzing"],
        provenance_token=token,
    )


def _request(test_parameters: dict) -> ControlledResearchRequest:
    gate = ControlledExecutionGate()
    request = gate.create_controlled_request(
        _plan(), ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="policy header test")
    object.__setattr__(request, "test_parameters", dict(test_parameters))
    return request


class _FakeResponse:
    def __init__(self):
        self.closed = False

    def iter_content(self, chunk_size=8192):
        yield b"<html>ok</html>"

    def close(self):
        self.closed = True

    headers = {"Content-Type": "text/html"}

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
    # Bypass scope validation: wolt.com is in scope for the pinned program,
    # but the adapter needs the scope loaded; patch the validator instead.
    monkeypatch.setattr(
        ScopeValidator, "validate",
        lambda self, program_id, host: AuthorizationResult.AUTHORIZED)
    monkeypatch.setattr(
        ScopeValidator, "validate_url",
        lambda self, program_id, url: AuthorizationResult.AUTHORIZED)
    return seen


def _adapter():
    sv = ScopeValidator()
    sv.load_scope.__doc__  # no-op; validator is patched at call time
    return HttpGetEvidenceAdapter(scope_validator=sv)


def test_research_handle_is_sent_as_fixed_header(transport):
    adapter = _adapter()
    result, _ = adapter.collect_evidence(
        _request({"test_case_id": "tc-1",
                  "policy_research_handle": "researcher-alias"}))
    assert transport["headers"]["X-HackerOne-Research"] == "researcher-alias"
    assert result.status.name == "COMPLETED"


def test_no_research_handle_means_no_header(transport):
    adapter = _adapter()
    adapter.collect_evidence(_request({"test_case_id": "tc-2"}))
    assert "X-HackerOne-Research" not in transport["headers"]


def test_absent_key_means_no_header_and_request_proceeds(transport):
    adapter = _adapter()
    result, _ = adapter.collect_evidence(_request({"test_case_id": "tc-3a"}))
    assert "X-HackerOne-Research" not in transport["headers"]
    assert result.status.name == "COMPLETED"


@pytest.mark.parametrize("bad", [
    "", "   ", "x" * 65, "injected\r\nX-Other: 1", "line\nbreak", 1234, None,
])
def test_declared_but_unusable_research_handle_blocks(transport, bad):
    adapter = _adapter()
    adapter.collect_evidence(_request(
        {"test_case_id": "tc-3b", "policy_research_handle": bad}))
    assert "url" not in transport, "no request may be issued for a bad handle"


def test_header_name_cannot_be_overridden_by_caller(transport):
    """Even if a caller tries to set an arbitrary header via test_parameters,
    only the fixed X-HackerOne-Research name is ever attached."""
    adapter = _adapter()
    adapter.collect_evidence(_request({
        "test_case_id": "tc-4",
        "policy_research_handle": "researcher-alias",
        "X-Evil-Header": "value",
        "headers": {"X-Evil-Header": "value"},
    }))
    assert set(transport["headers"]) >= {
        "User-Agent", "Accept", "Accept-Language", "X-HackerOne-Research"}
    assert "X-Evil-Header" not in transport["headers"]
