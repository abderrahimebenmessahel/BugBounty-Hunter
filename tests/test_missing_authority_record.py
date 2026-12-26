"""Spec section 14: a refused execution names the missing authority.

Real-evidence execution runs sixteen gates.  When any one of them is absent the
system must not request authority, must not create an authorization, and must
not send a request -- it must produce a record stating which authority is
missing and what would satisfy it.

The first half of this module projects synthetic gate outcomes through the
record for every one of the sixteen gates.  The second half drives the real
``CampaignManager.execute`` through six distinct refusal paths and asserts the
record appears on the outcome with ``requests_made == 0`` and
``authorization_created == False``.  A socket guard proves no refusal path is a
network call.
"""
from __future__ import annotations

import json
import socket

import pytest

from agent.campaign_authorization_envelope import (
    envelope_issuance_authority, issue_campaign_authorization_envelope,
)
from agent.campaign_lifecycle import FIRST_CAMPAIGN_CAPABILITY, FIRST_CAMPAIGN_OBJECTIVE
from agent.campaign_manager import CampaignManager
from agent.missing_authority_record import (
    GATE_COUNT, GATE_NAMES, MissingAuthorityCategory, every_gate_is_explained,
    missing_authority_from_outcome,
)
from agent.live_authorization import CredentialPolicy, LiveAuthorization
from agent.live_validation import LiveValidationRunner
from agent.missing_authority_record import _GATE_AUTHORITY
from models.program import Program
from models.scope import AssetType, Scope, ScopeAsset
from scope_validator import ScopeValidator

CAP = FIRST_CAMPAIGN_CAPABILITY
OBJECTIVE = FIRST_CAMPAIGN_OBJECTIVE
NOW = 1_000_000_000
LATER = 2_000_000_000
TARGET = "https://about.gitlab.com/"
TARGET_HOST = "about.gitlab.com"
WRONG_TARGET = "https://evil.example.com/"

_NETWORK_CALLS = []
_REAL_SOCKET = socket.socket


class _SocketGuard:
    def __enter__(self):
        _NETWORK_CALLS.clear()
        socket.socket = self._blocked
        return self

    def __exit__(self, *exc):
        socket.socket = _REAL_SOCKET
        return False

    def _blocked(self, *args, **kwargs):
        _NETWORK_CALLS.append((args, kwargs))
        raise RuntimeError("network is blocked by the test socket guard")


@pytest.fixture(autouse=True)
def _no_network():
    with _SocketGuard():
        yield


def _outcome(failed_gate: str, reason: str = "absent") -> dict:
    """A refused execution outcome whose first failure is ``failed_gate``."""
    gates = [{"index": i + 1, "name": name, "result": "PASS", "reason": "ok"}
             for i, name in enumerate(GATE_NAMES)]
    for gate in gates:
        if gate["name"] == failed_gate:
            gate["result"] = "FAIL"
            gate["reason"] = reason
            break
    return {"executed": False, "campaign_id": "camp-1",
            "stop_reason": "gate_%d_failed: %s" % (
                [g["index"] for g in gates if g["result"] == "FAIL"][0],
                failed_gate),
            "detail": reason, "gates": gates, "requests_made": 0}


# ---------------------------------------------------------------------------
# Structural: the table is the sixteen gates, each named once.
# ---------------------------------------------------------------------------

def test_the_gate_table_numbers_sixteen():
    assert GATE_COUNT == 16
    assert len(GATE_NAMES) == 16
    assert len(set(GATE_NAMES)) == 16


def test_every_gate_has_a_category_and_a_remediation():
    for _name, category, remediation in _GATE_AUTHORITY:
        assert isinstance(category, MissingAuthorityCategory)
        assert remediation and category in MissingAuthorityCategory


def test_every_gate_is_explained_for_a_full_pass_sequence():
    gates = [{"name": name, "result": "PASS"} for name in GATE_NAMES]
    assert every_gate_is_explained(tuple(gates)) is True


@pytest.mark.parametrize("gate_name", GATE_NAMES)
def test_each_of_the_sixteen_gates_yields_a_record(gate_name):
    outcome = _outcome(gate_name, "condition absent")
    record = missing_authority_from_outcome(outcome)
    assert record is not None
    assert record.gate_name == gate_name
    assert record.gate_index == GATE_NAMES.index(gate_name) + 1
    assert isinstance(record.category, MissingAuthorityCategory)
    assert record.remediation
    assert record.requests_made == 0
    assert record.authorization_created is False


@pytest.mark.parametrize("gate_name", GATE_NAMES)
def test_each_record_carries_no_request_and_no_authority(gate_name):
    record = missing_authority_from_outcome(_outcome(gate_name))
    assert record.to_dict()["requests_made"] == 0
    assert record.to_dict()["authorization_created"] is False


def test_a_passing_outcome_produces_no_record():
    outcome = {"executed": False, "authorized_for_phase31": True,
               "campaign_id": "camp-1", "requests_made": 0,
               "gates": [{"index": i + 1, "name": n, "result": "PASS", "reason": "ok"}
                         for i, n in enumerate(GATE_NAMES)]}
    assert missing_authority_from_outcome(outcome) is None


def test_an_executed_outcome_produces_no_record():
    outcome = {"executed": True, "campaign_id": "camp-1", "requests_made": 0}
    assert missing_authority_from_outcome(outcome) is None


def test_an_unknown_failing_gate_is_refused_not_guessed():
    outcome = _outcome("campaign_loaded")
    outcome["gates"][0]["name"] = "a_gate_that_does_not_exist"
    outcome["stop_reason"] = "gate_1_failed: a_gate_that_does_not_exist"
    with pytest.raises(ValueError, match="not one of the sixteen"):
        missing_authority_from_outcome(outcome)


def test_record_is_deterministic_for_the_same_refusal():
    first = missing_authority_from_outcome(_outcome("budget_verified"))
    second = missing_authority_from_outcome(_outcome("budget_verified"))
    assert first.record_id == second.record_id
    assert first.to_dict() == second.to_dict()


def test_record_differs_per_gate():
    ids = {missing_authority_from_outcome(_outcome(name)).record_id
           for name in GATE_NAMES}
    assert len(ids) == 16


def test_authorization_gate_absence_is_reported_as_authorization():
    record = missing_authority_from_outcome(
        _outcome("authorization_envelope_verified"))
    assert record.category is MissingAuthorityCategory.AUTHORIZATION
    assert "envelope" in record.remediation


# ---------------------------------------------------------------------------
# Real refusals through CampaignManager.execute.
# ---------------------------------------------------------------------------

def _program(program_id="264"):
    # The scope asset is the bare hostname: a URL asset would authorize only
    # its exact URL, never the host root discovery emits and the runtime gate
    # authorizes by hostname.
    scope = Scope(program_id=program_id, in_scope=tuple(
        ScopeAsset(TARGET_HOST, AssetType.URL) for _ in range(1)),
        out_of_scope=(), allowed_types=set(), restrictions=(),
        testing_limitations=(), notes="", source="test", last_validated="",
        semantics_version=1)
    return Program(program_id=program_id, name="test", platform=None, status=None,
                   reward=None, url="https://example.test", last_reviewed="",
                   notes="", scope=scope, restrictions=())


def _manager(tmp_path):
    programs_dir = tmp_path / "programs"
    programs_dir.mkdir(exist_ok=True)
    (programs_dir / "264.json").write_text(json.dumps({
        "program_id": "264", "name": "test", "platform": None, "status": None,
        "reward": None, "url": "https://example.test", "last_reviewed": "",
        "notes": "", "scope": _program().scope.to_dict(), "restrictions": [],
    }), encoding="utf-8")
    return CampaignManager(
        programs_dir=str(programs_dir),
        observed_links_dir=str(tmp_path / "links"),
        campaigns_dir=str(tmp_path / "campaigns"),
        registry_dir=str(tmp_path / "registry"),
        scope_validator=ScopeValidator(), current_epoch=lambda: NOW)


def _envelope(manager, campaign_id):
    scope_fp = manager.inspect_campaign(campaign_id)["record"]["scope_fingerprint"]
    authority = envelope_issuance_authority(
        authorization_reference="USER-TEST-AUTH-001",
        approval_binding="appr-001", issued_by="operator")
    return issue_campaign_authorization_envelope(
        authority=authority, program_id="264", scope_fingerprint=scope_fp,
        snapshot_id="", authorized_targets=(TARGET,), allowed_capabilities=(CAP,),
        max_total_requests=2, per_operation_max_requests=1,
        expiration_epoch=LATER, issued_epoch=NOW,
        safety_policy=("no_scope_expansion",))


def _authorized_campaign(manager):
    record = manager.create_campaign(program_id="264", capability_id=CAP,
                                     objective=OBJECTIVE, snapshot_id="")
    manager.start_campaign(record.campaign_id)
    manager.discover_targets(record.campaign_id)
    manager.receive_envelope(record.campaign_id, _envelope(manager, record.campaign_id),
                             approval_reference="appr-001")
    manager.select_target(record.campaign_id)
    return record


def _execute(manager, record, **kwargs):
    kwargs.setdefault("target_url", TARGET)
    kwargs.setdefault("method", "GET")
    kwargs.setdefault("request_count", 1)
    kwargs.setdefault("live_runner", None)
    return manager.execute(record.campaign_id, **kwargs)


def test_no_envelope_yields_a_record_and_no_request(tmp_path):
    """Without an envelope the campaign selects no target, so the ordered
    sequence stops at the target gate -- the deepest reachable failure."""
    manager = _manager(tmp_path)
    record = manager.create_campaign(program_id="264", capability_id=CAP,
                                     objective=OBJECTIVE)
    manager.start_campaign(record.campaign_id)
    manager.discover_targets(record.campaign_id)
    outcome = _execute(manager, record)
    assert outcome["executed"] is False
    assert outcome["requests_made"] == 0
    record_out = outcome["missing_authority"]
    assert record_out["gate_name"] == "target_verified"
    assert record_out["category"] == "identity"
    assert record_out["requests_made"] == 0
    assert record_out["authorization_created"] is False
    assert _NETWORK_CALLS == []


def test_wrong_target_yields_an_identity_record(tmp_path):
    manager = _manager(tmp_path)
    outcome = _execute(manager, _authorized_campaign(manager),
                       target_url=WRONG_TARGET)
    assert outcome["missing_authority"]["gate_name"] == "target_verified"
    assert outcome["missing_authority"]["category"] == "identity"
    assert outcome["requests_made"] == 0


def test_unauthorized_method_yields_an_authorization_record(tmp_path):
    manager = _manager(tmp_path)
    outcome = _execute(manager, _authorized_campaign(manager), method="POST")
    assert outcome["missing_authority"]["gate_name"] == "envelope_binding_verified"
    assert outcome["missing_authority"]["category"] == "authorization"
    assert outcome["requests_made"] == 0


def test_budget_overrun_yields_a_budget_record(tmp_path):
    manager = _manager(tmp_path)
    outcome = _execute(manager, _authorized_campaign(manager), request_count=99)
    assert outcome["missing_authority"]["gate_name"] == "budget_verified"
    assert outcome["missing_authority"]["category"] == "budget"
    assert outcome["requests_made"] == 0


def test_paused_campaign_yields_a_state_record(tmp_path):
    """A real runner passes the route gate so the pause is the first failure."""
    manager = _manager(tmp_path)
    record = _authorized_campaign(manager)
    manager.pause(record.campaign_id, "operator hold")
    runner = LiveValidationRunner(_live_authorization())
    runner.run = lambda *a, **k: ("completed", None, None)
    outcome = _execute(manager, record, live_runner=runner)
    assert outcome["missing_authority"]["gate_name"] == "campaign_not_blocked"
    assert outcome["missing_authority"]["category"] == "state"
    assert outcome["requests_made"] == 0


def test_pretend_runner_yields_a_route_record(tmp_path):
    manager = _manager(tmp_path)

    class PretendRunner:
        def run(self, *a, **k):
            raise AssertionError("a pretend runner must never run")

    outcome = _execute(manager, _authorized_campaign(manager),
                       live_runner=PretendRunner())
    assert outcome["missing_authority"]["gate_name"] == "execution_route_verified"
    assert outcome["missing_authority"]["category"] == "route"
    assert outcome["requests_made"] == 0
    assert _NETWORK_CALLS == []


def _live_authorization():
    return LiveAuthorization(
        auth_id="lauth-test-0000000000000001", program_id="264",
        test_case_id="tc-duplicate-parameter-about-gitlab-com", capability=CAP,
        hostname="about.gitlab.com", scheme="https", ports=frozenset({443}),
        allowed_paths=("/",), permitted_methods=frozenset({"GET"}),
        max_requests=1,
        redirect_policy=__import__(
            "agent.live_authorization", fromlist=["RedirectPolicy"]).RedirectPolicy.REFUSE,
        credential_policy=CredentialPolicy.NONE, human_approval_recorded=True,
        authorization_reference="USER-TEST-AUTH-001", expiration_epoch=LATER,
        credential_reference=None)


def test_a_full_pass_produces_no_missing_authority_record(tmp_path):
    manager = _manager(tmp_path)
    record = _authorized_campaign(manager)
    runner = LiveValidationRunner(_live_authorization())
    calls = []
    runner.run = lambda *a, **k: calls.append((a, k)) or ("completed", None, None)
    outcome = _execute(manager, record, live_runner=runner)
    assert outcome["executed"] is False
    assert outcome.get("authorized_for_phase31") is True
    assert outcome["requests_made"] == 0
    assert outcome.get("missing_authority") is None
    assert calls == []
    assert _NETWORK_CALLS == []
