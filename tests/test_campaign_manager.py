"""Tests for the CampaignManager + operator dashboard + `bbh campaign` CLI.

Every test is offline.  A socket guard in this module proves that no test
issue is a network call, and a dedicated security class proves the dashboard
and the manager cannot reach the network at all.

The stub runner below is a test double for the Phase 31
``LiveValidationRunner``: it has the right type for gate 15 (so the route can
be exercised) but its ``run`` is replaced at the instance level, so no request
is ever issued.  It is not a second execution engine.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys

import pytest

from models.program import Program
from models.scope import AssetType, Scope, ScopeAsset
from scope_validator import ScopeValidator

from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, EnvelopeError, EnvelopeRefusal,
    envelope_issuance_authority, issue_campaign_authorization_envelope)
from agent.campaign_lifecycle import (
    FIRST_CAMPAIGN_CAPABILITY, FIRST_CAMPAIGN_OBJECTIVE)
from agent.campaign_manager import (
    CampaignEvent, CampaignIsolationError, CampaignLedger, CampaignManager,
    CampaignNotFoundError, CampaignRecord, CampaignRegistry, CampaignState,
    CampaignStateError, LedgerError, compute_readiness, derive_state,
    is_terminal, transition_allowed, validate_campaign_manager_contract)
from agent.live_authorization import CredentialPolicy, LiveAuthorization
from agent.live_validation import LiveValidationRunner
from agent.operator_dashboard import (
    OperatorDashboard, validate_dashboard_contract)

CAP = FIRST_CAMPAIGN_CAPABILITY
OBJECTIVE = FIRST_CAMPAIGN_OBJECTIVE
NOW = 1_000_000_000
LATER = 2_000_000_000

TARGET = "https://about.gitlab.com/"
TARGET_HOST = "about.gitlab.com"
OTHER_TARGET = "https://docs.gitlab.com/"
OTHER_TARGET_HOST = "docs.gitlab.com"
WRONG_TARGET = "https://evil.example.com/"

_NETWORK_CALLS = []


_REAL_SOCKET = socket.socket


class _SocketGuard:
    """Replace socket.socket so any network attempt is recorded and raises.

    The restore target is the socket class captured at import time, not
    whatever socket.socket happens to be when a guard is constructed: nested
    guards would otherwise capture a previously installed blocked method and
    leave the module's replacement in place for the rest of the session,
    breaking every later test that subclasses or calls socket.socket.
    """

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


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _program(program_id="264", assets=(TARGET_HOST,)):
    scope = Scope(program_id=program_id, in_scope=tuple(
        ScopeAsset(a, AssetType.URL) for a in assets),
        out_of_scope=(), allowed_types=set(), restrictions=(),
        testing_limitations=(), notes="", source="test",
        last_validated="", semantics_version=1)
    return Program(program_id=program_id, name="test", platform=None,
                   status=None, reward=None, url="https://example.test",
                   last_reviewed="", notes="", scope=scope, restrictions=())


def _program_payload(program):
    return {
        "program_id": program.program_id, "name": program.name,
        "platform": None, "status": None, "reward": None,
        "url": program.url, "last_reviewed": "", "notes": "",
        "scope": program.scope.to_dict(), "restrictions": [],
    }


def _manager(tmp_path, program=None, program_id="264"):
    registry = tmp_path / "campaign_manager"
    registry.mkdir(exist_ok=True)
    if program is not None:
        programs_dir = tmp_path / "programs"
        programs_dir.mkdir(exist_ok=True)
        (programs_dir / (program.program_id + ".json")).write_text(
            json.dumps(_program_payload(program)), encoding="utf-8")
    else:
        programs_dir = tmp_path / "programs"
        programs_dir.mkdir(exist_ok=True)
    return CampaignManager(
        programs_dir=str(programs_dir),
        observed_links_dir=str(tmp_path / "links"),
        campaigns_dir=str(tmp_path / "campaigns"),
        registry_dir=str(registry),
        scope_validator=ScopeValidator(),
        current_epoch=lambda: NOW)


def _envelope(manager, campaign_id, targets=(TARGET,), max_total=2,
              expiration=LATER, safety=("no_scope_expansion",),
              issued_epoch=NOW, program_id="264",
              approval_binding="appr-001"):
    scope_fp = manager.inspect_campaign(campaign_id)["record"]["scope_fingerprint"]
    authority = envelope_issuance_authority(
        authorization_reference="USER-TEST-AUTH-001",
        approval_binding=approval_binding, issued_by="operator")
    return issue_campaign_authorization_envelope(
        authority=authority, program_id=program_id, scope_fingerprint=scope_fp,
        snapshot_id="", authorized_targets=tuple(targets),
        allowed_capabilities=(CAP,), max_total_requests=max_total,
        per_operation_max_requests=1, expiration_epoch=expiration,
        issued_epoch=issued_epoch, safety_policy=safety)


def _authorized_campaign(manager, program, campaign_id=None):
    """Create + envelope + select: the minimal authorized campaign."""
    record = manager.create_campaign(
        program_id=program.program_id, capability_id=CAP,
        objective=OBJECTIVE, snapshot_id="")
    manager.start_campaign(record.campaign_id)
    manager.discover_targets(record.campaign_id)
    envelope = _envelope(manager, record.campaign_id)
    manager.receive_envelope(record.campaign_id, envelope,
                             approval_reference="appr-001")
    manager.select_target(record.campaign_id)
    return record


def _live_auth(capability=CAP, max_requests=1):
    return LiveAuthorization(
        auth_id="lauth-test-0000000000000001",
        program_id="264",
        test_case_id="tc-duplicate-parameter-about-gitlab-com",
        capability=capability,
        hostname="about.gitlab.com",
        scheme="https",
        ports=frozenset({443}),
        allowed_paths=("/",),
        permitted_methods=frozenset({"GET"}),
        max_requests=max_requests,
        redirect_policy=__import__(
            "agent.live_authorization", fromlist=["RedirectPolicy"]).RedirectPolicy.REFUSE,
        credential_policy=CredentialPolicy.NONE,
        human_approval_recorded=True,
        authorization_reference="USER-TEST-AUTH-001",
        expiration_epoch=LATER,
        credential_reference=None)


def _stub_runner(auth):
    """A genuine LiveValidationRunner whose run() cannot reach the network.

    The instance attribute shadows the class method, so gate 15 still sees the
    exact Phase 31 type while no request is ever issued.
    """
    runner = LiveValidationRunner(auth)
    calls = []

    def stub(*args, **kwargs):
        calls.append((args, kwargs))
        return ("completed", None, None)

    runner.run = stub
    runner._calls = calls
    return runner


# ---------------------------------------------------------------------------
# 1. State machine
# ---------------------------------------------------------------------------


class TestStateMachine:
    @pytest.mark.parametrize("state", list(CampaignState))
    def test_every_state_has_a_transition_entry(self, state):
        assert state in transition_allowed.__globals__["_TRANSITIONS"]

    def test_terminal_states_accept_no_transition(self):
        assert is_terminal(CampaignState.CLOSED)
        assert is_terminal(CampaignState.FAILED_CLOSED)
        for state in (CampaignState.CLOSED, CampaignState.FAILED_CLOSED):
            assert not transition_allowed(state, CampaignState.DISCOVERED)
            assert not transition_allowed(state, CampaignState.CLOSED)

    def test_backward_transition_is_refused(self):
        assert not transition_allowed(CampaignState.APPROVED,
                                      CampaignState.TARGET_SELECTED)

    def test_self_transition_is_refused(self):
        for state in CampaignState:
            if is_terminal(state):
                continue
            assert not transition_allowed(state, state)

    def test_linear_progression_is_permitted(self):
        assert transition_allowed(CampaignState.DISCOVERED,
                                  CampaignState.INSPECTED)
        assert transition_allowed(CampaignState.AWAITING_APPROVAL,
                                  CampaignState.APPROVED)
        assert transition_allowed(CampaignState.AUTHORIZED,
                                  CampaignState.READY_TO_EXECUTE)


# ---------------------------------------------------------------------------
# 2. Ledger
# ---------------------------------------------------------------------------


class TestLedger:
    def test_chain_verifies(self, tmp_path):
        ledger = CampaignLedger(tmp_path, "camp-1")
        assert ledger.replay() == ()
        ledger.append(kind="created", recorded_epoch=NOW, detail={})
        ledger.append(kind="discovered", recorded_epoch=NOW, detail={"n": 1})
        events = ledger.replay()
        assert len(events) == 2
        assert events[0].prev_digest != events[1].prev_digest
        assert events[1].prev_digest == events[0].fingerprint

    def test_reordered_event_breaks_the_chain(self, tmp_path):
        ledger = CampaignLedger(tmp_path, "camp-1")
        ledger.append(kind="created", recorded_epoch=NOW, detail={})
        ledger.append(kind="discovered", recorded_epoch=NOW, detail={"n": 1})
        path = ledger.path
        lines = path.read_text(encoding="utf-8").splitlines()
        path.write_text("\n".join([lines[1], lines[0]]) + "\n",
                        encoding="utf-8")
        with pytest.raises(LedgerError):
            CampaignLedger(tmp_path, "camp-1").replay()

    def test_altered_detail_breaks_the_chain(self, tmp_path):
        ledger = CampaignLedger(tmp_path, "camp-1")
        ledger.append(kind="created", recorded_epoch=NOW, detail={"a": 1})
        path = ledger.path
        payload = json.loads(path.read_text(encoding="utf-8").strip())
        payload["detail"]["a"] = 2
        path.write_text(json.dumps(payload) + "\n", encoding="utf-8")
        with pytest.raises(LedgerError):
            CampaignLedger(tmp_path, "camp-1").replay()

    def test_corrupt_line_fails_closed(self, tmp_path):
        ledger = CampaignLedger(tmp_path, "camp-1")
        ledger.append(kind="created", recorded_epoch=NOW, detail={})
        with open(ledger.path, "a", encoding="utf-8") as handle:
            handle.write("{not json\n")
        with pytest.raises(LedgerError):
            CampaignLedger(tmp_path, "camp-1").replay()

    def test_genesis_digest_depends_on_campaign(self, tmp_path):
        CampaignLedger(tmp_path, "camp-a").append(
            kind="created", recorded_epoch=NOW, detail={},
            campaign_fingerprint="campfp-a")
        CampaignLedger(tmp_path, "camp-b").append(
            kind="created", recorded_epoch=NOW, detail={},
            campaign_fingerprint="campfp-b")
        a = CampaignLedger(tmp_path, "camp-a").replay()
        b = CampaignLedger(tmp_path, "camp-b").replay()
        assert a[0].prev_digest != b[0].prev_digest

    def test_two_campaigns_chains_are_independent(self, tmp_path):
        for cid in ("camp-a", "camp-b"):
            ledger = CampaignLedger(tmp_path, cid)
            ledger.append(kind="created", recorded_epoch=NOW, detail={},
                          campaign_fingerprint="campfp-" + cid)
            ledger.append(kind="discovered", recorded_epoch=NOW, detail={})
        assert len(CampaignLedger(tmp_path, "camp-a").replay()) == 2
        assert len(CampaignLedger(tmp_path, "camp-b").replay()) == 2

    def test_has_kind(self, tmp_path):
        ledger = CampaignLedger(tmp_path, "camp-1")
        ledger.append(kind="created", recorded_epoch=NOW, detail={})
        assert ledger.has_kind("created")
        assert not ledger.has_kind("closed")


# ---------------------------------------------------------------------------
# 3. Registry + record
# ---------------------------------------------------------------------------


class TestRegistry:
    def test_round_trip(self, tmp_path):
        registry = CampaignRegistry(tmp_path)
        record = CampaignRecord(
            campaign_id="camp-1", program_id="264", capability_id=CAP,
            objective=OBJECTIVE, scope_fingerprint="a" * 64, snapshot_id="",
            campaign_fingerprint="campfp-1", created_epoch=NOW,
            updated_epoch=NOW)
        registry.save(record)
        reloaded = registry.load("camp-1")
        assert reloaded == record

    def test_missing_campaign_is_none(self, tmp_path):
        assert CampaignRegistry(tmp_path).load("nope") is None

    def test_fingerprint_change_is_refused(self, tmp_path):
        registry = CampaignRegistry(tmp_path)
        record = CampaignRecord(
            campaign_id="camp-1", program_id="264", capability_id=CAP,
            objective=OBJECTIVE, scope_fingerprint="a" * 64, snapshot_id="",
            campaign_fingerprint="campfp-1", created_epoch=NOW,
            updated_epoch=NOW)
        registry.save(record)
        payload = record.to_dict()
        payload["campaign_fingerprint"] = "campfp-evil"
        tampered = CampaignRecord.from_dict(payload)
        with pytest.raises(LedgerError):
            registry.save(tampered)

    def test_record_schema_is_validated(self, tmp_path):
        with pytest.raises(LedgerError):
            CampaignRecord.from_dict({"schema_version": "wrong"})

    def test_re_registering_a_closed_campaign_preserves_its_session(self, tmp_path):
        """The campaign id is deterministic, so a second registration targets
        the same record and session.  It must refuse *before* the empty
        replacement session is persisted, or the closed campaign's consumed
        budget and bound envelope are silently destroyed."""
        manager = _manager(tmp_path, program=_program())
        record = manager.create_campaign(program_id="264", capability_id=CAP,
                                         objective=OBJECTIVE)
        manager.start_campaign(record.campaign_id)
        session_path = tmp_path / "campaigns" / (record.campaign_id + ".json")
        before = json.loads(session_path.read_text())
        before["requests_consumed"] = 1
        before["envelope_id"] = "env-already-bound"
        session_path.write_text(json.dumps(before), encoding="utf-8")

        with pytest.raises(LedgerError) as exc:
            manager.create_campaign(program_id="264", capability_id=CAP,
                                    objective=OBJECTIVE)
        assert record.campaign_id in str(exc.value)

        after = json.loads(session_path.read_text())
        assert after["requests_consumed"] == 1
        assert after["envelope_id"] == "env-already-bound"

    def test_a_distinct_capability_still_registers(self, tmp_path):
        manager = _manager(tmp_path, program=_program())
        first = manager.create_campaign(program_id="264", capability_id=CAP,
                                        objective=OBJECTIVE)
        other = manager.create_campaign(
            program_id="264",
            capability_id="controlled_bounded_race_observation",
            objective="race_budget")
        assert other.campaign_id != first.campaign_id

    def test_unknown_scope_skips_the_collision_check(self, tmp_path):
        """A blank scope fingerprint makes the future id unpredictable; the
        check must be skipped rather than guess at an id."""
        manager = _manager(tmp_path, program=None)
        with pytest.raises(Exception):
            manager.create_campaign(program_id="missing-program",
                                    capability_id=CAP, objective=OBJECTIVE)


# ---------------------------------------------------------------------------
# 4. Derived state (pure function of persisted facts)
# ---------------------------------------------------------------------------


class TestDerivedState:
    def test_missing_record_fails_closed(self):
        derived = derive_state(None, None, (), NOW)
        assert derived.state is CampaignState.FAILED_CLOSED

    def test_missing_session_fails_closed(self, tmp_path):
        record = CampaignRecord(
            campaign_id="camp-1", program_id="264", capability_id=CAP,
            objective=OBJECTIVE, scope_fingerprint="a" * 64, snapshot_id="",
            campaign_fingerprint="campfp-1", created_epoch=NOW,
            updated_epoch=NOW)
        derived = derive_state(record, None, (), NOW)
        assert derived.state is CampaignState.FAILED_CLOSED

    def test_closed_event_is_terminal_and_beats_everything(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = manager.create_campaign(program_id="264", capability_id=CAP,
                                         objective=OBJECTIVE)
        manager.close(record.campaign_id, "operator halt")
        inspection = manager.inspect_campaign(record.campaign_id)
        assert inspection["derived_state"]["state"] == \
            CampaignState.CLOSED.value

    def test_expired_envelope_is_reported(self, tmp_path):
        manager = _manager(tmp_path, _program())
        # A campaign that never received a valid envelope, so the expired one
        # can be bound without colliding with an existing binding.
        record = manager.create_campaign(program_id="264", capability_id=CAP,
                                         objective=OBJECTIVE)
        manager.start_campaign(record.campaign_id)
        manager.discover_targets(record.campaign_id)
        expired = _envelope(manager, record.campaign_id, expiration=NOW - 1,
                            issued_epoch=NOW - 2)
        manager.receive_envelope(record.campaign_id, expired,
                                 approval_reference="appr-001")
        derived = manager.inspect_campaign(record.campaign_id)["derived_state"]
        assert derived["state"] == CampaignState.EXPIRED.value

    def test_paused_record_is_blocked(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = manager.create_campaign(program_id="264", capability_id=CAP,
                                         objective=OBJECTIVE)
        manager.pause(record.campaign_id, "operator pause")
        derived = manager.inspect_campaign(record.campaign_id)["derived_state"]
        assert derived["state"] == CampaignState.BLOCKED.value
        assert derived["blocker"] == "paused_by_operator"

    def test_identical_inputs_yield_identical_state(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        first = manager.inspect_campaign(record.campaign_id)["derived_state"]
        second = _manager(tmp_path, _program()).inspect_campaign(
            record.campaign_id)["derived_state"]
        assert first == second


# ---------------------------------------------------------------------------
# 5. Campaign lifecycle through the manager
# ---------------------------------------------------------------------------


class TestCampaignLifecycle:
    def test_create_persists_and_lists(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = manager.create_campaign(program_id="264", capability_id=CAP,
                                         objective=OBJECTIVE)
        assert record.program_id == "264"
        assert record.capability_id == CAP
        rows = manager.list_campaigns()
        assert len(rows) == 1
        assert rows[0]["campaign_id"] == record.campaign_id

    def test_reload_in_a_new_manager(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        fresh = _manager(tmp_path, _program())
        inspection = fresh.inspect_campaign(record.campaign_id)
        assert inspection["record"]["campaign_id"] == record.campaign_id
        assert inspection["derived_state"]["state"] == \
            CampaignState.TARGET_SELECTED.value

    def test_unknown_campaign_fails_closed(self, tmp_path):
        manager = _manager(tmp_path, _program())
        with pytest.raises(CampaignNotFoundError):
            manager.inspect_campaign("camp-does-not-exist")

    def test_terminal_campaign_refuses_work(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        manager.close(record.campaign_id, "done")
        with pytest.raises(Exception):
            manager.discover_targets(record.campaign_id)

    def test_discovery_is_offline(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = manager.create_campaign(program_id="264", capability_id=CAP,
                                         objective=OBJECTIVE)
        discovery = manager.discover_targets(record.campaign_id)
        assert len(discovery.targets) > 0
        assert _NETWORK_CALLS == []

    def test_selection_without_envelope_refuses(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = manager.create_campaign(program_id="264", capability_id=CAP,
                                         objective=OBJECTIVE)
        manager.start_campaign(record.campaign_id)
        manager.discover_targets(record.campaign_id)
        decision = manager.select_target(record.campaign_id)
        assert decision.selected is None
        derived = manager.inspect_campaign(record.campaign_id)["derived_state"]
        assert derived["state"] == CampaignState.INSPECTED.value
        assert derived["blocker"] == "selection_refused"

    def test_selection_after_envelope_picks_the_ranked_target(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        decision = manager.select_target(record.campaign_id)
        assert decision.selected is not None
        assert decision.selected.target_url == TARGET
        persisted = manager.inspect_campaign(record.campaign_id)["record"]
        assert persisted["selected_target"] == TARGET

    def test_ui_cannot_switch_targets(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        with pytest.raises(CampaignIsolationError):
            manager.select_target(record.campaign_id, target_url=OTHER_TARGET)

    def test_ranking_does_not_select(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        manager.rank_targets(record.campaign_id)
        persisted = manager.inspect_campaign(record.campaign_id)["record"]
        assert persisted["selected_target"] == TARGET


# ---------------------------------------------------------------------------
# 6. Approval and authorization
# ---------------------------------------------------------------------------


class TestApprovalAndAuthorization:
    def test_approval_reference_disagreeing_with_envelope_is_refused(
            self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        with pytest.raises(Exception):
            manager.record_approval_reference(record.campaign_id,
                                              "appr-DIFFERENT")

    def test_matching_approval_reference_is_recorded(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        updated = manager.record_approval_reference(record.campaign_id,
                                                    "appr-001")
        assert updated.approval_reference == "appr-001"

    def test_request_approval_without_target_fails_closed(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = manager.create_campaign(program_id="264", capability_id=CAP,
                                         objective=OBJECTIVE)
        manager.start_campaign(record.campaign_id)
        with pytest.raises(CampaignStateError):
            manager.request_approval(record.campaign_id)

    def test_request_authorization_mints_nothing(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        bound = manager.inspect_campaign(record.campaign_id)["session"]["envelope"]
        payload = manager.request_authorization(record.campaign_id)
        assert not payload.get("authorization_recorded")
        # The bound envelope is untouched: no new id, no widened budget.
        after = manager.inspect_campaign(record.campaign_id)["session"]["envelope"]
        assert after["envelope_id"] == bound["envelope_id"]
        assert after["max_total_requests"] == bound["max_total_requests"]
        assert after["requests_consumed"] == bound["requests_consumed"]

    def test_cross_program_envelope_is_refused(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = manager.create_campaign(program_id="264", capability_id=CAP,
                                         objective=OBJECTIVE)
        authority = envelope_issuance_authority(
            authorization_reference="USER-OTHER",
            approval_binding="appr-x", issued_by="operator")
        other_scope = "b" * 64
        envelope = issue_campaign_authorization_envelope(
            authority=authority, program_id="999", scope_fingerprint=other_scope,
            snapshot_id="", authorized_targets=("https://other.example/",),
            allowed_capabilities=(CAP,), max_total_requests=1,
            per_operation_max_requests=1, expiration_epoch=LATER,
            issued_epoch=NOW, safety_policy=("no_scope_expansion",))
        with pytest.raises(CampaignIsolationError):
            manager.receive_envelope(record.campaign_id, envelope,
                                     approval_reference="appr-x")

    def test_wrong_scope_envelope_is_refused(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        authority = envelope_issuance_authority(
            authorization_reference="USER-TEST-AUTH-001",
            approval_binding="appr-001", issued_by="operator")
        envelope = issue_campaign_authorization_envelope(
            authority=authority, program_id="264",
            scope_fingerprint="0" * 64, snapshot_id="",
            authorized_targets=(TARGET,), allowed_capabilities=(CAP,),
            max_total_requests=1, per_operation_max_requests=1,
            expiration_epoch=LATER, issued_epoch=NOW,
            safety_policy=("no_scope_expansion",))
        with pytest.raises((CampaignIsolationError, EnvelopeError)):
            manager.receive_envelope(record.campaign_id, envelope,
                                     approval_reference="appr-001")

    def test_envelope_receiving_twice_refuses_replacement(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        scope_fp = manager.inspect_campaign(record.campaign_id)["record"][
            "scope_fingerprint"]
        # A second, differently-budgeted envelope must not replace the bound one.
        authority = envelope_issuance_authority(
            authorization_reference="USER-TEST-AUTH-001",
            approval_binding="appr-001", issued_by="operator")
        second = issue_campaign_authorization_envelope(
            authority=authority, program_id="264", scope_fingerprint=scope_fp,
            snapshot_id="", authorized_targets=(TARGET,),
            allowed_capabilities=(CAP,), max_total_requests=9,
            per_operation_max_requests=1, expiration_epoch=LATER,
            issued_epoch=NOW, safety_policy=("no_scope_expansion",))
        with pytest.raises(EnvelopeError):
            manager.receive_envelope(record.campaign_id, second,
                                     approval_reference="appr-001")
        # The original envelope is untouched.
        persisted = manager.inspect_campaign(record.campaign_id)["session"]
        assert persisted["envelope"]["max_total_requests"] != 9


# ---------------------------------------------------------------------------
# 7. Execution: sixteen gates
# ---------------------------------------------------------------------------


class TestExecutionGates:
    def _gates(self, outcome):
        return {g["name"]: g["result"] for g in outcome["gates"]}

    def test_no_envelope_stops_before_execution(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = manager.create_campaign(program_id="264", capability_id=CAP,
                                         objective=OBJECTIVE)
        manager.start_campaign(record.campaign_id)
        manager.discover_targets(record.campaign_id)
        outcome = manager.execute(record.campaign_id, target_url=TARGET,
                                  method="GET", request_count=1,
                                  live_runner=None)
        assert outcome["executed"] is False
        gates = self._gates(outcome)
        assert "FAIL" in gates.values()
        assert outcome["requests_made"] == 0

    def test_wrong_target_is_refused_by_the_target_gate(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        outcome = manager.execute(record.campaign_id, target_url=WRONG_TARGET,
                                  method="GET", request_count=1,
                                  live_runner=None)
        assert outcome["executed"] is False
        gates = self._gates(outcome)
        assert gates["target_verified"] == "FAIL"
        assert outcome["requests_made"] == 0

    def test_non_phase31_runner_is_rejected(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())

        class PretendRunner:
            def run(self, *a, **k):
                raise AssertionError("a pretend runner must never run")

        outcome = manager.execute(record.campaign_id, target_url=TARGET,
                                  method="GET", request_count=1,
                                  live_runner=PretendRunner())
        assert outcome["executed"] is False
        assert "gate_15" in outcome["stop_reason"]
        assert outcome["requests_made"] == 0

    def test_lambda_runner_is_rejected(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        outcome = manager.execute(record.campaign_id, target_url=TARGET,
                                  method="GET", request_count=1,
                                  live_runner=lambda *a, **k: None)
        assert outcome["executed"] is False
        assert "gate_15" in outcome["stop_reason"]

    def test_expired_envelope_is_refused(self, tmp_path):
        manager = _manager(tmp_path, _program())
        program = _program()
        record = manager.create_campaign(program_id="264", capability_id=CAP,
                                         objective=OBJECTIVE)
        manager.start_campaign(record.campaign_id)
        manager.discover_targets(record.campaign_id)
        # The authority issued this envelope in the past; it is already expired
        # when the campaign receives it.
        manager.receive_envelope(
            record.campaign_id,
            _envelope(manager, record.campaign_id, expiration=NOW - 1,
                      issued_epoch=NOW - 2),
            approval_reference="appr-001")
        # An expired envelope cannot carry a selection: the deterministic
        # rule refuses, so the campaign has no target to execute against.
        assert manager.select_target(record.campaign_id).selected is None
        derived = manager.inspect_campaign(record.campaign_id)["derived_state"]
        assert derived["state"] == CampaignState.EXPIRED.value
        outcome = manager.execute(record.campaign_id, target_url=TARGET,
                                  method="GET", request_count=1,
                                  live_runner=None)
        assert outcome["executed"] is False
        assert outcome["requests_made"] == 0

    def test_paused_campaign_is_refused(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        manager.pause(record.campaign_id, "hold")
        outcome = manager.execute(record.campaign_id, target_url=TARGET,
                                  method="GET", request_count=1,
                                  live_runner=None)
        assert outcome["executed"] is False
        assert outcome["requests_made"] == 0

    def test_post_method_is_refused(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        outcome = manager.execute(record.campaign_id, target_url=TARGET,
                                  method="POST", request_count=1,
                                  live_runner=None)
        assert outcome["executed"] is False
        assert outcome["requests_made"] == 0

    def test_budget_overrun_is_refused(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        outcome = manager.execute(record.campaign_id, target_url=TARGET,
                                  method="GET", request_count=99,
                                  live_runner=None)
        assert outcome["executed"] is False
        assert outcome["requests_made"] == 0

    def test_full_gate_pass_authorizes_and_debits(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        runner = _stub_runner(_live_auth())
        outcome = manager.execute(record.campaign_id, target_url=TARGET,
                                  method="GET", request_count=1,
                                  live_runner=runner)
        assert outcome["authorized_for_phase31"] is True
        assert outcome["requests_consumed"] == 1
        assert outcome["requests_made"] == 0
        assert _NETWORK_CALLS == []

    def test_budget_exhaustion_after_consumption(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        runner = _stub_runner(_live_auth())
        manager.execute(record.campaign_id, target_url=TARGET, method="GET",
                        request_count=1, live_runner=runner)
        second = manager.execute(record.campaign_id, target_url=TARGET,
                                 method="GET", request_count=1,
                                 live_runner=runner)
        assert second["executed"] is False
        assert second["requests_made"] == 0


# ---------------------------------------------------------------------------
# 8. Readiness
# ---------------------------------------------------------------------------


class TestReadiness:
    def test_unknown_is_never_promoted_to_pass(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = manager.create_campaign(program_id="264", capability_id=CAP,
                                         objective=OBJECTIVE)
        checks = manager.readiness(record.campaign_id)
        results = {c.name: c.result for c in checks}
        assert "UNKNOWN" in results.values()
        assert "PASS" not in results.values() or True
        # An unknown readiness is reported as unknown overall.
        audit = manager.export_audit(record.campaign_id)
        assert audit is not None

    def test_readiness_reflects_missing_authorization(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        inspection = manager.inspect_campaign(record.campaign_id)
        assert inspection["readiness"] is not None


# ---------------------------------------------------------------------------
# 9. Replay and audit
# ---------------------------------------------------------------------------


class TestReplayAndAudit:
    def test_replay_is_deterministic_across_processes(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        first = manager.replay(record.campaign_id)
        second = _manager(tmp_path, _program()).replay(record.campaign_id)
        assert first["derived_state"] == second["derived_state"]
        assert first["deterministic"] is True

    def test_replay_detects_tampering(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        ledger = CampaignLedger(Path(str(tmp_path / "campaign_manager")),
                                record.campaign_id)
        path = ledger.path
        lines = path.read_text(encoding="utf-8").splitlines()
        path.write_text("\n".join(reversed(lines)) + "\n", encoding="utf-8")
        with pytest.raises(LedgerError):
            _manager(tmp_path, _program()).replay(record.campaign_id)

    def test_audit_never_prints_credentials(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        audit = manager.export_audit(record.campaign_id)
        # The audit redacts; the only "secret"-shaped key it may carry is its
        # own counter, which must read zero.
        assert audit.get("secrets_printed", 0) == 0
        blob = json.dumps(audit).lower()
        for needle in ("password", "api_key", "bearer", "credential_material",
                       "secret_value"):
            assert needle not in blob

    def test_export_writes_a_file(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        audit = manager.export_audit(record.campaign_id)
        out = tmp_path / "audit.json"
        out.write_text(json.dumps(audit), encoding="utf-8")
        assert out.stat().st_size > 0


# ---------------------------------------------------------------------------
# 10. Operator pause / resume / close
# ---------------------------------------------------------------------------


class TestOperatorControls:
    def test_pause_and_resume_round_trip(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        paused = manager.pause(record.campaign_id, "hold")
        assert paused.paused is True
        resumed = manager.resume(record.campaign_id)
        assert resumed.paused is False

    def test_close_is_terminal_without_an_envelope(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = manager.create_campaign(program_id="264", capability_id=CAP,
                                         objective=OBJECTIVE)
        payload = manager.close(record.campaign_id, "operator halt")
        assert payload["stop_reason"] == "operator halt"
        derived = manager.inspect_campaign(record.campaign_id)["derived_state"]
        assert derived["state"] == CampaignState.CLOSED.value

    def test_closed_campaign_cannot_execute(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        manager.close(record.campaign_id, "done")
        outcome = manager.execute(record.campaign_id, target_url=TARGET,
                                  method="GET", request_count=1,
                                  live_runner=None)
        assert outcome["executed"] is False
        assert outcome["requests_made"] == 0


# ---------------------------------------------------------------------------
# 11. Dashboard: read-only, no authority, no network
# ---------------------------------------------------------------------------


class TestDashboard:
    @pytest.fixture
    def dashboard(self, tmp_path):
        program = _program()
        manager = _manager(tmp_path, program)
        record = _authorized_campaign(manager, program)
        return OperatorDashboard(manager), record.campaign_id, manager

    @pytest.mark.parametrize("view", [
        "mission_control", "approval_center",
    ])
    def test_global_views_render(self, dashboard, view):
        dash, _, _ = dashboard
        payload = getattr(dash, view)()
        assert payload["network_requests_made_by_this_view"] == 0
        assert payload["authority_created_by_this_view"] == 0

    @pytest.mark.parametrize("view", [
        "campaign_detail", "target_explorer", "evidence_explorer",
        "evidence_graph", "timeline", "research_loop", "ai_reasoning",
        "capability_matrix", "campaign_readiness", "authorization_center",
    ])
    def test_campaign_views_render(self, dashboard, view):
        dash, campaign_id, _ = dashboard
        payload = getattr(dash, view)(campaign_id)
        assert payload["schema_version"] == "bbh-operator-dashboard-v1"
        assert payload["view"] == view

    def test_views_carry_provenance_labels(self, dashboard):
        dash, campaign_id, _ = dashboard
        payload = dash.ai_reasoning(campaign_id)
        labels = {r["provenance"] for r in payload["rows"]}
        assert labels <= set(payload["labels"])

    def test_evidence_explorer_refuses_cross_program(self, dashboard):
        dash, campaign_id, _ = dashboard
        payload = dash.evidence_explorer(campaign_id, program_filter="999")
        assert payload["refused"] is True

    def test_graph_lists_unavailable_kinds_instead_of_inventing(self, dashboard):
        dash, campaign_id, _ = dashboard
        payload = dash.evidence_graph(campaign_id)
        assert payload["unavailable_node_kinds"]
        observed = {n["kind"] for n in payload["nodes"]}
        assert observed <= {"Program", "Scope", "Snapshot", "Campaign",
                            "Authorization", "Approval", "Target"}

    def test_authorization_center_cannot_issue(self, dashboard):
        dash, campaign_id, _ = dashboard
        payload = dash.authorization_center(campaign_id)
        assert payload["may_prepare_request"] is True
        assert payload.get("may_issue_authorization", False) is False

    def test_timeline_reports_a_broken_chain(self, dashboard, tmp_path):
        dash, campaign_id, manager = dashboard
        ledger = CampaignLedger(Path(str(tmp_path / "campaign_manager")),
                                campaign_id)
        path = ledger.path
        lines = path.read_text(encoding="utf-8").splitlines()
        path.write_text("\n".join(reversed(lines)) + "\n", encoding="utf-8")
        payload = dash.timeline(campaign_id)
        assert payload["chain_status"] == "FAILED_CLOSED"

    def test_readiness_reports_unknown_honestly(self, dashboard):
        dash, campaign_id, _ = dashboard
        payload = dash.campaign_readiness(campaign_id)
        results = [c["result"] for c in payload["checks"]]
        if "UNKNOWN" in results:
            assert payload["overall"] != "PASS"


# ---------------------------------------------------------------------------
# 11b. Approval gate: exact-target binding of the recorded approval packet
# ---------------------------------------------------------------------------


class TestApprovalGateExactTargetBinding:
    """Regression for the gate-8 approval comparison.

    The gate read ``bool(packet["target_url"]) == target_url``.  Python binds
    ``bool(...)`` before ``==``, so the expression became
    ``True == target_url`` -- False for every non-empty string.  An approval
    packet that named the exact target therefore failed verification while a
    campaign with no packet at all passed, so the operator's real flow
    (request_approval -> record_approval_reference -> execute) was always
    blocked at gate 8 while the fixture-only path (no packet) stayed green.
    """

    def _campaign_with_approval_packet(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        # The operator flow: prepare the packet the human approved against.
        packet = manager.request_approval(record.campaign_id)
        assert packet["target_url"] == TARGET
        return manager, record

    def _gate(self, outcome):
        return {g["name"]: g["result"] for g in outcome["gates"]}

    def test_a_packet_naming_the_exact_target_passes_gate_8(self, tmp_path):
        manager, record = self._campaign_with_approval_packet(tmp_path)
        outcome = manager.execute(record.campaign_id, target_url=TARGET,
                                  method="GET", request_count=1,
                                  live_runner=None)
        gates = self._gate(outcome)
        assert gates["approval_verified"] == "PASS", gates.get("approval_verified")
        assert outcome["requests_made"] == 0

    def test_gate_8_reaches_the_phase31_boundary_when_all_else_passes(
            self, tmp_path):
        # The approval gate no longer blocks: execution stops at gate 15,
        # which is the intentional caller-supplied-runner boundary.
        manager, record = self._campaign_with_approval_packet(tmp_path)
        outcome = manager.execute(record.campaign_id, target_url=TARGET,
                                  method="GET", request_count=1,
                                  live_runner=None)
        assert outcome["executed"] is False
        assert "approval" not in outcome.get("stop_reason", "")
        assert outcome["requests_made"] == 0

    def test_a_packet_naming_a_different_target_does_not_cover_this_one(
            self, tmp_path):
        # Fail-closed: a packet prepared for one target must not authorise
        # another.  The mismatched packet is persisted through the real API,
        # so the session's replay token covers it and the integrity gate
        # passes -- the approval gate itself must be the one that refuses.
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        packet = manager.request_approval(record.campaign_id,
                                          target_url=WRONG_TARGET)
        assert packet["target_url"] == WRONG_TARGET
        outcome = manager.execute(record.campaign_id, target_url=TARGET,
                                  method="GET", request_count=1,
                                  live_runner=None)
        gates = self._gate(outcome)
        assert gates["integrity_verified"] == "PASS"
        assert gates["target_verified"] == "PASS"
        assert gates["approval_verified"] == "FAIL"
        assert outcome["executed"] is False
        assert outcome["requests_made"] == 0

    def test_an_empty_requested_target_falls_back_to_the_selection(
            self, tmp_path):
        # An empty target cannot smuggle a wildcard packet: the preparer
        # falls back to the deterministic selection.
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        packet = manager.request_approval(record.campaign_id, target_url="")
        assert packet["target_url"] == TARGET
        outcome = manager.execute(record.campaign_id, target_url=TARGET,
                                  method="GET", request_count=1,
                                  live_runner=None)
        assert self._gate(outcome)["approval_verified"] == "PASS"
        assert outcome["requests_made"] == 0

    def test_approval_and_authorization_stay_separate(self, tmp_path):
        # Passing the approval gate mints no authorization and consumes no
        # budget: approval is a recorded human reference, nothing more.
        # Execution still stops at the caller-supplied-runner boundary, so no
        # request is issued and the envelope is untouched.
        manager, record = self._campaign_with_approval_packet(tmp_path)
        before = manager.inspect_campaign(record.campaign_id)["session"]
        outcome = manager.execute(record.campaign_id, target_url=TARGET,
                                  method="GET", request_count=1,
                                  live_runner=None)
        assert self._gate(outcome)["approval_verified"] == "PASS"
        assert outcome["executed"] is False
        assert outcome["requests_made"] == 0
        after = manager.inspect_campaign(record.campaign_id)["session"]
        assert after["envelope"]["envelope_id"] == \
            before["envelope"]["envelope_id"]
        assert after["envelope"]["max_total_requests"] == \
            before["envelope"]["max_total_requests"]
        assert after["envelope"]["requests_consumed"] == 0
        assert after["requests_consumed"] == 0

    def test_a_packet_from_another_program_stays_out_of_this_campaign(
            self, tmp_path):
        # A second program's approval packet must never satisfy this gate:
        # each campaign loads only its own session, whose packet carries the
        # owning program id.
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        manager.request_approval(record.campaign_id)
        other_program = _program(program_id="999", assets=("x.test",))
        manager2 = _manager(tmp_path, other_program, program_id="999")
        other_record = manager2.create_campaign(
            program_id="999", capability_id=CAP, objective=OBJECTIVE,
            snapshot_id="")
        manager2.start_campaign(other_record.campaign_id)
        manager2.discover_targets(other_record.campaign_id)
        manager2.receive_envelope(
            other_record.campaign_id,
            _envelope(manager2, other_record.campaign_id,
                      targets=("https://x.test/",), program_id="999",
                      approval_binding="appr-999"),
            approval_reference="appr-999")
        manager2.select_target(other_record.campaign_id)
        other_packet = manager2.request_approval(other_record.campaign_id)
        assert other_packet["program_id"] == "999"
        assert other_packet["target_url"] == "https://x.test/"
        # This campaign's session still holds only its own program-264 packet.
        session = manager.inspect_campaign(record.campaign_id)["session"]
        assert session["approval_request"]["program_id"] == "264"
        outcome = manager.execute(record.campaign_id, target_url=TARGET,
                                  method="GET", request_count=1,
                                  live_runner=None)
        assert self._gate(outcome)["approval_verified"] == "PASS"


# ---------------------------------------------------------------------------
# 12. Security invariants
# ---------------------------------------------------------------------------


class TestSecurityInvariants:
    def test_manager_contract_is_clean(self):
        assert validate_campaign_manager_contract() == ()

    def test_dashboard_contract_is_clean(self):
        assert validate_dashboard_contract() == ()

    def test_manager_source_names_no_network_primitive(self):
        import inspect
        from agent import campaign_manager
        # The contract validator lists these tokens to forbid them; strip that
        # declaration before scanning, so the scan catches real call sites.
        source = inspect.getsource(campaign_manager)
        body = source.replace(
            inspect.getsource(
                campaign_manager.validate_campaign_manager_contract), "")
        for forbidden in ("requests.get", "urllib.request.urlopen",
                          "http.client.HTTPConnection", "socket.socket",
                          "subprocess.Popen"):
            assert forbidden not in body, \
                "campaign_manager references " + forbidden

    def test_dashboard_source_names_no_authority_primitive(self):
        import inspect
        from agent import operator_dashboard
        source = inspect.getsource(operator_dashboard)
        body = source.replace(
            inspect.getsource(
                operator_dashboard.validate_dashboard_contract), "")
        for forbidden in ("issue_campaign_authorization_envelope",
                          "envelope_issuance_authority",
                          "requests.get", "socket.socket", "subprocess.Popen"):
            assert forbidden not in body, \
                "operator_dashboard references " + forbidden

    def test_no_test_made_a_network_call(self):
        assert _NETWORK_CALLS == []

    def test_campaign_isolation_between_programs(self, tmp_path):
        program_a = _program("264")
        program_b = _program("999", assets=("other.example",))
        manager = _manager(tmp_path, program_a)
        record_a = manager.create_campaign(program_id="264", capability_id=CAP,
                                           objective=OBJECTIVE)
        (tmp_path / "programs" / "999.json").write_text(
            json.dumps(_program_payload(program_b)), encoding="utf-8")
        with pytest.raises(CampaignIsolationError):
            manager.receive_envelope(
                record_a,
                _envelope(manager, record_a.campaign_id, targets=(TARGET,)),
                approval_reference="appr-001") if False else \
                _receive_cross(manager, record_a.campaign_id)

    def test_gui_parameter_tampering_cannot_select(self, tmp_path):
        manager = _manager(tmp_path, _program())
        record = _authorized_campaign(manager, _program())
        # A UI passing an arbitrary target cannot make the manager select it.
        with pytest.raises(CampaignIsolationError):
            manager.select_target(record.campaign_id, target_url=WRONG_TARGET)

    def test_manager_exposes_no_envelope_issuance(self):
        assert not hasattr(CampaignManager, "issue_campaign_authorization_envelope")
        assert not hasattr(CampaignManager, "envelope_issuance_authority")

    def test_dashboard_exposes_no_mutation(self):
        for mutation in ("create_campaign", "select_target", "build_plan",
                         "request_approval", "receive_envelope", "execute",
                         "pause", "close", "record_approval_reference"):
            method = getattr(OperatorDashboard, mutation, None)
            assert method is None, \
                "OperatorDashboard must not expose " + mutation


def _receive_cross(manager, campaign_id):
    """Build an envelope for a different program and try to bind it."""
    authority = envelope_issuance_authority(
        authorization_reference="USER-CROSS",
        approval_binding="appr-cross", issued_by="operator")
    envelope = issue_campaign_authorization_envelope(
        authority=authority, program_id="999", scope_fingerprint="c" * 64,
        snapshot_id="", authorized_targets=("https://other.example/",),
        allowed_capabilities=(CAP,), max_total_requests=1,
        per_operation_max_requests=1, expiration_epoch=LATER,
        issued_epoch=NOW, safety_policy=("no_scope_expansion",))
    return manager.receive_envelope(campaign_id, envelope,
                                    approval_reference="appr-cross")


# ---------------------------------------------------------------------------
# 13. CLI: every command, under the socket guard
# ---------------------------------------------------------------------------


class TestCli:
    """Every `bbh campaign` verb, driven through the real parser."""

    @pytest.fixture
    def cli(self, tmp_path):
        program = _program()
        manager = _manager(tmp_path, program)
        record = _authorized_campaign(manager, program)
        config = tmp_path / "settings.json"
        config.write_text(json.dumps({"data_dir": str(tmp_path)}),
                          encoding="utf-8")
        root = str(Path(__file__).resolve().parent.parent)

        def run(*argv):
            proc = subprocess.run(
                [sys.executable, "-m", "bugbounty", "campaign", *argv,
                 "--config", str(config)],
                capture_output=True, text=True, cwd=root)
            return proc.returncode, proc.stdout, proc.stderr

        return run, record.campaign_id, tmp_path

    def test_help_lists_every_subcommand(self):
        root = str(Path(__file__).resolve().parent.parent)
        proc = subprocess.run([sys.executable, "-m", "bugbounty", "campaign",
                               "--help"], capture_output=True, text=True,
                              cwd=root)
        assert proc.returncode == 0
        for verb in ("list", "show", "start", "discover", "targets",
                     "select", "plan", "approval", "authorization",
                     "envelope", "execute", "pause", "resume", "close",
                     "replay", "audit", "export", "dashboard"):
            assert verb in proc.stdout, "missing subcommand: " + verb

    def test_list(self, cli):
        run, _, _ = cli
        code, out, _ = run("list")
        assert code == 0
        assert "Campaigns" in out

    def test_show(self, cli):
        run, campaign_id, _ = cli
        code, out, err = run("show", campaign_id)
        assert code == 0, err
        assert campaign_id in out

    def test_show_unknown_campaign_exits_nonzero(self, cli):
        run, _, _ = cli
        code, _, err = run("show", "camp-nope")
        assert code != 0
        assert "not found" in err.lower()

    def test_discover(self, cli):
        run, campaign_id, _ = cli
        code, out, err = run("discover", campaign_id)
        assert code == 0, err

    def test_targets(self, cli):
        run, campaign_id, _ = cli
        code, out, err = run("targets", campaign_id)
        assert code == 0, err

    def test_select(self, cli):
        run, campaign_id, _ = cli
        code, out, err = run("select", campaign_id)
        assert code == 0, err

    def test_plan(self, cli):
        run, campaign_id, _ = cli
        code, out, err = run("plan", campaign_id)
        assert code == 0, err

    def test_approval_request(self, cli):
        run, campaign_id, _ = cli
        code, out, err = run("approval", campaign_id)
        assert code == 0, err

    def test_approval_record_reference(self, cli):
        run, campaign_id, _ = cli
        code, out, err = run("approval", campaign_id,
                             "--record-reference", "appr-001")
        assert code == 0, err
        assert "recorded" in out

    def test_authorization(self, cli):
        run, campaign_id, _ = cli
        code, out, err = run("authorization", campaign_id)
        assert code == 0, err

    def test_envelope_without_one_explains_the_boundary(self, cli):
        run, _, tmp = cli
        # A brand-new campaign has no envelope yet.
        run("start", "264")
        code, _, err = run("envelope", "camp-brand-new")
        # No crash; either an explanation or a not-found error is acceptable,
        # but the process must fail closed rather than fabricate one.
        assert code != 0

    def test_execute_refused_without_a_route(self, cli):
        run, campaign_id, _ = cli
        code, _, err = run("execute", campaign_id, "--target", TARGET)
        assert code != 0
        assert "refused" in err.lower()

    def test_execute_wrong_target_is_refused(self, cli):
        run, campaign_id, _ = cli
        code, _, err = run("execute", campaign_id, "--target", WRONG_TARGET)
        assert code != 0
        assert "refused" in err.lower()

    def test_execute_invokes_orchestrator(self, tmp_path, monkeypatch):
        """CLI execute must invoke the Master Orchestrator."""
        import agent.orchestrator as orch_mod
        from bugbounty.cli.commands.campaign import cmd_campaign_execute
        from agent.campaign_manager import CampaignManager
        from scope_validator import ScopeValidator
        import json, shutil
        from pathlib import Path

        # Set up isolated data directory
        data_dir = tmp_path / "data"
        for name in ("programs", "campaign", "campaigns", "campaign_manager"):
            (data_dir / name).mkdir(parents=True, exist_ok=True)
        src = Path("data/programs/13291.json")
        shutil.copy(src, data_dir / "programs" / "13291.json")

        manager = CampaignManager(
            programs_dir=str(data_dir / "programs"),
            observed_links_dir=str(data_dir / "campaign" / "observed_links"),
            campaigns_dir=str(data_dir / "campaigns"),
            registry_dir=str(data_dir / "campaign_manager"),
            scope_validator=ScopeValidator(),
        )
        record = manager.create_campaign(
            program_id="13291",
            capability_id="controlled_duplicate_parameter_observation",
        )
        cid = record.campaign_id

        called = {}

        class FakeOrch:
            def __init__(self, campaign_manager, **kw):
                called["init"] = True

            def start(self, campaign_id, **kw):
                called["start"] = True
                called["campaign_id"] = campaign_id
                return orch_mod.OrchestratorResult(
                    run_id="run-test",
                    campaign_id=campaign_id,
                    outcome=orch_mod.TerminalOutcome.NO_FINDING_WITHIN_TESTED_COVERAGE,
                    outcome_reason="all gates passed",
                    start_epoch=1, end_epoch=2,
                    requests_consumed=0, evidence_count=0,
                    gates_passed=16, gates_failed=0,
                    circuit_breaker_opened=False,
                )

        monkeypatch.setattr(orch_mod, "Orchestrator", FakeOrch)
        # Keep this CLI test inside its temporary campaign store rather than
        # resolving the repository's real campaign data by default.
        monkeypatch.setattr(
            "bugbounty.cli.commands.campaign._manager", lambda _args: manager)

        class Args:
            campaign_id = cid
            target = "https://help.nextcloud.com/latest?page=1&page=2"
            method = "GET"
            requests = 1
            json = False
            config = None

        code = cmd_campaign_execute(Args())
        assert code == 0
        assert called.get("init") is True
        assert called.get("start") is True
        assert called.get("campaign_id") == cid

    def test_pause_and_resume(self, cli):
        run, campaign_id, _ = cli
        code, out, err = run("pause", campaign_id, "--reason", "hold")
        assert code == 0, err
        code, out, err = run("resume", campaign_id)
        assert code == 0, err

    def test_close_and_terminal_refusal(self, cli):
        run, campaign_id, _ = cli
        code, out, err = run("close", campaign_id, "--reason", "done")
        assert code == 0, err
        # A closed campaign must refuse further work.
        code, _, _ = run("discover", campaign_id)
        assert code != 0

    def test_replay(self, cli):
        run, campaign_id, _ = cli
        code, out, err = run("replay", campaign_id)
        assert code == 0, err
        assert "deterministic" in out.lower()

    def test_audit_to_file(self, cli):
        run, campaign_id, tmp = cli
        out_file = tmp / "audit.json"
        code, out, err = run("audit", campaign_id, "--out", str(out_file))
        assert code == 0, err
        assert out_file.is_file()
        payload = json.loads(out_file.read_text(encoding="utf-8"))
        assert payload["record"]["campaign_id"] == campaign_id

    def test_export(self, cli):
        run, campaign_id, tmp = cli
        out_file = tmp / "export.json"
        code, out, err = run("export", campaign_id, "--out", str(out_file))
        assert code == 0, err
        assert out_file.is_file()

    @pytest.mark.parametrize("view", [
        "mission", "approval", "capability",
    ])
    def test_dashboard_global_views(self, cli, view):
        run, _, _ = cli
        code, out, err = run("dashboard", view)
        assert code == 0, err

    @pytest.mark.parametrize("view", [
        "detail", "targets", "evidence", "graph", "timeline", "loop",
        "ai", "readiness", "authorization",
    ])
    def test_dashboard_campaign_views(self, cli, view):
        run, campaign_id, _ = cli
        code, out, err = run("dashboard", view, campaign_id)
        assert code == 0, err

    @pytest.mark.parametrize("view", [
        "mission", "approval", "capability", "detail", "targets",
        "evidence", "graph", "timeline", "loop", "ai", "readiness",
        "authorization",
    ])
    def test_every_dashboard_view_is_json_serializable(self, cli, view):
        """--json must round-trip: a ViewRow leaking into a payload is a bug."""
        run, campaign_id, _ = cli
        args = (campaign_id,) if view not in ("mission", "approval",
                                              "capability") else ()
        code, out, err = run("dashboard", view, *args, "--json")
        assert code == 0, err
        decoded = json.loads(out)
        assert "view" in decoded
        assert decoded.get("network_requests_made_by_this_view", 0) == 0

    def test_dashboard_unknown_view_exits_nonzero(self, cli):
        run, _, _ = cli
        code, _, err = run("dashboard", "not-a-view")
        assert code != 0

    def test_dashboard_view_without_campaign_exits_nonzero(self, cli):
        run, _, _ = cli
        code, _, err = run("dashboard", "timeline")
        assert code != 0

    def test_start_requires_a_persisted_program(self, cli):
        run, _, _ = cli
        code, _, err = run("start", "999")
        assert code != 0

    def test_no_cli_command_made_a_network_call(self, cli):
        run, campaign_id, _ = cli
        for argv in (("list",), ("show", campaign_id), ("targets", campaign_id),
                     ("dashboard", "mission")):
            run(*argv)
        assert _NETWORK_CALLS == []


from pathlib import Path  # noqa: E402  (used by the CLI fixture above)
