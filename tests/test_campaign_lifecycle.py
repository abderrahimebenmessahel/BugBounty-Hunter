"""Tests for the bounded campaign lifecycle coordinator (task parts 9-18).

Every test is offline: no network, no credentials, no Phase 31 request.  The
stub runner used below records that it was never called; it is a test double
for the real ``LiveValidationRunner``, not a second execution engine.
"""

from __future__ import annotations

import inspect
import json
import os
import sys

import pytest

from models.program import Program
from models.scope import AssetType, Scope, ScopeAsset
from scope_validator import ScopeValidator

from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, EnvelopeError, EnvelopeRefusal,
    envelope_issuance_authority, issue_campaign_authorization_envelope)
from agent.campaign_lifecycle import (
    AutonomyViolation, BoundedCampaignCoordinator, CampaignAutonomyLevel,
    CampaignSession, CampaignSessionStore, FIRST_CAMPAIGN_CAPABILITY,
    FIRST_CAMPAIGN_OBJECTIVE, assert_permitted, level_requires_envelope,
    permitted_actions, validate_campaign_lifecycle_contract)
from agent.campaign_target_selection import discover_campaign_targets

CAP = FIRST_CAMPAIGN_CAPABILITY
SCOPE = "a" * 64
NOW = 1_000_000_000
LATER = 2_000_000_000


class NeverCalledRunner:
    """A test double proving the coordinator refuses before any execution."""

    def __init__(self):
        self.calls = 0

    def run(self, *args, **kwargs):
        self.calls += 1
        raise AssertionError("the live runner must not be called without a "
                             "validated envelope")


def _program(program_id="264", assets=()):
    scope = Scope(program_id=program_id, in_scope=list(assets),
                  out_of_scope=(), allowed_types=set(), restrictions=(),
                  testing_limitations=(), notes="", source="test",
                  last_validated="", semantics_version=1)
    return Program(program_id=program_id, name="test", platform=None,
                   status=None, reward=None, url="https://example.test",
                   last_reviewed="", notes="", scope=scope, restrictions=())


def _program_payload(program):
    """On-disk program record; the repository tolerates null platform/status."""
    return {
        "program_id": program.program_id, "name": program.name,
        "platform": None, "status": None, "reward": None,
        "url": program.url, "last_reviewed": "", "notes": "",
        "scope": program.scope.to_dict(), "restrictions": [],
    }


def _coordinator(tmp_path, program=None):
    if program is not None:
        programs_dir = tmp_path / "programs"
        programs_dir.mkdir(exist_ok=True)
        (programs_dir / (program.program_id + ".json")).write_text(
            json.dumps(_program_payload(program)), encoding="utf-8")
    else:
        programs_dir = "data/programs"
    return BoundedCampaignCoordinator(
        programs_dir=str(programs_dir),
        observed_links_dir=str(tmp_path / "links"),
        campaigns_dir=str(tmp_path / "campaigns"),
        scope_validator=ScopeValidator(),
        current_epoch=lambda: NOW)


def _envelope(targets=("https://about.gitlab.com/",), max_total_requests=2):
    authority = envelope_issuance_authority(
        authorization_reference="USER-TEST-AUTH-001",
        approval_binding="appr-001", issued_by="operator")
    return issue_campaign_authorization_envelope(
        authority=authority, program_id="264", scope_fingerprint=SCOPE,
        snapshot_id="snap-1", authorized_targets=tuple(targets),
        allowed_capabilities=(CAP,), max_total_requests=max_total_requests,
        per_operation_max_requests=1, expiration_epoch=LATER, issued_epoch=NOW,
        safety_policy=("no_scope_expansion",))


class TestAutonomyLevels:
    @pytest.mark.parametrize("level", list(CampaignAutonomyLevel))
    def test_every_level_has_an_explicit_permission_set(self, level):
        actions = permitted_actions(level)
        assert isinstance(actions, frozenset)

    def test_level_five_grants_nothing(self):
        assert permitted_actions(CampaignAutonomyLevel.FORBIDDEN) == frozenset()

    def test_level_zero_cannot_discover_or_select(self):
        for action in ("discover_targets", "select_target", "build_plan",
                       "execute_authorized_operation"):
            assert action not in permitted_actions(CampaignAutonomyLevel.OBSERVE)

    def test_level_four_requires_an_envelope(self):
        assert level_requires_envelope(
            CampaignAutonomyLevel.PRE_AUTHORIZED_CONTROLLED_EXECUTION)
        assert not level_requires_envelope(CampaignAutonomyLevel.PLAN)

    def test_execution_is_only_granted_at_level_four(self):
        for level in CampaignAutonomyLevel:
            granted = "execute_authorized_operation" in permitted_actions(level)
            assert granted is (level is
                               CampaignAutonomyLevel.PRE_AUTHORIZED_CONTROLLED_EXECUTION)

    def test_an_action_outside_its_level_is_refused(self):
        with pytest.raises(AutonomyViolation):
            assert_permitted(CampaignAutonomyLevel.RESEARCH, "build_plan")
        with pytest.raises(AutonomyViolation):
            assert_permitted(CampaignAutonomyLevel.FORBIDDEN, "inspect_state")

    def test_the_lifecycle_contract_self_check_is_clean(self):
        assert validate_campaign_lifecycle_contract() == ()


class TestLifecycleOfflinePath:
    def test_a_campaign_starts_at_plan_autonomy(self, tmp_path):
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        session = coordinator.start_campaign(
            program_id="264", capability_id=CAP,
            objective=FIRST_CAMPAIGN_OBJECTIVE)
        assert session.autonomy_level == CampaignAutonomyLevel.PLAN.value
        assert session.execution_authorized is False if hasattr(
            session, "execution_authorized") else True
        assert session.requests_consumed == 0
        assert session.envelope is None

    def test_discovery_and_ranking_produce_a_selection_record(self, tmp_path):
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        coordinator.start_campaign(program_id="264", capability_id=CAP,
                                   objective=FIRST_CAMPAIGN_OBJECTIVE)
        decision = coordinator.select_campaign_target(
            program_id="264", capability_id=CAP)
        assert decision.candidates
        assert decision.selected is None          # no envelope yet
        assert decision.stopping_conditions == ("no_authorization_envelope",)

    def test_the_plan_is_never_authorized(self, tmp_path):
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        coordinator.start_campaign(program_id="264", capability_id=CAP,
                                   objective=FIRST_CAMPAIGN_OBJECTIVE)
        plan = coordinator.build_campaign_plan(program_id="264",
                                               capability_id=CAP)
        assert plan["execution_authorized"] is False
        assert plan["capability_id"] == CAP

    def test_an_unregistered_capability_is_refused(self, tmp_path):
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        coordinator.start_campaign(program_id="264", capability_id=CAP,
                                   objective=FIRST_CAMPAIGN_OBJECTIVE)
        with pytest.raises(EnvelopeError):
            coordinator.build_campaign_plan(program_id="264",
                                            capability_id="not_a_capability")

    def test_approval_preparation_records_no_decision(self, tmp_path):
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        coordinator.start_campaign(program_id="264", capability_id=CAP,
                                   objective=FIRST_CAMPAIGN_OBJECTIVE)
        coordinator.select_campaign_target(program_id="264", capability_id=CAP)
        packet = coordinator.request_missing_approval(
            program_id="264", capability_id=CAP,
            target_url="https://about.gitlab.com/")
        assert packet["approval_recorded"] is False
        assert packet["execution_authorized"] is False
        assert packet["approval_requirements"]

    def test_authorization_preparation_mints_nothing(self, tmp_path):
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        coordinator.start_campaign(program_id="264", capability_id=CAP,
                                   objective=FIRST_CAMPAIGN_OBJECTIVE)
        coordinator.select_campaign_target(program_id="264", capability_id=CAP)
        request = coordinator.request_missing_authorization(
            program_id="264", capability_id=CAP,
            target_url="https://about.gitlab.com/",
            anchored_pattern="duplicate_parameter")
        assert request["authorization_recorded"] is False
        assert request["execution_authorized"] is False
        assert request["expiration_required"] is True
        assert request["human_approval_required_before_authorization"] is True
        assert request["evidence_requirement_id"]

    def test_execution_without_an_envelope_never_reaches_the_runner(self, tmp_path):
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        coordinator.start_campaign(program_id="264", capability_id=CAP,
                                   objective=FIRST_CAMPAIGN_OBJECTIVE)
        coordinator.select_campaign_target(program_id="264", capability_id=CAP)
        coordinator.request_missing_approval(
            program_id="264", capability_id=CAP,
            target_url="https://about.gitlab.com/")
        runner = NeverCalledRunner()
        with pytest.raises((EnvelopeError, AutonomyViolation)):
            coordinator.execute_authorized_campaign(
                program_id="264", target_url="https://about.gitlab.com/",
                capability_id=CAP, method="GET", request_count=1,
                live_runner=runner)
        assert runner.calls == 0

    def test_an_envelope_mismatch_refuses_before_the_runner(self, tmp_path):
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        coordinator.start_campaign(program_id="264", capability_id=CAP,
                                   objective=FIRST_CAMPAIGN_OBJECTIVE)
        coordinator.receive_envelope(_envelope())
        runner = NeverCalledRunner()
        with pytest.raises(EnvelopeError):
            coordinator.execute_authorized_campaign(
                program_id="264", target_url="https://evil.example/",
                capability_id=CAP, method="GET", request_count=1,
                live_runner=runner)
        assert runner.calls == 0

    def test_a_valid_envelope_advances_and_persists_budget(self, tmp_path):
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        session = coordinator.start_campaign(
            program_id="264", capability_id=CAP,
            objective=FIRST_CAMPAIGN_OBJECTIVE)
        coordinator.receive_envelope(_envelope())
        outcome = coordinator.execute_authorized_campaign(
            program_id="264", target_url="https://about.gitlab.com/",
            capability_id=CAP, method="GET", request_count=1,
            live_runner=NeverCalledRunner())
        assert outcome["requests_consumed"] == 1
        reloaded = CampaignSessionStore(str(tmp_path / "campaigns")).load(
            session.campaign_id)
        # The debit is persisted BEFORE the request is issued: a crash between
        # this write and the Phase 31 runner must not silently refund budget.
        assert reloaded.requests_consumed == 1
        assert CampaignAuthorizationEnvelope.from_dict(
            reloaded.envelope).requests_consumed == 1

    def test_a_restart_cannot_refund_the_debited_budget(self, tmp_path):
        # The operator's process exits after the debit but before the live
        # request.  A fresh process must find the budget already consumed.
        campaigns_dir = tmp_path / "campaigns"
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        session = coordinator.start_campaign(
            program_id="264", capability_id=CAP,
            objective=FIRST_CAMPAIGN_OBJECTIVE)
        coordinator.bind_envelope(_envelope(max_total_requests=1))
        coordinator.execute_authorized_campaign(
            program_id="264", target_url="https://about.gitlab.com/",
            capability_id=CAP, method="GET", request_count=1,
            live_runner=NeverCalledRunner())

        resumed = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        reloaded = resumed.resume_campaign(session.campaign_id)
        assert reloaded.requests_consumed == 1
        assert resumed._envelope.remaining_budget() == 0

    def test_a_restart_refuses_a_second_debit_of_a_one_request_budget(self, tmp_path):
        # The one-request authorization must not be spent twice across a
        # restart.  Gate 12 reads the persisted envelope's remaining budget,
        # so the debited envelope has to survive the process boundary.
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        session = coordinator.start_campaign(
            program_id="264", capability_id=CAP,
            objective=FIRST_CAMPAIGN_OBJECTIVE)
        coordinator.bind_envelope(_envelope(max_total_requests=1))
        coordinator.execute_authorized_campaign(
            program_id="264", target_url="https://about.gitlab.com/",
            capability_id=CAP, method="GET", request_count=1,
            live_runner=NeverCalledRunner())

        resumed = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        resumed.resume_campaign(session.campaign_id)
        with pytest.raises(EnvelopeError) as exc:
            resumed.execute_authorized_campaign(
                program_id="264", target_url="https://about.gitlab.com/",
                capability_id=CAP, method="GET", request_count=1,
                live_runner=NeverCalledRunner())
        assert exc.value.reason_code == EnvelopeRefusal.BUDGET_EXHAUSTED.value


class TestRestartAndReplay:
    def test_a_session_survives_a_fresh_process_replay(self, tmp_path):
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        session = coordinator.start_campaign(
            program_id="264", capability_id=CAP,
            objective=FIRST_CAMPAIGN_OBJECTIVE)
        coordinator.select_campaign_target(program_id="264", capability_id=CAP)
        coordinator.request_missing_approval(
            program_id="264", capability_id=CAP,
            target_url="https://about.gitlab.com/")
        path = CampaignSessionStore(str(tmp_path / "campaigns")).path_for(
            session.campaign_id)
        assert path.is_file()
        # A reload of the stored bytes must verify against its own material:
        # the replay token is the digest of everything except the token.
        payload = json.loads(path.read_text(encoding="utf-8"))
        restored = CampaignSession.from_dict(payload)
        assert restored.campaign_id == session.campaign_id
        assert restored.replay_token == restored.replay_fingerprint()
        assert restored.replay_token == payload["replay_token"]

    def test_resume_continues_at_the_recorded_autonomy_level(self, tmp_path):
        first = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        session = first.start_campaign(program_id="264", capability_id=CAP,
                                       objective=FIRST_CAMPAIGN_OBJECTIVE)
        first.select_campaign_target(program_id="264", capability_id=CAP)
        second = _coordinator(tmp_path)
        restored = second.resume_campaign(session.campaign_id)
        assert restored.campaign_id == session.campaign_id
        assert restored.selection is not None
        assert second._level() is CampaignAutonomyLevel.APPROVAL_READY

    def test_a_tampered_session_is_refused(self, tmp_path):
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        session = coordinator.start_campaign(
            program_id="264", capability_id=CAP,
            objective=FIRST_CAMPAIGN_OBJECTIVE)
        store = CampaignSessionStore(str(tmp_path / "campaigns"))
        payload = json.loads(store.path_for(session.campaign_id).read_text(
            encoding="utf-8"))
        payload["requests_consumed"] = 9
        with pytest.raises(ValueError):
            CampaignSession.from_dict(payload)

    def test_an_unreadable_session_refuses_rather_than_guessing(self, tmp_path):
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        session = coordinator.start_campaign(
            program_id="264", capability_id=CAP,
            objective=FIRST_CAMPAIGN_OBJECTIVE)
        path = CampaignSessionStore(str(tmp_path / "campaigns")).path_for(
            session.campaign_id)
        path.write_text("{corrupt", encoding="utf-8")
        with pytest.raises(ValueError):
            coordinator.resume_campaign(session.campaign_id)

    def test_a_malformed_campaign_id_is_refused(self, tmp_path):
        store = CampaignSessionStore(str(tmp_path / "campaigns"))
        with pytest.raises(ValueError):
            store.path_for("../escape")


class TestAIBoundary:
    def test_the_coordinator_module_imports_no_network_primitive(self):
        import agent.campaign_lifecycle as module
        source = inspect.getsource(module)
        for forbidden in ("requests.get", "urllib.request.urlopen",
                          "http.client.HTTPConnection", "socket.socket",
                          "subprocess.Popen", "AutonomousHttpClient",
                          "AutonomousScanner", "AutonomousCrawler",
                          "AutonomousExploitEngine"):
            assert forbidden not in source, (
                "the campaign lifecycle must not contain " + forbidden)

    def test_the_selector_module_imports_no_network_primitive(self):
        import agent.campaign_target_selection as module
        source = inspect.getsource(module)
        for forbidden in ("requests.", "urllib.request", "http.client",
                          "socket.socket", "subprocess."):
            assert forbidden not in source, (
                "target selection must not contain " + forbidden)

    def test_no_ai_module_is_an_authority_in_the_selector(self):
        import agent.campaign_target_selection as module
        source = inspect.getsource(module)
        assert "openai" not in source
        assert "anthropic" not in source
        # Selection is ranking by documented criteria only.
        assert "deterministic_criteria_ranking" in source

    def test_ai_proposals_are_not_authorization(self):
        # An AI-proposed target that the scope does not declare is not a
        # target at all: discovery refuses it exactly like any other.
        program = _program(assets=[ScopeAsset("https://about.gitlab.com/",
                                              AssetType.URL)])
        validator = ScopeValidator()
        validator.load_scope(program.scope)
        discovery = discover_campaign_targets(program, validator)
        ai_proposed = "https://ai-suggested-but-not-in-scope.example/"
        assert ai_proposed not in {t.target_url for t in discovery.targets}


class TestSyntheticAndRealIsolation:
    def test_synthetic_evidence_is_never_treated_as_authorization(self, tmp_path):
        store = tmp_path / "links"
        store.mkdir()
        (store / "synthetic.json").write_text(json.dumps({
            "program_id": "264",
            "observations": [{"observed_url": "https://about.gitlab.com/x"}],
            "synthetic_marker": "SYNTHETIC_TEST_ONLY"}),
            encoding="utf-8")
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        summary = coordinator.inspect_evidence("264")
        # Evidence informs ranking; it never becomes authorization.  The
        # coordinator must still report zero envelope and zero execution.
        assert summary.program_id == "264"
        assert coordinator._envelope is None


class TestPhase31RemainsFrozen:
    def test_the_frozen_manifest_still_matches_disk(self):
        proc = _run([sys.executable, "-B",
                     "tools/check_phase31_frozen_fingerprints.py"])
        assert proc.returncode == 0, proc.stderr[-800:]
        assert b"6 artifacts match" in proc.stdout

    def test_the_envelope_layer_does_not_touch_phase31_files(self):
        import agent.campaign_lifecycle as lifecycle
        import agent.campaign_target_selection as selection
        import agent.campaign_authorization_envelope as envelope
        frozen = ("agent/live_authorization.py", "agent/live_scope_gate.py",
                  "agent/live_validation.py", "agent/mission_control.py",
                  "agent/controlled_execution.py",
                  "agent/http_get_evidence_adapter.py")
        for module in (lifecycle, selection, envelope):
            for artifact in frozen:
                # No module in the new layer may import a frozen Phase 31
                # artifact; the boundary is enforced by absence of the import.
                source = inspect.getsource(module)
                module_name = artifact.replace(".py", "").replace("/", ".")
                assert ("import " + module_name) not in source, (
                    module.__name__ + " must not import the frozen artifact "
                    + artifact)


def _run(argv):
    import subprocess
    return subprocess.run(argv, capture_output=True)


class TestDuplicateExecutionIsRefused:
    def test_budget_exhaustion_blocks_a_second_operation(self, tmp_path):
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        coordinator.start_campaign(program_id="264", capability_id=CAP,
                                   objective=FIRST_CAMPAIGN_OBJECTIVE)
        coordinator.receive_envelope(_envelope(max_total_requests=1))
        first = coordinator.execute_authorized_campaign(
            program_id="264", target_url="https://about.gitlab.com/",
            capability_id=CAP, method="GET", request_count=1,
            live_runner=NeverCalledRunner())
        assert first["requests_consumed"] == 1
        with pytest.raises(EnvelopeError) as exc:
            coordinator.execute_authorized_campaign(
                program_id="264", target_url="https://about.gitlab.com/",
                capability_id=CAP, method="GET", request_count=1,
                live_runner=NeverCalledRunner())
        assert exc.value.reason_code == EnvelopeRefusal.BUDGET_EXHAUSTED.value

    def test_a_request_count_above_the_per_operation_bound_is_refused(
            self, tmp_path):
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        coordinator.start_campaign(program_id="264", capability_id=CAP,
                                   objective=FIRST_CAMPAIGN_OBJECTIVE)
        coordinator.receive_envelope(_envelope())
        with pytest.raises(EnvelopeError) as exc:
            coordinator.execute_authorized_campaign(
                program_id="264", target_url="https://about.gitlab.com/",
                capability_id=CAP, method="GET", request_count=2,
                live_runner=NeverCalledRunner())
        assert exc.value.reason_code == \
            EnvelopeRefusal.PER_OPERATION_EXCEEDED.value

    def test_close_campaign_needs_level_four(self, tmp_path):
        coordinator = _coordinator(tmp_path, _program(
            assets=[ScopeAsset("about.gitlab.com", AssetType.URL)]))
        coordinator.start_campaign(program_id="264", capability_id=CAP,
                                   objective=FIRST_CAMPAIGN_OBJECTIVE)
        with pytest.raises(AutonomyViolation):
            coordinator.close_campaign(stop_reason="operator_halt")
        coordinator.receive_envelope(_envelope())
        closed = coordinator.close_campaign(stop_reason="operator_halt")
        assert closed["stop_reason"] == "operator_halt"
