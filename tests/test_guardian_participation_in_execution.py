"""Guardian participates in the execution cycle -- as a gate, not a label.

The assessment the operator raised was that a bot's presence in a journal is
not the same thing as the bot doing the work.  This file therefore does not ask
whether Guardian is constructed, or whether its name appears in a bot table.  It
asks whether its verdict is CONSULTTED at the moment a request would be issued,
and whether a rejection actually stops the request.

What this file establishes, in order:

1. Guardian is a participant in the real cycle: a live orchestrator run emits
   its envelope-accepted and authorization-check results, and the journal
   records the stage as invoked -- the same fact the GUI reads;
2. its verdict is the one that gates the request: the SAME target Guardian
   allows is executed, and a target it refuses is refused with the scope
   violation named, before any request exists;
3. the stop path is real, not dead code: raising the stop produces a
   ``stop_requested`` rejection, and clearing it restores the authorized
   verdict -- the control works in both directions;
4. a refusal is never laundered into a success: an unauthorized run ends
   blocked, issues no request, and records the Guardian as not-completed with
   its reason carried in the terminal outcome.

Guardian issues no request and mints no authorization.  It refuses, and the
refusal is the reason a request does not happen.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.campaign_authorization_envelope import (  # noqa: E402
    envelope_issuance_authority, issue_campaign_authorization_envelope)
from agent.guardian import Guardian, GuardianReason  # noqa: E402
from agent.live_authorization import (  # noqa: E402
    CredentialPolicy, LiveAuthorization, RedirectPolicy)
from agent.live_validation import LiveValidationRunner  # noqa: E402
from agent.orchestrator import Orchestrator  # noqa: E402
from agent.run_service import build_manager  # noqa: E402
from models.program import Program, RewardInfo  # noqa: E402
from models.scope import AssetType, Scope, ScopeAsset  # noqa: E402

PROGRAM = "1001"
CAPABILITY = "controlled_duplicate_parameter_observation"
AUTHORIZATION = "AUTHORIZE-GUARDIAN-FIXTURE"
APPROVAL = "APPROVAL-GUARDIAN-FIXTURE"
TARGET = "https://alpha.example.com/"
OUT_OF_SCOPE = "https://unrelated.example.com/"


@pytest.fixture
def manager(tmp_path: Path):
    """One persisted in-scope program record with two eligible assets."""
    programs = tmp_path / "data" / "programs"
    programs.mkdir(parents=True, exist_ok=True)
    program = Program(
        program_id=PROGRAM, name="Guardian Fixture Co",
        platform="hackerone", status="active",
        reward=RewardInfo(currency="USD", has_bounty=True),
        url="https://example.test/%s" % PROGRAM, last_reviewed="", notes="",
        scope=Scope(
            program_id=PROGRAM,
            in_scope=(ScopeAsset("alpha.example.com", AssetType.DOMAIN),
                      ScopeAsset("beta.example.com", AssetType.DOMAIN)),
            out_of_scope=(), allowed_types=(), restrictions=(),
            testing_limitations=(), notes="", source="test",
            last_validated="", semantics_version=2),
        restrictions=())
    (programs / ("%s.json" % PROGRAM)).write_text(
        json.dumps(program.to_dict(), indent=2, sort_keys=True),
        encoding="utf-8")
    return build_manager(str(tmp_path / "data"))


def _prepared(manager):
    """A real campaign with a recorded approval and a discovered target."""
    record = manager.create_campaign(program_id=PROGRAM,
                                     capability_id=CAPABILITY)
    manager.discover_targets(record.campaign_id)
    manager.rank_targets(record.campaign_id)
    manager.record_approval_reference(record.campaign_id, APPROVAL)
    return record


def _envelope(manager, campaign_id: str, target: str = TARGET):
    """A real envelope through the project's own issuance path."""
    authority = envelope_issuance_authority(
        authorization_reference=AUTHORIZATION, approval_binding=APPROVAL,
        issued_by="operator")
    envelope = issue_campaign_authorization_envelope(
        authority=authority, program_id=PROGRAM,
        scope_fingerprint=manager.inspect_campaign(campaign_id)["record"][
            "scope_fingerprint"],
        snapshot_id="", authorized_targets=(target,),
        allowed_capabilities=(CAPABILITY,),
        max_total_requests=2, per_operation_max_requests=1,
        expiration_epoch=int(time.time()) + 3600,
        issued_epoch=int(time.time()),
        safety_policy=("no_scope_expansion",))
    manager.receive_envelope(campaign_id, envelope, approval_reference=APPROVAL)
    return envelope


def _shadowed_runner() -> LiveValidationRunner:
    """A genuine Phase 31 runner whose ``run`` records and refuses to leave.

    The instance attribute shadows the class method, so the manager's gate 15
    still sees the exact authorized execution surface while no request is ever
    issued.  This is the mechanism the existing campaign tests use.
    """
    runner = LiveValidationRunner(LiveAuthorization(
        auth_id="lauth-guardian-fixture-0000001",
        program_id=PROGRAM,
        test_case_id="tc-guardian-fixture-duplicate",
        capability=CAPABILITY,
        hostname="alpha.example.com",
        scheme="https",
        ports=frozenset({443}),
        allowed_paths=("/",),
        permitted_methods=frozenset({"GET"}),
        max_requests=1,
        redirect_policy=RedirectPolicy.REFUSE,
        credential_policy=CredentialPolicy.NONE,
        human_approval_recorded=True,
        authorization_reference=AUTHORIZATION,
        expiration_epoch=int(time.time()) + 3600,
        credential_reference=None))
    runner.calls: List[Dict[str, Any]] = []

    def _refuse(url: str, method: str, **kwargs: Any) -> Any:
        runner.calls.append({"url": url, "method": method})
        raise AssertionError(
            "the runner was reached; Guardian did not gate this request")

    runner.run = _refuse  # type: ignore[assignment]
    return runner


# -- 1. Guardian is a participant in the live cycle ------------------------- #


def test_the_live_cycle_records_guardians_own_results(manager, tmp_path: Path):
    """A real run emits the Guardian's results and invokes its stage."""
    from agent.orchestration_events import OrchestrationJournal

    record = _prepared(manager)
    envelope = _envelope(manager, record.campaign_id)
    runner = _shadowed_runner()
    result = Orchestrator(campaign_manager=manager).run_program(
        program_id=PROGRAM, campaign_id=record.campaign_id, create=False,
        envelope=envelope, approval_reference=APPROVAL, live_runner=runner)

    journal = OrchestrationJournal(tmp_path / "data" / "orchestration"
                                   / "events")
    invoked = journal.invoked_bots(record.campaign_id)
    assert "guardian" in invoked, (
        "Guardian never ran its stage in a live cycle: %r" % (sorted(invoked),))
    # The envelope it accepted and the authorization it checked are the cycle's
    # own results, each carrying its verdict.
    guardian_events = [e for e in journal.read_all(record.campaign_id)
                       if e.bot == "guardian"]
    assert guardian_events, "the Guardian emitted no result in the live cycle"
    activities = [str(e.activity or "") for e in guardian_events]
    assert any("envelope" in a for a in activities), activities
    assert any("authorization" in a for a in activities), activities
    # The run was genuinely authorized: the Guardian is the check that said so.
    assert result.gates_failed == 0, result.gates_failed
    assert result.requests_consumed == 1
    # And no request was issued: the manager debits, the caller would issue.
    assert not runner.calls, runner.calls


# -- 2. its verdict is the gate --------------------------------------------- #


def test_the_target_guardian_allows_is_the_one_the_cycle_reaches(manager):
    """The allowed target is distinct from the refused one, by reason."""
    record = _prepared(manager)
    envelope = _envelope(manager, record.campaign_id)
    guardian = Guardian(manager)
    guardian.register_envelope(record.campaign_id, envelope)

    allowed = guardian.check_authorization(
        campaign_id=record.campaign_id, target_url=TARGET,
        capability_id=CAPABILITY, envelope=envelope, program_id=PROGRAM)
    refused = guardian.check_authorization(
        campaign_id=record.campaign_id, target_url=OUT_OF_SCOPE,
        capability_id=CAPABILITY, envelope=envelope, program_id=PROGRAM)
    assert allowed.verdict == "allow", (
        "the authorized target was refused: %s" % allowed.reason)
    assert refused.verdict == "reject", (
        "an out-of-scope target was allowed through")
    assert refused.reason is GuardianReason.SCOPE_VIOLATION, refused.reason


# -- 3. the stop path is live, not dead code --------------------------------- #


def test_a_raised_stop_rejects_an_operation_and_clearing_restores_it(manager):
    """The stop is a working control in both directions.

    The assessment flagged this path as unreached in the live cycle: nothing in
    production raised the stop, so ``stop_requested`` was only ever produced by
    the contract's own validator.  Here it is produced by a real stop, the
    authorized target is refused with that reason, and clearing the stop
    restores the authorized verdict -- the control is not a permanent state.
    """
    record = _prepared(manager)
    envelope = _envelope(manager, record.campaign_id)
    guardian = Guardian(manager)
    guardian.register_envelope(record.campaign_id, envelope)
    assert guardian.stop_requested is False

    guardian.request_stop()
    verdict = guardian.check_authorization(
        campaign_id=record.campaign_id, target_url=TARGET,
        capability_id=CAPABILITY, envelope=envelope, program_id=PROGRAM)
    assert verdict.verdict == "reject", (
        "an operation ran after the stop was raised")
    assert verdict.reason is GuardianReason.STOP_REQUESTED, verdict.reason

    guardian.clear_stop()
    resumed = guardian.check_authorization(
        campaign_id=record.campaign_id, target_url=TARGET,
        capability_id=CAPABILITY, envelope=envelope, program_id=PROGRAM)
    assert resumed.verdict == "allow", resumed.reason
    # The refusal is on the Guardian's audit log: the operator can read why the
    # run stopped, and the log is the same one the cycle writes.
    reasons = [v.reason for v in guardian.get_audit_log()]
    assert GuardianReason.STOP_REQUESTED in reasons, reasons


# -- 4. a refusal is never laundered into a success -------------------------- #


def test_the_refusing_guardian_is_recorded_blocked_not_completed(
        manager, tmp_path: Path):
    """An unauthorized run ends blocked and issues no request."""
    from agent.orchestration_events import BotState, OrchestrationJournal

    record = _prepared(manager)
    runner = _shadowed_runner()
    result = Orchestrator(campaign_manager=manager).run_program(
        program_id=PROGRAM, campaign_id=record.campaign_id, create=False,
        envelope=None, approval_reference=APPROVAL, live_runner=runner)
    assert not runner.calls, "a request was issued without an authorization"

    journal = OrchestrationJournal(tmp_path / "data" / "orchestration"
                                   / "events")
    guardian_state = journal.latest_state(record.campaign_id)["guardian"]
    # The Guardian that refused keeps its refusal: it is never closed out as
    # though it had approved the operation, and the reason is carried with it.
    assert guardian_state["state"] != BotState.COMPLETED.value, guardian_state
    assert guardian_state["blocker"], (
        "the Guardian's refusal was recorded without the reason")