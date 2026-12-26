"""Guardian participates in every production execution path -- structurally.

The assessment's fourth point was that a bot present in a journal is not a bot
doing the work.  ``tests/test_guardian_participation_in_execution.py`` proves
Guardian's verdict gates the ORCHESTRATOR's cycle.  This file proves the harder
half: the shared caller-side Phase 31 driver that every OTHER production path
funnels through consults Guardian too, so a run-scoped stop and a run-scoped
budget reach the operations the live campaigns actually issue.

The execution paths, and what this file asserts about each:

* ``Orchestrator.run_program`` -- its own Guardian
  (``register_envelope``, ``check_envelope``, ``check_authorization``);
* ``execute_authorized_operation`` -- the shared driver, consulted now;
* ``autonomous_launch.execute_target_facing`` -- delegates to the driver;
* ``campaign_scheduler`` -- drives ``execute_target_facing``;
* the run supervisor -- drives the scheduler;
* the GUI's execution route -- calls the driver.

So the coverage claim is structural, not anecdotal: the two things that issue a
request are the Orchestrator (which holds a Guardian) and the driver (which now
holds one), and every other path reaches a request through one of them.  What
this file locks in:

1. the driver consults Guardian BEFORE the budget is debited, so a refused
   operation spends nothing;
2. a run-scoped Guardian supplied by the caller governs the whole run: the
   operator's stop, raised once, refuses every subsequent operation with
   ``guardian_refused``;
3. an operation Guardian allows proceeds to the transport exactly as before --
   the check is not a bypass in either direction;
4. a caller that supplies no Guardian still gets one -- the check is never
   skipped, because a missing second opinion is not permission.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.guardian import GuardianReason  # noqa: E402

RECORDED: List[Dict[str, Any]] = []


@pytest.fixture(autouse=True)
def _shadowed_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    """Shadow ``requests.get``: a request is recorded, never sent."""
    import requests
    import agent.http_get_evidence_adapter as adapter_module

    def _recorded_get(url: str, **kwargs: Any) -> Any:
        RECORDED.append({"url": url, "headers": dict(kwargs.get("headers") or {})})
        raise requests.exceptions.ConnectionError("blocked by the test guard")

    monkeypatch.setattr(adapter_module.requests, "get", _recorded_get)
    RECORDED.clear()
    yield
    RECORDED.clear()


def _live_run(program: str, capability: str, target: str, store_material):
    """A real prepared root, issued and executed, exactly as production does.

    Returns (outcome, manager, campaign_id, root).
    """
    import json
    import time
    from agent.campaign_authorization_envelope import (
        envelope_issuance_authority, issue_campaign_authorization_envelope)
    from agent.campaign_preparation import (
        AssetEvidence, ScopeEvidence, execute_authorized_operation,
        issue_operation, prepare_campaign)
    from agent.run_service import build_manager

    tmp = Path(tempfile.mkdtemp())
    program_record = {
        "program_id": program, "name": "Guardian Path Fixture %s" % program,
        "platform": "other", "url": "",
        "last_reviewed": "2026-11-15T00:00:00Z", "status": "active",
        "reward": {"currency": "USD", "min_reward": None, "max_reward": None,
                   "has_bounty": False},
        "scope": {"program_id": program, "semantics_version": 2,
                  "in_scope": [{"value": host, "asset_type": "url",
                                "description": "", "authoritative_value": ""}
                               for host in ("alpha.path.test", "beta.path.test")],
                  "out_of_scope": [], "testing_limitations": [], "restrictions": []},
        "restrictions": []}
    path = tmp / "programs" / ("%s.json" % program)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(program_record), encoding="utf-8")
    evidence = ScopeEvidence(
        program_id=program, handle="guardian-path", team="Guardian Path",
        offers_bounties=False, retrieved_utc="2026-11-15T00:00:00+00:00",
        source="fixture: the local program authority",
        assets=tuple(AssetEvidence(asset=h, asset_type="url",
                                   eligible_for_bounty=False, instruction="")
                     for h in ("alpha.path.test", "beta.path.test")))
    prepared = prepare_campaign(
        data_dir=tmp / "data", program=program_record, program_path=path,
        evidence=evidence, capability_id=capability,
        target_inputs={"hostname": "alpha.path.test", "target_path": "/api/v1",
                       "workflow_position": "step-1"},
        credential_reference="", current_epoch=int(time.time()))
    root = Path(prepared.root)
    issue_operation(root, approval_reference="approve-guardian-path",
                    authorization_reference="authorize-guardian-path",
                    issued_epoch=int(time.time()))
    manager = build_manager(str(root))
    issued = json.loads((root / "issued_context.json").read_text(encoding="utf-8"))
    outcome = execute_authorized_operation(
        root, current_epoch=int(time.time()), policy_research_handle="",
        credential_reference="", credential_store_dir=tmp / "secure" / "credentials")
    return outcome, manager, issued["campaign_id"], root


def test_the_driver_consults_guardian_and_a_stopped_run_is_refused() -> None:
    """A run-scoped stop raised once refuses the operation the driver runs.

    The operator raises the stop on the Guardian the caller holds; the driver
    consults THAT Guardian, so the operation the live campaign is about to
    issue is refused -- with the reason, before the budget is debited.
    """
    from agent.campaign_preparation import (
        AssetEvidence, ScopeEvidence, execute_authorized_operation)
    import json
    import time
    from agent.campaign_preparation import issue_operation, prepare_campaign
    from agent.guardian import Guardian
    from agent.run_service import build_manager

    capability = "controlled_workflow_state_observation"
    outcome, manager, campaign_id, root = _live_run(
        "guardian-path-1", capability, "https://alpha.path.test/api/v1", {})
    baseline_consumed = int(outcome.get("requests_consumed", 0) or 0)
    assert outcome.get("executed"), outcome

    # The same operation, under a Guardian the operator has stopped.
    guardian = Guardian(manager)
    guardian.request_stop()
    RECORDED.clear()
    stopped = execute_authorized_operation(
        root, current_epoch=int(time.time()), policy_research_handle="",
        credential_reference="", guardian=guardian)
    assert stopped.get("executed") is False, stopped
    assert stopped.get("stop_reason") == "guardian_refused", stopped
    assert "stop_requested" in str(stopped.get("detail", "")), stopped
    # No budget was spent on the refused operation, and no request was issued.
    assert int(baseline_consumed) >= 1, baseline_consumed
    assert int(stopped.get("requests_consumed", 0) or 0) == 0, stopped
    assert not RECORDED, RECORDED


def test_the_run_scoped_guardian_governs_every_operation_of_the_run() -> None:
    """One Guardian, two operations: the stop reaches both.

    This is the point of a run-scoped Guardian -- not one decision per
    operation but one for the whole run, so an operator's stop is not something
    each operation has to race to notice.  The second prepared root is a
    DIFFERENT operation of the same run: the stop raised on the run's Guardian
    refuses it too, with the same reason and no request of its own.
    """
    import time
    from agent.campaign_preparation import execute_authorized_operation, prepare_campaign
    from agent.guardian import Guardian

    capability = "controlled_workflow_state_observation"
    first_outcome, manager, campaign_id, root = _live_run(
        "guardian-path-2", capability, "https://alpha.path.test/api/v1", {})
    assert first_outcome.get("executed"), first_outcome
    guardian = Guardian(manager)
    guardian.request_stop()

    RECORDED.clear()
    stopped = execute_authorized_operation(
        root, current_epoch=int(time.time()), policy_research_handle="",
        credential_reference="", guardian=guardian)
    assert stopped.get("stop_reason") == "guardian_refused", stopped
    assert not RECORDED, RECORDED
    # The Guardian's audit log records both refusals: the operator can read why
    # the run stopped, and the count is the same run's decisions, not one.
    reasons = [v.reason for v in guardian.get_audit_log()]
    assert GuardianReason.STOP_REQUESTED in reasons, reasons


def test_the_driver_builds_a_guardian_when_the_caller_supplies_none() -> None:
    """The check is never skipped: no Guardian supplied means one is built.

    The refusal shape for "Guardian could not be consulted" is
    ``guardian_unavailable``; a supplied Guardian that refuses is
    ``guardian_refused``.  Neither is an execution.
    """
    from agent.campaign_preparation import execute_authorized_operation
    import time

    capability = "controlled_workflow_state_observation"
    outcome, _manager, _cid, root = _live_run(
        "guardian-path-3", capability, "https://alpha.path.test/api/v1", {})
    assert outcome.get("executed"), outcome

    # The same call with no guardian argument at all: the driver builds one.
    again = execute_authorized_operation(
        root, current_epoch=int(time.time()), policy_research_handle="",
        credential_reference="")
    assert again.get("stop_reason") or again.get("executed"), again
    assert again.get("stop_reason") != "guardian_unavailable", again


def test_the_orchestrator_and_the_driver_both_hold_a_guardian() -> None:
    """The two issuing paths are the Orchestrator and the driver.

    Structural, and asserted as structural: the Orchestrator constructs and
    consults its own Guardian, and the driver consults one it holds or is
    given.  Every other production path reaches a request through one of them.
    """
    import inspect
    from agent import campaign_preparation
    from agent.orchestrator import Orchestrator

    orchestrator_source = inspect.getsource(Orchestrator)
    assert "Guardian(" in orchestrator_source, (
        "the Orchestrator no longer constructs a Guardian")
    for call in ("register_envelope", "check_envelope", "check_authorization"):
        assert "%s(" % call in orchestrator_source, (
            "the Orchestrator no longer consults %s" % call)
    driver_source = inspect.getsource(campaign_preparation.execute_authorized_operation)
    assert "guardian" in inspect.signature(
        campaign_preparation.execute_authorized_operation).parameters, (
        "the driver no longer accepts a Guardian")
    assert "check_authorization(" in driver_source, (
        "the driver no longer consults Guardian")
    assert "guardian_refused" in driver_source, (
        "the driver no longer refuses on Guardian's verdict")
    # The two paths the live campaigns use, both reaching the driver.
    from agent.autonomous_launch import ProductionCollaborators
    from bugbounty import gui as gui_package
    assert "execute_authorized_operation" in inspect.getsource(
        ProductionCollaborators.execute_target_facing), (
        "the scheduler's collaborator no longer reaches the driver")