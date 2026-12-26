"""Automatic issuance-on-derivation: the recorded-issuance refresh.

The campaign-time defect this file locks in: an approved operation's
envelope has a ONE-HOUR window, while the campaign's own cadence (rate
windows, model-assisted chain analyses, other assets' work) can outlive
it.  The operation then stalls asking for an issuance it already had,
and a re-preparation drifts onto a fresh root with no envelope at all --
so the loop never ends.  The live Coinbase cycle hit this repeatedly
(the differential pair's envelope was found 343 minutes expired).

The fix (``agent.campaign_preparation.refresh_recorded_issuance`` and the
scheduler's ``ensure_fresh_issuance`` seam) re-issues the envelope from
the operator's RECORDED references -- the same authority they already
granted -- bounded by four guards that keep it honest:

* a LIVE envelope stands untouched (a refresh never replaces authority
  that already covers the operation);
* a live-but-CONSUMED envelope is a budget question the operator answers
  explicitly (never an automatic refresh);
* a recorded issuance that names a DIFFERENT operation is refused, so an
  older reference never covers a different operation;
* the refresh runs the operator's references through the existing
  issuance authority, so the Phase 31 validations and the manager's
  binding guard all run again in full.

Offline throughout: the refresh issues no target request.  Every "issuance"
here is the local authority path over a prepared root in a temp tree.
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Mapping

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.autonomous_launch import (  # noqa: E402
    issuance_references_for, record_issuance_references)
from agent.campaign_preparation import (  # noqa: E402
    issuance_state, prepared_identity, recorded_issuance,
    refresh_recorded_issuance)
from agent.campaign_scheduler import operation_fingerprint  # noqa: E402

# ---------------------------------------------------------------------------
# A prepared-root fixture: the real preparation path over a fake program,
# so the identity guard runs against a real prepared record.
# ---------------------------------------------------------------------------


def _fake_program(handle: str = "example") -> Dict[str, Any]:
    return {
        "program_id": "prog-refresh-fixture",
        "name": "Refresh Fixture",
        "platform": "hackerone",
        "url": "https://hackerone.com/refresh-fixture",
        "last_reviewed": "2026-11-02T00:00:00Z",
        "notes": "an offline fixture",
        "restrictions": ["read only"],
        "status": "active",
        "reward": {"currency": "USD", "min_reward": None,
                   "max_reward": None, "has_bounty": True},
        "scope": {
            "program_id": "prog-refresh-fixture",
            "in_scope": [
                {"value": "example.com", "asset_type": "url",
                 "description": "", "authoritative_value": ""},
            ],
            "out_of_scope": [],
        },
    }


def _prepare_root(tmp: Path, capability_id: str = "duplicate_parameter") -> Path:
    """A real preparation into a fresh root (offline, no network)."""
    from agent.campaign_preparation import prepare_campaign

    program = _fake_program()
    programs = tmp / "programs"
    programs.mkdir(parents=True, exist_ok=True)
    program_path = programs / "prog-refresh-fixture.json"
    program_path.write_text(json.dumps(program), encoding="utf-8")
    evidence = _scope_evidence(tmp)
    prepared = prepare_campaign(
        data_dir=tmp, program=program, program_path=program_path,
        evidence=evidence,
        capability_id="controlled_%s_observation" % capability_id
        if not capability_id.startswith("controlled_") else capability_id,
        target_inputs={"hostname": "example.com", "query_key": "search",
                       "first_value": "files", "second_value": "notes",
                       "target_path": "/"},
        current_epoch=int(time.time()))
    assert not prepared.blocked, [s.reason for s in prepared.stages
                                  if s.status == "blocked"]
    return Path(prepared.root)


def _scope_evidence(tmp: Path) -> Any:
    """The minimum scope evidence the preparation path accepts."""
    from agent.campaign_preparation import ScopeEvidence, AssetEvidence
    return ScopeEvidence(
        program_id="prog-refresh-fixture", handle="example",
        team="Refresh Fixture Program", offers_bounties=True,
        retrieved_utc="2026-11-02T00:00:00+00:00",
        source="fixture",
        assets=(AssetEvidence(asset="example.com", asset_type="url",
                              eligible_for_bounty=True, instruction=""),))


def _issue(root: Path, *, now: int, approval: str, authorization: str,
           expired: bool = False) -> Dict[str, Any]:
    """The operator's own issuance of a prepared root.

    ``expired=True`` issues an envelope whose window has ALREADY passed,
    through the real issuance path, so the envelope file, the
    issued-context record and the campaign session (whose replay token
    hashes its bound envelope) all carry the same expiry.  Editing the
    expiry afterwards -- the previous approach -- either broke the
    session's own integrity check ("replay token does not match its
    material") or handed the rotation guard a half-expired state, and the
    outcome depended on how far the two records had drifted.  That is why
    the fixture was intermittent for roughly a tenth of runs.
    """
    from agent.campaign_preparation import (
        issue_operation, record_execution_approval)
    issued = issue_operation(
        root, approval_reference=approval,
        authorization_reference=authorization,
        issued_epoch=(now - 7200) if expired else now)
    record_execution_approval(root, approval_reference=approval)
    return issued


# ---------------------------------------------------------------------------
# The recorded-issuance read: it invents nothing
# ---------------------------------------------------------------------------


def test_recorded_issuance_reads_the_operators_references() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        now = int(time.time())
        _issue(root, now=now, approval="approve-1",
               authorization="authorize-1")
        recorded = recorded_issuance(root)
        assert recorded["issued"] is True
        assert recorded["approval_reference"] == "approve-1"
        assert recorded["authorization_reference"] == "authorize-1"
        assert recorded["final_approval_reference"] == "approve-1"
        assert recorded["capability_id"]
        assert recorded["scope_fingerprint"]


def test_recorded_issuance_absent_root_reads_empty() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        # Never prepared, never issued.
        assert recorded_issuance(tmp / "nothing-here") == {}
        assert issuance_state(tmp / "nothing-here") == {
            "present": False, "expired": True, "exhausted": True}


def test_issuance_state_reports_the_exact_window_and_budget() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        now = int(time.time())
        _issue(root, now=now, approval="approve-1",
               authorization="authorize-1")
        state = issuance_state(root, current_epoch=now + 10)
        assert state["present"] is True
        assert state["expired"] is False
        assert state["exhausted"] is False
        assert state["expiration_epoch"] == now + 3600
        later = issuance_state(root, current_epoch=now + 3601)
        assert later["expired"] is True


# ---------------------------------------------------------------------------
# The refresh: what it does
# ---------------------------------------------------------------------------


def test_refresh_issues_a_fresh_window_for_an_expired_envelope() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        now = int(time.time())
        _issue(root, now=now, approval="approve-1",
               authorization="authorize-1")
        assert issuance_state(root,
                              current_epoch=now + 3601)["expired"] is True
        outcome = refresh_recorded_issuance(root, current_epoch=now + 3601)
        assert outcome["refreshed"] is True, outcome.get("reason")
        assert outcome["source"] == "root-recorded-issuance"
        assert outcome["previous_expiration_epoch"] == now + 3600
        state = issuance_state(root, current_epoch=now + 3601)
        assert state["expired"] is False
        assert state["expiration_epoch"] == (now + 3601) + 3600
        # The operator's final approval is re-bound to the refreshed envelope.
        from agent.campaign_preparation import execution_approval_valid
        valid, reason = execution_approval_valid(root)
        assert valid is True, reason


def test_refresh_leaves_a_live_envelope_standing() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        now = int(time.time())
        _issue(root, now=now, approval="approve-1",
               authorization="authorize-1")
        outcome = refresh_recorded_issuance(root, current_epoch=now + 10)
        assert outcome["refreshed"] is False
        assert "still live" in outcome["reason"]
        # Not replaced: the issued epoch is unchanged.
        assert issuance_state(root,
                              current_epoch=now + 10)["expired"] is False


def test_refresh_refuses_a_live_but_consumed_envelope() -> None:
    """A budget decision stays the operator's, never an automatic one."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        now = int(time.time())
        _issue(root, now=now, approval="approve-1",
               authorization="authorize-1")
        envelope_path = root / "envelope.json"
        envelope = json.loads(envelope_path.read_text(encoding="utf-8"))
        envelope["requests_consumed"] = envelope["max_total_requests"]
        envelope_path.write_text(json.dumps(envelope), encoding="utf-8")
        state = issuance_state(root, current_epoch=now + 10)
        assert state["expired"] is False
        assert state["exhausted"] is True
        outcome = refresh_recorded_issuance(root, current_epoch=now + 10)
        assert outcome["refreshed"] is False
        assert "still live" in outcome["reason"]


def test_refresh_refuses_without_recorded_references() -> None:
    """A root that was never issued gets no fabricated authority."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        outcome = refresh_recorded_issuance(root)
        assert outcome["refreshed"] is False
        assert "no operator references" in outcome["reason"]


# ---------------------------------------------------------------------------
# The identity guard: an older reference never covers a different operation
# ---------------------------------------------------------------------------


def test_refresh_refuses_a_recorded_issuance_for_a_different_target() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        now = int(time.time())
        _issue(root, now=now, approval="approve-1",
               authorization="authorize-1")
        # The prepared record is rewritten with a DIFFERENT authorized
        # target: the operation is not the one the operator approved.
        prepared_path = root / "prepared_campaign.json"
        prepared = json.loads(prepared_path.read_text(encoding="utf-8"))
        prepared["target_url"] = "https://example.com/other?search=notes"
        prepared_path.write_text(json.dumps(prepared), encoding="utf-8")
        outcome = refresh_recorded_issuance(root, current_epoch=now + 3601)
        assert outcome["refreshed"] is False
        assert "different operation" in outcome["reason"]
        assert "target_url" in outcome["reason"]


def test_refresh_with_supplied_references_checks_their_identity() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        now = int(time.time())
        identity = prepared_identity(root)
        matching = {"approval_reference": "approve-2",
                    "authorization_reference": "authorize-2",
                    "final_approval_reference": "approve-2",
                    "identity": identity}
        mismatched = {"approval_reference": "approve-2",
                      "authorization_reference": "authorize-2",
                      "final_approval_reference": "approve-2",
                      "identity": {**identity, "capability_id":
                                   "controlled_server_side_fetch_observation"}}
        assert refresh_recorded_issuance(
            root, references=matching, current_epoch=now)["refreshed"] is True
        refused = refresh_recorded_issuance(
            root, references=mismatched, current_epoch=now + 3601)
        assert refused["refreshed"] is False
        assert "capability_id" in refused["reason"]


def test_refresh_refuses_incomplete_supplied_references() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        outcome = refresh_recorded_issuance(
            root, references={"approval_reference": "approve-2"},
            current_epoch=int(time.time()))
        assert outcome["refreshed"] is False
        assert "no operator references" in outcome["reason"]


# ---------------------------------------------------------------------------
# The campaign-level record: bound to one exact approved operation
# ---------------------------------------------------------------------------


def test_reference_record_is_fingerprint_bound_and_idempotent() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        entry = record_issuance_references(
            data_dir=tmp, campaign_id="camp-fixture",
            fingerprint="opfp-aaa",
            references={"approval_reference": "approve-1",
                        "authorization_reference": "authorize-1",
                        "final_approval_reference": "approve-1",
                        "root": "/some/root"})
        assert entry["approval_reference"] == "approve-1"
        found = issuance_references_for(data_dir=tmp,
                                        campaign_id="camp-fixture",
                                        fingerprint="opfp-aaa")
        assert found is not None
        assert found["authorization_reference"] == "authorize-1"
        # A different fingerprint reads nothing: the record covers one
        # operation only.
        assert issuance_references_for(data_dir=tmp,
                                       campaign_id="camp-fixture",
                                       fingerprint="opfp-bbb") is None
        # A second issuance for the same operation never overwrites the
        # operator's first record.
        again = record_issuance_references(
            data_dir=tmp, campaign_id="camp-fixture",
            fingerprint="opfp-aaa",
            references={"approval_reference": "approve-2",
                        "authorization_reference": "authorize-2",
                        "final_approval_reference": "approve-2",
                        "root": "/another/root"})
        assert again["approval_reference"] == "approve-1"
        assert issuance_references_for(data_dir=tmp,
                                       campaign_id="camp-fixture",
                                       fingerprint="opfp-aaa")["root"] == \
            "/some/root"


def test_reference_record_rejects_an_empty_campaign_or_fingerprint() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        assert record_issuance_references(
            data_dir=tmp, campaign_id="", fingerprint="opfp-aaa",
            references={"approval_reference": "a",
                        "authorization_reference": "b"}) == {}
        assert issuance_references_for(data_dir=tmp, campaign_id="",
                                       fingerprint="opfp-aaa") is None


# ---------------------------------------------------------------------------
# The scheduler seam: the collaborator's default and its wiring
# ---------------------------------------------------------------------------


def test_base_collaborator_has_no_issuance_support() -> None:
    from agent.campaign_scheduler import SchedulerCollaborators
    collaborators = SchedulerCollaborators()
    outcome = collaborators.ensure_fresh_issuance(
        "example.com", {"capability_id": "controlled_x"}, {})
    assert outcome["refreshed"] is False
    assert "no issuance support" in outcome["reason"]


def test_scheduler_refreshes_before_an_approved_execution() -> None:
    """The resume path issues the envelope BEFORE the transport, and the
    repair bot records the repair it made."""
    from agent.campaign_scheduler import CampaignScheduler, operation_fingerprint
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        now = int(time.time())
        # Expire it: the campaign outlived the window.  The expiry is ISSUED,
        # not patched afterwards, so every durable record carries it.
        _issue(root, now=now, approval="approve-1",
               authorization="authorization-1", expired=True)

        from agent.autonomous_launch import ProductionCollaborators
        program = _fake_program()
        collaborators = ProductionCollaborators(
            data_dir=tmp, program=program, evidence=_scope_evidence(tmp),
            campaign_id="camp-fixture", current_epoch=now)
        action = {"capability_id":
                  "controlled_duplicate_parameter_observation",
                  "resolved_inputs": {"hostname": "example.com",
                                      "query_key": "search",
                                      "first_value": "files",
                                      "second_value": "notes",
                                      "target_path": "/"},
                  "objective": "observe the duplicate parameter",
                  "expected_cost_requests": 1}
        collaborators.roots[(
            "example.com", operation_fingerprint("example.com", action))] = \
            str(root)
        outcome = collaborators.ensure_fresh_issuance(
            "example.com", action, {"campaign_id": "camp-fixture"})
        assert outcome["refreshed"] is True, outcome.get("reason")
        assert issuance_state(root, current_epoch=now)["expired"] is False
        # And the same resolution the execution uses reaches the same root.
        resolved = collaborators._resolve_root(
            "example.com", action, {"campaign_id": "camp-fixture"})
        assert resolved == str(root)


def test_scheduler_resume_refreshes_then_executes() -> None:
    """The full resume path: an approved operation whose envelope expired
    is re-issued from the recorded references BEFORE the execution, the
    repair bot records the repair, and exactly one request then runs."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        now = int(time.time())
        # Expire it: the campaign outlived the window.  The expiry is ISSUED,
        # not patched afterwards, so every durable record (the envelope file,
        # the issued-context record, and the campaign session whose replay
        # token hashes its bound envelope) carries the same expiry.
        _issue(root, now=now, approval="approve-1",
               authorization="authorize-1", expired=True)

        # A scheduler whose collaborators record the refresh and execute.
        from agent.campaign_scheduler import CampaignScheduler, StepResult
        from agent.autonomous_launch import ProductionCollaborators

        calls: List[Dict[str, Any]] = []

        class Recording(ProductionCollaborators):
            def ensure_fresh_issuance(self, asset, action, context):
                outcome = ProductionCollaborators.ensure_fresh_issuance(
                    self, asset, action, context)
                calls.append({"stage": "refresh", **outcome})
                return outcome

            def execute_target_facing(self, asset, action, context):
                calls.append({
                    "stage": "execute",
                    "expired": issuance_state(
                        str(root), current_epoch=self.current_epoch
                        or now)["expired"]})
                return StepResult(
                    kind="observation",
                    statement="the request observed the endpoint on %s"
                              % asset,
                    confidence="observed", request_cost=1,
                    provenance="operator-approved execution")

        collaborators = Recording(
            data_dir=tmp, program=_fake_program(),
            evidence=_scope_evidence(tmp), campaign_id="camp-fixture",
            current_epoch=now)
        collaborators.roots[("example.com",
                             "controlled_duplicate_parameter_observation")] \
            = str(root)
        scheduler = CampaignScheduler(
            campaign_id="camp-fixture", data_dir=tmp,
            collaborators=collaborators, clock=lambda: now)
        state = scheduler.launch(plan=_scheduler_plan(tmp))
        fingerprint = operation_fingerprint(
            "example.com", _differential_action())
        state.approvals += ({"fingerprint": fingerprint, "asset":
                             "example.com",
                             "capability_id": "controlled_duplicate_"
                             "parameter_observation",
                             "status": "approved",
                             "operation": {"root": str(root),
                                           "asset": "example.com",
                                           "capability_id":
                                               "controlled_duplicate_"
                                               "parameter_observation"}},)
        state.parked += ({"opid": "opid-refresh-1", "asset": "example.com",
                          "capability_id": "controlled_duplicate_"
                          "parameter_observation",
                          "waiting_on": fingerprint, "kind": "approval"},)
        state.status = "running"
        scheduler._persist(state)
        scheduler.run()
        refresh_calls = [c for c in calls if c["stage"] == "refresh"]
        execute_calls = [c for c in calls if c["stage"] == "execute"]
        assert refresh_calls, "the resume path never attempted the refresh"
        assert refresh_calls[0]["refreshed"] is True
        # The envelope was live when the request ran: not a stale one.
        assert execute_calls, "the approved operation never executed"
        assert execute_calls[0]["expired"] is False
        # The repair bot recorded the repair it made.
        durable = scheduler.load_state()
        assert any(e.get("event") == "issuance_refreshed"
                   for e in durable.events), \
            "the refresh is not recorded as a repair event"
        journal_text = "".join(
            p.read_text(encoding="utf-8") for p in
            (Path(tmp) / "orchestration").rglob("*.jsonl")) if (
                Path(tmp) / "orchestration").is_dir() else ""
        if journal_text:
            assert "authorization_invalid_or_stale" in journal_text


def _differential_action() -> Dict[str, Any]:
    """The exact first-pass operation whose envelope this test expires."""
    return {"capability_id": "controlled_duplicate_parameter_observation",
            "resolved_inputs": {"hostname": "example.com",
                                "query_key": "search",
                                "first_value": "files",
                                "second_value": "notes",
                                "target_path": "/"},
            "objective": "observe the duplicate parameter",
            "expected_cost_requests": 1,
            "requires_request": True,
            "pinnable": True}


def _scheduler_plan(tmp: Path) -> Dict[str, Any]:
    """The minimum durable plan a scheduler run needs."""
    return {"assets": [{"asset": "example.com", "actions": [
        _differential_action()]}],
            "budget": {"campaign_request_limit": 4,
                       "campaign_requests_spent": 0,
                       "per_asset_requests": 4},
            "mode": "coverage", "program_id": "prog-refresh-fixture",
            "program_name": "Refresh Fixture",
            "scope_fingerprint": "fixture-scope",
            "schema_version": "bbh-campaign-plan-v1"}


def _scheduler_plan(tmp: Path) -> Dict[str, Any]:
    """The minimum durable plan a scheduler pass over this asset needs."""
    return {"assets": [{"asset": "example.com", "actions": [
        _differential_action()]}],
            "budget": {"campaign_request_limit": 4,
                       "campaign_requests_spent": 0,
                       "per_asset_requests": 4},
            "mode": "coverage", "program_id": "prog-refresh-fixture",
            "program_name": "Refresh Fixture",
            "scope_fingerprint": "fixture-scope",
            "schema_version": "bbh-campaign-plan-v1"}
