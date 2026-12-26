"""Real independent reproduction through the production execution path.

No simulator and no external network.  Original observations and every second
pass use real HTTPS requests to a caller-owned loopback application.  The second
pass has fresh roots, distinct synthetic approval/authorization/final-approval
references and final approval, then flows through the existing frozen runner.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.campaign_preparation import (  # noqa: E402
    AssetEvidence, ScopeEvidence, execute_authorized_operation,
    issue_operation, prepare_campaign, record_execution_approval)
from agent.candidate_finding import derive_candidate_finding  # noqa: E402
from agent.campaign_scheduler import (  # noqa: E402
    AssetCoverage, CampaignScheduler, Observation, SchedulerState)
from agent.independent_reproduction import (  # noqa: E402
    BLOCKED, INCONCLUSIVE, REFUTED, SUPPORTED, _blocked,
    execute_and_persist_candidate_reproduction,
    verification_request_for_candidate)
from agent.autonomous_launch import campaign_state  # noqa: E402
from agent.operator_console import build_console  # noqa: E402
from bugbounty.gui import api as gui_api  # noqa: E402
from bugbounty.gui.runtime import build_backends  # noqa: E402
from bugbounty.run_supervisor.daemon import RunSupervisor  # noqa: E402
from tests.fixtures.local_loopback_fixture import (  # noqa: E402
    DESTINATIONS, LOCAL_HOST, LocalLoopbackFixture, guarded_connect,
    only_loopback_was_addressed, write_local_certificate)

PROGRAM_ID = "127001"
CAMPAIGN_ID = "camp-original-reproduction"
CAPABILITY = "controlled_principal_differential_observation"
PRINCIPAL_A = "principal-alpha"
PRINCIPAL_B = "principal-beta"
CREDENTIAL_A = "credential-ref-fixture-alpha"
CREDENTIAL_B = "credential-ref-fixture-beta"
SYNTHETIC_PASSWORD = "synthetic-fixture-password-not-a-secret"
TARGET = "https://127.0.0.1/"
ACCOUNTS = {
    PRINCIPAL_A: {"account": "acct-1001", "owner": PRINCIPAL_A,
                  "balance": 120.00},
    PRINCIPAL_B: {"account": "acct-4417", "owner": "principal-gamma",
                  "balance": 9912.55},
}
SECOND_REFS = {
    "approval_reference": "approve-independent-second-pass",
    "authorization_reference": "authorize-independent-second-pass",
    "final_approval_reference": "final-independent-second-pass",
}


def _tls(tmp_path: Path, monkeypatch) -> Tuple[Path, Path]:
    DESTINATIONS.clear()
    cert, key = write_local_certificate(tmp_path / "tls")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(cert))
    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    return cert, key


@pytest.fixture
def fixture_app(tmp_path: Path, monkeypatch):
    cert, key = _tls(tmp_path, monkeypatch)
    with LocalLoopbackFixture(cert, key, ACCOUNTS) as app:
        yield app


def _program() -> Dict[str, Any]:
    return {
        "program_id": PROGRAM_ID, "name": "Local Reproduction Fixture",
        "platform": "other", "url": "https://hackerone.com/local-reproduction",
        "status": "active",
        "last_reviewed": "2026-11-20T00:00:00Z",
        "reward": {"currency": "USD", "has_bounty": True},
        "restrictions": ["read only"],
        "scope": {"program_id": PROGRAM_ID, "semantics_version": 2,
                  "in_scope": [{"value": LOCAL_HOST, "asset_type": "url",
                                "description": "", "authoritative_value": ""}],
                  "out_of_scope": []},
    }


def _evidence() -> ScopeEvidence:
    return ScopeEvidence(
        program_id=PROGRAM_ID, handle="local-reproduction", team="Local",
        offers_bounties=True, retrieved_utc="2026-11-20T00:00:00+00:00",
        source="fixture: the local program authority",
        assets=(AssetEvidence(asset=LOCAL_HOST, asset_type="url",
                              eligible_for_bounty=True, instruction=""),))


def _write_credentials(store_dir: Path, *, include_missing: bool = False) -> None:
    store_dir.mkdir(parents=True, exist_ok=True)
    principals = [(CREDENTIAL_A, PRINCIPAL_A), (CREDENTIAL_B, PRINCIPAL_B)]
    if include_missing:
        principals.append(("credential-ref-fixture-missing", "missing-principal"))
    for reference, username in principals:
        (store_dir / ("%s.json" % reference)).write_text(json.dumps({
            "credential_ref": reference, "program_id": PROGRAM_ID,
            "material": {"username": username,
                         "password": SYNTHETIC_PASSWORD},
            "note": "synthetic fixture credential, not a real secret",
        }), encoding="utf-8")


def _write_tree(data_dir: Path) -> None:
    program_dir = data_dir / "programs"
    program_dir.mkdir(parents=True, exist_ok=True)
    (program_dir / ("%s.json" % PROGRAM_ID)).write_text(
        json.dumps(_program()), encoding="utf-8")
    evidence_dir = data_dir / "studio" / "scope_evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    (evidence_dir / "local-reproduction.json").write_text(
        json.dumps(_evidence().to_dict()), encoding="utf-8")


def _response_for(outcome: Mapping[str, Any]) -> Dict[str, Any]:
    response = outcome.get("response_observation") or {}
    if not response:
        response = (outcome.get("discovered_parameters") or {}).get(
            "response_observation") or {}
    assert response, "the real execution retained no response observation"
    return dict(response)


def _original_candidate(
        data_dir: Path, *, require_differential: bool = True,
        guardian_verdict_observer: Any = None
        ) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """Two real original requests → a candidate only when one is justified."""
    _write_tree(data_dir)
    store = data_dir.parent / "secure" / "credentials"
    _write_credentials(store)
    observations: List[Dict[str, Any]] = []
    auth_ids: List[str] = []
    original_refs = {
        "approval_reference": [],
        "authorization_reference": [],
        "final_approval_reference": [],
    }
    for ordinal, reference in enumerate((CREDENTIAL_A, CREDENTIAL_B), start=1):
        prepared = prepare_campaign(
            data_dir=data_dir, program=_program(),
            program_path=data_dir / "programs" / ("%s.json" % PROGRAM_ID),
            evidence=_evidence(), capability_id=CAPABILITY,
            target_inputs={"hostname": LOCAL_HOST, "target_path": "/",
                           "second_principal_reference": CREDENTIAL_B},
            current_epoch=int(time.time()), credential_reference=reference)
        assert not prepared.blocked
        root = Path(prepared.root)
        approval = "approve-local-%d" % ordinal
        authorization = "authorize-local-%d" % ordinal
        final = "final-local-%d" % ordinal
        issued = issue_operation(
            root, approval_reference=approval,
            authorization_reference=authorization,
            credential_reference=reference)
        record_execution_approval(root, approval_reference=final)
        outcome = execute_authorized_operation(
            root, current_epoch=int(time.time()),
            credential_reference=reference, credential_store_dir=store,
            guardian_verdict_observer=guardian_verdict_observer)
        assert outcome.get("executed"), outcome
        response = _response_for(outcome)
        auth_id = str(issued["auth_id"])
        auth_ids.append(auth_id)
        original_refs["approval_reference"].append(approval)
        original_refs["authorization_reference"].append(authorization)
        original_refs["final_approval_reference"].append(final)
        observations.append({
            "observation_id": "obs-original-%d" % ordinal,
            "asset": LOCAL_HOST, "capability_id": CAPABILITY,
            "kind": "observation", "request_cost": 1,
            "authorization_id": auth_id,
            "response_status": str(response["status_code"]),
            "body_digest": response["body_digest"],
            "normalized_body_digest": response.get(
                "normalized_body_digest", response["body_digest"]),
            "body_length": response["body_length"],
            "target_url": prepared.target_url,
            "target_inputs": {"hostname": LOCAL_HOST, "target_path": "/",
                              "second_principal_reference": CREDENTIAL_B},
            "method": "GET", "credential_reference": reference,
            "application_provenance": {
                "source_evidence": "fixture-principal-%d" % ordinal,
                "extraction_method": "authorized_operation",
                "confidence": 1.0,
                "eligibility_reason": "the fixture evidence named this "
                                      "principal endpoint and input",
            },
        })
    chain = {
        "chain_id": "chain-original-differential", "status": "demonstrated",
        "title": "principal differential", "impact": "authorization_context",
        "transitions": [{
            "source": observations[0]["observation_id"],
            "target": observations[1]["observation_id"],
            "edge_type": "principal_differential",
            "evidence_refs": [o["observation_id"] for o in observations],
            "demonstrated": True,
        }],
    }
    candidate = derive_candidate_finding(
        chain=chain, observations=observations,
        authorizations=[{"auth_id": auth_id} for auth_id in auth_ids],
        campaign_id=CAMPAIGN_ID, program_id=PROGRAM_ID)
    if require_differential:
        assert candidate is not None
        assert candidate["comparison"]["type"] == "principal_differential_v1"
    return candidate, original_refs


def _request(candidate: Dict[str, Any], refs: Dict[str, Any]) -> Dict[str, Any]:
    request = verification_request_for_candidate(
        campaign_id=CAMPAIGN_ID, candidate=candidate,
        original_references=refs)
    # Direct second-pass fixtures execute immediately, so the request carries
    # the same approved second context the GUI would record before supervisor
    # execution.  Recovery/admissibility must see that exact context too.
    request.update(SECOND_REFS)
    return request


def _scheduler(data_dir: Path, candidate: Dict[str, Any],
               request: Dict[str, Any]) -> Tuple[CampaignScheduler, SchedulerState]:
    approvals = []
    for issued_path in sorted((data_dir / "campaign_studio").glob(
            "*/issued_context.json")):
        approvals.append({
            "fingerprint": issued_path.parent.name,
            "asset": LOCAL_HOST, "capability_id": CAPABILITY,
            "status": "approved",
            "operation": {"root": str(issued_path.parent)}})
    state = SchedulerState(
        campaign_id=CAMPAIGN_ID, program_id=PROGRAM_ID, mode="coverage",
        coverage=(AssetCoverage(asset=LOCAL_HOST),),
        candidate_findings=(candidate,), verification_requests=(request,),
        approvals=tuple(approvals),
        plan={"mode": "coverage", "budget": {}})
    scheduler = CampaignScheduler(campaign_id=CAMPAIGN_ID, data_dir=data_dir)
    scheduler.credential_store_dir = data_dir.parent / "secure" / "credentials"
    return scheduler, state


def _execute_second(data_dir: Path, request: Dict[str, Any], **overrides):
    refs = dict(SECOND_REFS, **overrides)
    return execute_and_persist_candidate_reproduction(
        request=request, data_dir=data_dir, program=_program(),
        scope_evidence=_evidence(), current_epoch=int(time.time()),
        credential_store_dir=data_dir.parent / "secure" / "credentials",
        **refs)


def test_new_candidate_receives_verification_request_after_derivation(
        tmp_path: Path) -> None:
    """A final analysis pass cannot leave a new candidate without a Start."""
    from tests.test_engineering_audit_repairs_2026_11_19 import (
        _differential_state, chain_tree as make_chain_tree)

    tree = make_chain_tree.__wrapped__(tmp_path)
    state = _differential_state(tree)
    state.verification_requests = ()
    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=tree)
    state.chains = scheduler._analyze_chains(state)
    assert state.candidate_findings
    assert state.verification_requests
    assert {r["finding_id"] for r in state.verification_requests} == {
        f["finding_id"] for f in state.candidate_findings}


def test_supported_reproduction_is_real_durable_and_exportable(
        fixture_app, tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    request = _request(candidate, original_refs)
    scheduler, state = _scheduler(data_dir, candidate, request)
    api = gui_api.GuiApi(build_backends(data_dir=str(data_dir)))
    # Awaiting approval prevents unrelated campaign resumption: this test
    # must prove the verification-specific supervisor task, not scheduler.run.
    state.status = "awaiting_approval"
    scheduler._persist(state)  # the GUI loads the same durable campaign

    # GUI approval records intent only: the request count does not change.
    before = len(fixture_app.requests)
    approved = api._launch_start_verification({
        "campaign_id": CAMPAIGN_ID,
        "finding_id": candidate["finding_id"],
        "issuance_approval_reference":
            SECOND_REFS["approval_reference"],
        "authorization_reference":
            SECOND_REFS["authorization_reference"],
        "approval_reference": SECOND_REFS["final_approval_reference"]})
    assert approved["verification_request"]["status"] == "approved"
    assert len(fixture_app.requests) == before

    # The real production supervisor claims the queued verification task and
    # advances it under the campaign lease on its next pass.
    RunSupervisor(str(data_dir), credential_store_dir=(
        data_dir.parent / "secure" / "credentials")).run_once()
    state = scheduler.load_state()
    advance_dir = data_dir / "orchestration" / "verification_requests"
    request_id = approved["verification_request"]["verification_request_id"]
    assert not (advance_dir / ("%s.json" % request_id)).is_file()
    assert (advance_dir / "taken" / ("%s.json" % request_id)).is_file()
    assert len(fixture_app.requests) == before + 2
    outcome = state.verification_outcomes[-1]
    assert outcome["status"] == SUPPORTED
    assert outcome["requests_executed"] == 2
    assert outcome["independent_execution"] is True
    assert not (set(outcome["reproduction_authorization_ids"]) &
                set(outcome["original_authorization_ids"]))
    assert len({step["root"] for step in outcome["steps"]}) == 2
    assert all(step["response"]["observation_digest"]
               for step in outcome["steps"])

    finding = state.candidate_findings[0]
    assert finding["status"] == "confirmed"
    assert finding["independently_validated"] is True
    assert finding["verified_by"]
    confirmed = [o for o in state.observations if o.kind == "confirmed_finding"]
    assert len(confirmed) == 1
    assert state.coverage[0].state == "confirmed_finding"
    assert confirmed[0].request_cost == 0  # second pass has its own ledgers

    # Merge/reload is idempotent; no duplicate outcome or confirmation.
    scheduler._merge_verification_outcome(state, outcome)
    assert len(state.verification_outcomes) == 1
    reloaded = scheduler.load_state()
    assert reloaded is not None
    assert len(reloaded.verification_outcomes) == 1
    assert len([o for o in reloaded.observations
                if o.kind == "confirmed_finding"]) == 1

    # The same read model drives live state, export and console aggregation.
    live = campaign_state(data_dir, CAMPAIGN_ID)
    assert live["totals"]["candidate_findings"] == 1
    assert live["totals"]["verification_outcomes"] == 1
    assert live["verification_outcomes"][0]["status"] == SUPPORTED
    bundle = api.launch_candidate({
        "id": CAMPAIGN_ID, "finding_id": candidate["finding_id"]})
    assert bundle["candidate"]["status"] == "confirmed"
    assert bundle["verification_outcomes"][0]["status"] == SUPPORTED
    console = build_console(
        data_dir=data_dir, run_store=None, input_store=None, journal=None,
        supervisor_reader=lambda _path: {"ui_status": "offline"})
    launched = console["launched_campaigns"][0]
    assert launched["candidate_findings"] == 1
    assert launched["supported"] == 1

    # Synthetic password material never reaches any durable/public record.
    public = json.dumps([state.to_dict(), bundle, outcome], sort_keys=True)
    assert SYNTHETIC_PASSWORD not in public
    assert only_loopback_was_addressed(), DESTINATIONS


def test_actual_guardian_allow_and_refusal_reach_the_real_journal(
        fixture_app, tmp_path: Path) -> None:
    from agent.guardian import Guardian
    from agent.orchestration_events import OrchestrationJournal, journal_dir_for
    from agent.run_service import build_manager
    from agent.scheduler_bots import SchedulerBots

    data_dir = tmp_path / "data"
    bots = SchedulerBots(data_dir, CAMPAIGN_ID)

    def observe(verdict):
        bots.guardian_verdict(
            verdict, asset=LOCAL_HOST, capability_id=CAPABILITY,
            fingerprint="guardian-observer-fixture")

    candidate, _ = _original_candidate(
        data_dir, guardian_verdict_observer=observe)
    assert candidate is not None
    journal = OrchestrationJournal(journal_dir_for(data_dir))
    allowed = [e for e in journal.read_all(CAMPAIGN_ID)
               if e.bot == "guardian" and e.result.get("verdict") == "allow"]
    assert len(allowed) == 2, [e.to_dict() for e in journal.read_all(CAMPAIGN_ID)]

    issued_path = sorted((data_dir / "campaign_studio").glob(
        "*/issued_context.json"))[0]
    root = issued_path.parent
    guardian = Guardian(build_manager(str(root)))
    guardian.request_stop()
    before = len(fixture_app.requests)
    stopped = execute_authorized_operation(
        root, current_epoch=int(time.time()), guardian=guardian,
        guardian_verdict_observer=observe)
    assert stopped["stop_reason"] == "guardian_refused"
    assert stopped["requests_made"] == 0
    assert len(fixture_app.requests) == before
    refused = [e for e in journal.read_all(CAMPAIGN_ID)
               if e.bot == "guardian" and e.result.get("reason") ==
               "stop_requested"]
    assert len(refused) == 1, [e.to_dict() for e in journal.read_all(CAMPAIGN_ID)]
    assert refused[0].activity.endswith("REFUSED")


def test_original_authorization_reference_is_not_independent(
        fixture_app, tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    request = _request(candidate, original_refs)
    before = len(fixture_app.requests)
    outcome = _execute_second(
        data_dir, request, authorization_reference="authorize-local-1")
    assert outcome["status"] == BLOCKED
    assert outcome["requests_executed"] == 0
    assert len(fixture_app.requests) == before


def test_missing_final_approval_blocks_before_any_request(
        fixture_app, tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    request = _request(candidate, original_refs)
    before = len(fixture_app.requests)
    outcome = _execute_second(data_dir, request, final_approval_reference="")
    assert outcome["status"] == BLOCKED
    assert outcome["requests_executed"] == 0
    assert len(fixture_app.requests) == before


def test_no_comparator_blocks_instead_of_guessing(
        fixture_app, tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    candidate["comparison"] = {"type": "", "reason": "no comparator"}
    request = _request(candidate, original_refs)
    before = len(fixture_app.requests)
    outcome = _execute_second(data_dir, request)
    assert outcome["status"] == BLOCKED
    assert outcome["requests_executed"] == 0
    assert len(fixture_app.requests) == before


def test_identical_original_pair_creates_no_candidate_or_verification_intent(
        tmp_path: Path, monkeypatch) -> None:
    """Two real 200/equal-length/equal-normalized responses stay a relation."""
    cert, key = _tls(tmp_path, monkeypatch)
    identical_accounts = {
        PRINCIPAL_A: {"account": "shared", "owner": "shared-owner"},
        PRINCIPAL_B: {"account": "shared", "owner": "shared-owner"},
    }
    with LocalLoopbackFixture(cert, key, identical_accounts) as app:
        data_dir = tmp_path / "data"
        candidate, _ = _original_candidate(
            data_dir, require_differential=False)
        assert candidate is None
        assert len(app.requests) == 2
        approvals = []
        for issued_path in sorted((data_dir / "campaign_studio").glob(
                "*/issued_context.json")):
            approvals.append({
                "fingerprint": issued_path.parent.name,
                "asset": LOCAL_HOST, "capability_id": CAPABILITY,
                "status": "approved",
                "operation": {"root": str(issued_path.parent)}})
        scheduler = CampaignScheduler(campaign_id=CAMPAIGN_ID, data_dir=data_dir)
        state = SchedulerState(
            campaign_id=CAMPAIGN_ID, program_id=PROGRAM_ID, mode="coverage",
            candidate_findings=(), verification_requests=(),
            approvals=tuple(approvals), plan={"mode": "coverage", "budget": {}})
        scheduler._ensure_verification_requests(state)
        assert state.verification_requests == ()


def test_comparatorless_legacy_candidate_cannot_create_or_start_intent(
        fixture_app, tmp_path: Path) -> None:
    """Persisted pre-repair candidates fail closed before operator approval."""
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    candidate["comparison"] = {"type": "", "reason": "no comparator"}
    legacy_request = _request(candidate, original_refs)
    scheduler, state = _scheduler(data_dir, candidate, legacy_request)
    state.verification_requests = ()
    scheduler._ensure_verification_requests(state)
    assert state.verification_requests == ()
    state.verification_requests = (legacy_request,)
    before = len(fixture_app.requests)
    with pytest.raises(ValueError, match="no deterministic comparator"):
        scheduler.start_verification(
            state, candidate["finding_id"], **SECOND_REFS)
    assert len(fixture_app.requests) == before


def test_start_validates_request_snapshot_not_current_candidate(
        fixture_app, tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    request = _request(candidate, original_refs)
    request["candidate"]["comparison"] = {
        "type": "", "reason": "stale comparatorless snapshot"}
    scheduler, state = _scheduler(data_dir, candidate, request)
    before = len(fixture_app.requests)
    with pytest.raises(ValueError, match="request snapshot has no deterministic"):
        scheduler.start_verification(
            state, candidate["finding_id"], **SECOND_REFS)
    assert state.verification_requests[0]["status"] == "pending_operator"
    assert len(fixture_app.requests) == before

    candidate["comparison"]["type"] = "unsupported_future_comparator"
    state.verification_requests = ()
    scheduler._ensure_verification_requests(state)
    assert state.verification_requests == ()


def test_denied_reproduction_is_inconclusive_not_refuted(
        tmp_path: Path, monkeypatch) -> None:
    cert, key = _tls(tmp_path, monkeypatch)
    with LocalLoopbackFixture(cert, key, ACCOUNTS) as app:
        data_dir = tmp_path / "data"
        candidate, original_refs = _original_candidate(data_dir)
        _write_credentials(data_dir.parent / "secure" / "credentials",
                           include_missing=True)
        # One reproduction side is authenticated but has no account record,
        # yielding a real 401.  Denial is not a vulnerability conclusion.
        groups = candidate["reproduction"]["steps"]
        groups[0]["requests"][1]["credential_reference"] = (
            "credential-ref-fixture-missing")
        from agent.independent_reproduction import recipe_digest
        request = _request(candidate, original_refs)
        request["recipe_digest"] = recipe_digest(candidate)
        before = len(app.requests)
        outcome = _execute_second(data_dir, request)
        assert outcome["status"] == INCONCLUSIVE
        assert outcome["requests_executed"] == 2
        assert len(app.requests) == before + 2


def test_identical_normalized_reproduction_refutes_the_differential(
        tmp_path: Path, monkeypatch) -> None:
    cert, key = _tls(tmp_path, monkeypatch)
    with LocalLoopbackFixture(cert, key, ACCOUNTS) as app:
        data_dir = tmp_path / "data"
        candidate, original_refs = _original_candidate(data_dir)
        original_count = len(app.requests)
    # A second application answers both principals with the SAME normalized
    # record.  The original differential is genuinely falsified, not blocked.
    identical_accounts = {
        PRINCIPAL_A: {"account": "shared", "owner": "shared-owner"},
        PRINCIPAL_B: {"account": "shared", "owner": "shared-owner"},
    }
    with LocalLoopbackFixture(cert, key, identical_accounts) as app:
        request = _request(candidate, original_refs)
        outcome = _execute_second(data_dir, request)
        assert outcome["status"] == REFUTED
        assert outcome["requests_executed"] == 2
        assert len(app.requests) == 2
        scheduler, state = _scheduler(data_dir, candidate, request)
        scheduler._merge_verification_outcome(state, outcome)
        assert state.candidate_findings[0]["status"] == "refuted"
        assert not [o for o in state.observations
                    if o.kind == "confirmed_finding"]
    assert original_count == 2


def test_interrupted_attempt_merges_without_repeating_requests(
        fixture_app, tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    request = _request(candidate, original_refs)
    outcome = _execute_second(data_dir, request)
    assert outcome["status"] == SUPPORTED
    scheduler, state = _scheduler(data_dir, candidate, request)
    request["status"] = "running"
    state.verification_requests = (request,)
    before = len(fixture_app.requests)
    scheduler._advance_verification(state)
    assert len(fixture_app.requests) == before
    assert len(state.verification_outcomes) == 1
    assert len([o for o in state.observations
                if o.kind == "confirmed_finding"]) == 1


def test_later_blocked_outcome_does_not_downgrade_confirmation(
        fixture_app, tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    request = _request(candidate, original_refs)
    outcome = _execute_second(data_dir, request)
    scheduler, state = _scheduler(data_dir, candidate, request)
    scheduler._merge_verification_outcome(state, outcome)
    later = _blocked(request, "a later independent attempt was blocked",
                     current_epoch=int(time.time()) + 100)
    scheduler._merge_verification_outcome(state, later)
    finding = state.candidate_findings[0]
    assert finding["status"] == "confirmed"
    assert finding["verification_review_required"] is True

    unrelated = Observation(
        observation_id="obs-unrelated", asset=LOCAL_HOST,
        capability_id=CAPABILITY, kind="observation",
        statement="an unrelated later observation",
        provenance="authorized execution", confidence="observed",
        request_cost=0, detail={})
    scheduler._absorb(state, LOCAL_HOST,
                      {"capability_id": CAPABILITY}, state.coverage[0],
                      unrelated)
    assert state.coverage[0].state == "confirmed_finding"
    assert state.coverage[0].last_outcome == "confirmed_finding"


def test_launch_readiness_uses_cached_scope_without_network(
        fixture_app, tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    _write_tree(data_dir)
    api = gui_api.GuiApi(build_backends(data_dir=str(data_dir)))
    ready = api.launch_readiness({"id": PROGRAM_ID, "mode": "coverage"})
    assert ready["scope_evidence"]["source"].startswith("fixture:")
    assert ready["verification_ready"] is False
    assert ready["network_requests_made_by_this_view"] == 0
    assert "distinct operator-approved" in ready["verification_requirement"]
    (data_dir / "studio" / "scope_evidence" /
     "local-reproduction.json").unlink()
    missing = api.launch_readiness({"id": PROGRAM_ID, "mode": "coverage"})
    assert missing["launch_ready"] is False
    assert missing["blockers"]


def test_cross_role_pairwise_and_incomplete_reference_provenance_blocks(
        fixture_app, tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    before = len(fixture_app.requests)

    # authorize-local-1 was used for original AUTHORIZATION, now presented as
    # APPROVAL.  Role rotation is not a new independent context.
    outcome = _execute_second(
        data_dir, _request(candidate, original_refs),
        approval_reference="authorize-local-1")
    assert outcome["status"] == BLOCKED
    outcome = _execute_second(
        data_dir, _request(candidate, original_refs),
        final_approval_reference=SECOND_REFS["approval_reference"])
    assert outcome["status"] == BLOCKED

    incomplete = dict(original_refs)
    incomplete.pop("final_approval_reference")
    outcome = _execute_second(
        data_dir, _request(candidate, incomplete))
    assert outcome["status"] == BLOCKED
    assert len(fixture_app.requests) == before


def test_legacy_missing_normalization_blocks_before_execution(
        fixture_app, tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    candidate["evidence"][0]["normalized_body_digest"] = ""
    before = len(fixture_app.requests)
    outcome = _execute_second(
        data_dir, _request(candidate, original_refs))
    assert outcome["status"] == BLOCKED
    assert outcome["requests_executed"] == 0
    assert len(fixture_app.requests) == before


def test_single_quoted_and_unquoted_nonces_normalize_to_one_digest(
        tmp_path: Path) -> None:
    from agent.response_observation import capture_response_observation

    def _capture(body: str):
        lines = [
            "GET / -> 200 OK", "Content-Type: text/html",
            "Body preview (60 chars): %s" % body,
        ]
        return capture_response_observation(
            tmp_path, asset=LOCAL_HOST, capability_id=CAPABILITY,
            target_url=TARGET, request_id="req-nonce",
            mission_id="msn-nonce", authorization_id="lauth-nonce",
            program_id=PROGRAM_ID, evidence_lines=lines)

    single = _capture("<script nonce='abc123'>x</script>")
    unquoted = _capture("<script nonce=xyz789>x</script>")
    assert single is not None and unquoted is not None
    assert single["body_digest"] != unquoted["body_digest"]
    assert single["normalized_body_digest"] == \
        unquoted["normalized_body_digest"]
    assert single["normalized_body_digest"]


def test_blocked_attempt_can_be_retried_with_new_approved_context(
        fixture_app, tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    request = _request(candidate, original_refs)
    scheduler, state = _scheduler(data_dir, candidate, request)
    blocked = _execute_second(
        data_dir, request, final_approval_reference="")
    assert blocked["status"] == BLOCKED
    scheduler._merge_verification_outcome(state, blocked)
    assert state.verification_requests[0]["status"] == "finished"

    api = gui_api.GuiApi(build_backends(data_dir=str(data_dir)))
    retry_refs = {
        "issuance_approval_reference": "approve-retry-second-pass",
        "authorization_reference": "authorize-retry-second-pass",
        "approval_reference": "final-retry-second-pass",
    }
    approved = api._launch_start_verification({
        "campaign_id": CAMPAIGN_ID,
        "finding_id": candidate["finding_id"], **retry_refs})
    request2 = approved["verification_request"]
    assert request2["attempt"] == 2
    assert request2["verification_request_id"] != \
        request["verification_request_id"]
    before = len(fixture_app.requests)
    RunSupervisor(str(data_dir), credential_store_dir=(
        data_dir.parent / "secure" / "credentials")).run_once()
    state = scheduler.load_state()
    assert len(state.verification_outcomes) == 2
    assert state.verification_outcomes[-1]["status"] == SUPPORTED
    assert state.candidate_findings[0]["status"] == "confirmed"
    assert len(fixture_app.requests) == before + 2


def test_supported_after_refuted_requires_review_without_confirmation(
        tmp_path: Path, monkeypatch) -> None:
    cert, key = _tls(tmp_path, monkeypatch)
    with LocalLoopbackFixture(cert, key, ACCOUNTS) as app:
        data_dir = tmp_path / "data"
        candidate, original_refs = _original_candidate(data_dir)
    with LocalLoopbackFixture(
            cert, key,
            {PRINCIPAL_A: {"same": "record"},
             PRINCIPAL_B: {"same": "record"}}) as app:
        request = _request(candidate, original_refs)
        refuted = _execute_second(data_dir, request)
        assert refuted["status"] == REFUTED
    with LocalLoopbackFixture(cert, key, ACCOUNTS) as app:
        scheduler, state = _scheduler(data_dir, candidate, request)
        scheduler._merge_verification_outcome(state, refuted)
        api = gui_api.GuiApi(build_backends(data_dir=str(data_dir)))
        approved = api._launch_start_verification({
            "campaign_id": CAMPAIGN_ID,
            "finding_id": candidate["finding_id"],
            "issuance_approval_reference": "approve-supported-retry",
            "authorization_reference": "authorize-supported-retry",
            "approval_reference": "final-supported-retry"})
        assert approved["verification_request"]["attempt"] == 2
        RunSupervisor(str(data_dir), credential_store_dir=(
            data_dir.parent / "secure" / "credentials")).run_once()
        state = scheduler.load_state()
        finding = state.candidate_findings[0]
        assert finding["status"] == "refuted"
        assert finding["verification_review_required"] is True
        assert not [o for o in state.observations
                    if o.kind == "confirmed_finding"]
        assert state.coverage[0].state != "confirmed_finding"


def test_fabricated_or_shared_authority_outcomes_are_rejected(
        fixture_app, tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    request = _request(candidate, original_refs)
    outcome = _execute_second(data_dir, request)
    assert outcome["status"] == SUPPORTED
    scheduler, state = _scheduler(data_dir, candidate, request)

    wrong_verdict = json.loads(json.dumps(outcome))
    wrong_verdict["status"] = REFUTED
    with pytest.raises(ValueError, match="lacks real"):
        scheduler._merge_verification_outcome(state, wrong_verdict)

    shared = json.loads(json.dumps(outcome))
    shared["steps"][1]["auth_id"] = shared["steps"][0]["auth_id"]
    shared["reproduction_authorization_ids"] = [
        shared["steps"][0]["auth_id"]]
    with pytest.raises(ValueError, match="lacks real"):
        scheduler._merge_verification_outcome(state, shared)

    tampered = json.loads(json.dumps(outcome))
    tampered["steps"][0]["response"]["body_digest"] = "f" * 64
    with pytest.raises(ValueError, match="lacks real"):
        scheduler._merge_verification_outcome(state, tampered)
    assert not state.verification_outcomes
    assert not [o for o in state.observations
                if o.kind == "confirmed_finding"]


def test_export_redacts_url_query_and_nested_secret_values(
        fixture_app, tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    request = _request(candidate, original_refs)
    scheduler, state = _scheduler(data_dir, candidate, request)
    outcome = _execute_second(data_dir, request)
    scheduler._merge_verification_outcome(state, outcome)

    canary = "sk-live-0123456789abcdef"
    secret = "supersecretvalue"
    signed = "https://one.example.com/account?access_token=%s&safe=1" % secret
    candidate["evidence"][0]["target_url"] = signed
    candidate["reproduction"]["steps"][0]["requests"][0]["target_url"] = signed
    candidate["reproduction"]["steps"][0]["requests"][0]["target_inputs"] = {
        "target_path": "/account?token=%s" % secret,
        "first_value": canary,
    }
    state.verification_outcomes[0]["steps"][0]["target_url"] = signed
    scheduler._persist(state)
    api = gui_api.GuiApi(build_backends(data_dir=str(data_dir)))
    bundle = api.launch_candidate({
        "id": CAMPAIGN_ID, "finding_id": candidate["finding_id"]})
    serialized = json.dumps(bundle, sort_keys=True)
    assert canary not in serialized
    assert secret not in serialized
    assert "redacted:secret-shaped" in serialized


def test_verification_task_respects_operator_pause_until_resume(
        fixture_app, tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    request = _request(candidate, original_refs)
    scheduler, state = _scheduler(data_dir, candidate, request)
    state.status = "awaiting_approval"
    scheduler._persist(state)
    api = gui_api.GuiApi(build_backends(data_dir=str(data_dir)))
    approved = api._launch_start_verification({
        "campaign_id": CAMPAIGN_ID,
        "finding_id": candidate["finding_id"],
        "issuance_approval_reference": SECOND_REFS["approval_reference"],
        "authorization_reference": SECOND_REFS["authorization_reference"],
        "approval_reference": SECOND_REFS["final_approval_reference"]})
    request_id = approved["verification_request"]["verification_request_id"]
    advance = data_dir / "orchestration" / "verification_requests"

    state = scheduler.load_state()
    state.paused_by = "operator"
    scheduler._persist(state)
    before = len(fixture_app.requests)
    RunSupervisor(str(data_dir), credential_store_dir=(
        data_dir.parent / "secure" / "credentials")).run_once()
    assert len(fixture_app.requests) == before
    assert (advance / ("%s.json" % request_id)).is_file()

    state = scheduler.load_state()
    state.paused_by = ""
    scheduler._persist(state)
    RunSupervisor(str(data_dir), credential_store_dir=(
        data_dir.parent / "secure" / "credentials")).run_once()
    assert len(fixture_app.requests) == before + 2
    assert (advance / "taken" / ("%s.json" % request_id)).is_file()


def test_intent_only_never_fetches_missing_or_corrupt_scope(
        fixture_app, tmp_path: Path, monkeypatch) -> None:
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    request = _request(candidate, original_refs)
    scheduler, state = _scheduler(data_dir, candidate, request)
    scheduler._persist(state)
    cache = data_dir / "studio" / "scope_evidence" / "local-reproduction.json"
    cache.unlink()
    monkeypatch.setattr(
        "agent.campaign_preparation.HackerOnePublicScopeSource.fetch",
        lambda _handle: (_ for _ in ()).throw(
            AssertionError("control-plane fetch was attempted")))
    api = gui_api.GuiApi(build_backends(data_dir=str(data_dir)))
    approved = api._launch_start_verification({
        "campaign_id": CAMPAIGN_ID,
        "finding_id": candidate["finding_id"],
        "issuance_approval_reference": SECOND_REFS["approval_reference"],
        "authorization_reference": SECOND_REFS["authorization_reference"],
        "approval_reference": SECOND_REFS["final_approval_reference"]})
    assert approved["verification_request"]["status"] == "approved"

    state = scheduler.load_state()
    state.verification_requests[0]["status"] = "pending_operator"
    scheduler._persist(state)
    cache.write_text("{not-json", encoding="utf-8")
    approved = api._launch_start_verification({
        "campaign_id": CAMPAIGN_ID,
        "finding_id": candidate["finding_id"],
        "issuance_approval_reference": SECOND_REFS["approval_reference"],
        "authorization_reference": SECOND_REFS["authorization_reference"],
        "approval_reference": SECOND_REFS["final_approval_reference"]})
    assert approved["verification_request"]["status"] == "approved"


def test_approved_without_queue_is_reconciled_by_supervisor(
        fixture_app, tmp_path: Path) -> None:
    """Crash between approval persistence and GUI task creation: the supervisor
    recreates the task from durable approved state and executes it once."""
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    request = _request(candidate, original_refs)
    request["status"] = "approved"
    request.update(SECOND_REFS)
    scheduler, state = _scheduler(data_dir, candidate, request)
    state.status = "awaiting_approval"
    scheduler._persist(state)
    advance = data_dir / "orchestration" / "verification_requests"
    assert not (advance / ("%s.json" % request["verification_request_id"])
                ).exists()
    before = len(fixture_app.requests)
    RunSupervisor(str(data_dir), credential_store_dir=(
        data_dir.parent / "secure" / "credentials")).run_once()
    state = scheduler.load_state()
    assert state.verification_outcomes[-1]["status"] == SUPPORTED
    assert (advance / "taken" / (
        "%s.json" % request["verification_request_id"])).is_file()
    assert len(fixture_app.requests) == before + 2


def test_taken_interrupted_attempt_recovers_without_reexecution(
        fixture_app, tmp_path: Path) -> None:
    """A taken task with a durable outcome merges it without another request;
      a taken task with no outcome becomes BLOCKED, never replayed."""
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    request = _request(candidate, original_refs)
    outcome = _execute_second(data_dir, request)
    assert outcome["status"] == SUPPORTED
    scheduler, state = _scheduler(data_dir, candidate, request)
    request["status"] = "running"
    state.verification_requests = (request,)
    scheduler._persist(state)
    from bugbounty.run_supervisor.state import (
        VerificationAdvanceRequest, write_verification_advance_request)
    taken = write_verification_advance_request(
        data_dir, VerificationAdvanceRequest(
            request_id=request["verification_request_id"],
            campaign_id=CAMPAIGN_ID,
            verification_request_id=request["verification_request_id"],
            finding_id=candidate["finding_id"]))
    taken_dir = taken.parent / "taken"
    taken_dir.mkdir(exist_ok=True)
    taken.replace(taken_dir / taken.name)
    before = len(fixture_app.requests)
    RunSupervisor(str(data_dir), credential_store_dir=(
        data_dir.parent / "secure" / "credentials")).run_once()
    state = scheduler.load_state()
    assert len(state.verification_outcomes) == 1
    assert len(fixture_app.requests) == before


def test_taken_attempt_without_outcome_blocks_without_reexecution(
        fixture_app, tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    request = _request(candidate, original_refs)
    request["status"] = "running"
    scheduler, state = _scheduler(data_dir, candidate, request)
    scheduler._persist(state)
    from bugbounty.run_supervisor.state import (
        VerificationAdvanceRequest, write_verification_advance_request)
    taken = write_verification_advance_request(
        data_dir, VerificationAdvanceRequest(
            request_id=request["verification_request_id"],
            campaign_id=CAMPAIGN_ID,
            verification_request_id=request["verification_request_id"],
            finding_id=candidate["finding_id"]))
    taken_dir = taken.parent / "taken"
    taken_dir.mkdir(exist_ok=True)
    taken.replace(taken_dir / taken.name)
    before = len(fixture_app.requests)
    RunSupervisor(str(data_dir), credential_store_dir=(
        data_dir.parent / "secure" / "credentials")).run_once()
    state = scheduler.load_state()
    assert len(fixture_app.requests) == before
    assert state.verification_outcomes[-1]["status"] == BLOCKED
    assert state.candidate_findings[0]["status"] == "candidate"


def test_named_task_advances_exact_request_in_reverse_approval_order(
        fixture_app, tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    first, original_refs = _original_candidate(data_dir)
    second = json.loads(json.dumps(first))
    second["finding_id"] = "finding-second-candidate"
    first_request = _request(first, original_refs)
    second_request = _request(second, original_refs)
    for request in (first_request, second_request):
        request["status"] = "approved"
        request.update(SECOND_REFS)
    scheduler, state = _scheduler(data_dir, first, first_request)
    state.candidate_findings = (first, second)
    state.verification_requests = (first_request, second_request)
    before = len(fixture_app.requests)
    scheduler._advance_verification(
        state, verification_request_id=second_request["verification_request_id"])
    assert state.verification_outcomes[-1]["finding_id"] == \
        second["finding_id"]
    assert state.verification_requests[0]["status"] == "approved"
    assert state.verification_requests[1]["status"] == "finished"
    assert len(fixture_app.requests) == before + 2


def test_javascript_retry_helper_selects_latest_attempt_and_retryable_outcome(
        tmp_path: Path) -> None:
    """Execute the actual frontend helper with two attempts, not just source
    inspection: latest finished BLOCKED is retryable; SUPPORTED is not."""
    script = r'''
import {pathToFileURL} from 'node:url';
const m = await import(pathToFileURL(process.argv[1]).href);
const requests = [
  {finding_id: 'f', attempt: 1, status: 'pending_operator',
   verification_request_id: 'ver-a'},
  {finding_id: 'f', attempt: 2, status: 'finished',
   verification_request_id: 'ver-b', latest_outcome_id: 'out-b'},
];
const latest = m.latestVerificationRequest(requests, 'f');
if (latest.attempt !== 2) throw new Error('oldest attempt selected');
if (!m.retryableVerificationOutcome(latest,
      [{outcome_id: 'out-b', status: 'BLOCKED'}])) {
  throw new Error('blocked attempt is not retryable');
}
if (m.retryableVerificationOutcome(latest,
      [{outcome_id: 'out-b', status: 'SUPPORTED'}])) {
  throw new Error('supported attempt was made retryable');
}
'''
    result = subprocess.run(
        ["node", "--input-type=module", "-e", script,
         str(PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" /
             "views" / "campaign-studio.js")],
        capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr


def test_missing_original_approval_records_fail_closed(
        fixture_app, tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    candidate, original_refs = _original_candidate(data_dir)
    request = _request(candidate, original_refs)
    scheduler, state = _scheduler(data_dir, candidate, request)
    # Delete one original final-approval record.  Missing files are not an
    # empty, reusable reference set: independence is unprovable.
    approval = next((data_dir / "campaign_studio").glob(
        "*/operator_execution_approval.json"))
    approval.unlink()
    state.verification_requests = ()
    scheduler._ensure_verification_requests(state)
    request = state.verification_requests[0]
    assert request["original_reference_provenance_complete"] is False
    with pytest.raises(ValueError, match="provenance is incomplete"):
        scheduler.start_verification(
            state, candidate["finding_id"], **SECOND_REFS)
    before = len(fixture_app.requests)
    outcome = _execute_second(data_dir, request)
    assert outcome["status"] == BLOCKED
    assert len(fixture_app.requests) == before
