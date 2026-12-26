"""Real multi-class production-path integration over guarded local HTTPS.

The peer is caller-owned loopback, not a target and not proof of a live
vulnerability.  Every request travels the canonical scheduler -> preparation ->
approval -> Guardian -> manager -> frozen Phase 31 -> retention path.
"""

from __future__ import annotations

import html
import json
import socket
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from agent.autonomous_launch import ProductionCollaborators
from agent.campaign_preparation import (
    AssetEvidence, ScopeEvidence, execute_authorized_operation,
    issue_operation, prepare_campaign, record_execution_approval,
    resolve_live_runner)
from agent.campaign_scheduler import CampaignScheduler
from agent.guardian import GuardianDecision, GuardianReason, GuardianVerdict
from tests.fixtures.local_loopback_fixture import (
    DESTINATIONS, LOCAL_HOST, LocalLoopbackFixture, guarded_connect,
    only_loopback_was_addressed, write_local_certificate)
from tests.test_independent_reproduction import _evidence, _program, _write_tree

CAMPAIGN_ID = "camp-multi-class-loopback"
SECRET_CANARY = "sk-probe-0123456789abcdef"


class _MultiClassHandler(BaseHTTPRequestHandler):
    """Reflect only the first value, making the input-length delta observable."""

    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802
        self.server.requests.append({
            "path": self.path, "principal": "",
            "host": self.headers.get("Host")})
        values = parse_qs(urlsplit(self.path).query).get("note") or [""]
        first = values[0]
        body = (
            "<html><body><script>var reflected=\"" + html.escape(first) +
            "\";</script><!-- " + SECRET_CANARY + " --></body></html>"
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args) -> None:  # pragma: no cover
        return


@pytest.fixture
def loopback(tmp_path: Path, monkeypatch):
    DESTINATIONS.clear()
    cert, key = write_local_certificate(tmp_path / "tls")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(cert))
    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    with LocalLoopbackFixture(cert, key, {}, _MultiClassHandler) as app:
        yield app
    assert only_loopback_was_addressed()


def _plan() -> dict:
    return {
        "schema_version": "bbh-campaign-planner-v1",
        "research_protocol": "multi-class-v1",
        "program_id": "127001", "mode": "comprehensive",
        "scope_complete": True, "scope_source": "fixture",
        "budget": {
            "per_asset_requests": 8, "per_action_requests": 1,
            "campaign_total_requests": 8, "requests_per_window": 1000,
            "window_seconds": 0.0,
        },
        "assets": [{"asset": LOCAL_HOST, "asset_type": "url", "actions": [{
            "capability_id": "controlled_duplicate_parameter_observation",
            "objective": "observe the baseline duplicate binding",
            "execution_class": "class_3_target_facing_execution",
            "priority": 0, "expected_information_gain": 0.8,
            "expected_cost_requests": 1, "risk": "read-only observation",
            "prerequisites": [], "why_selected": "fixture baseline",
            "resolved_inputs": {
                "query_key": "note", "first_value": "alpha",
                "second_value": "beta", "target_path": "/reflect"},
            "inputs_needed": [], "evidence_for": [],
            "selection_factors": {"application_provenance": {
                "source_evidence": "fixture-surface:/reflect?note",
                "extraction_method": "html_link",
                "confidence": 0.8,
                "eligibility_reason": "the fixture application's own response "
                                      "names this path and query key"}},
            "requires_request": True, "pinnable": True,
            "vulnerability_families": ["parameter_pollution"],
            "research_stage": "stage_a", "dependencies": [],
            "applicability": {"applicable": True},
        }]}],
    }


def _pending(state, capability: str, fingerprint: str = ""):
    return next(a for a in state.approvals
                if a.get("status") == "pending"
                and a.get("capability_id") == capability
                and (not fingerprint or
                     str(a.get("fingerprint", "")) == fingerprint))


def _approve_and_execute(scheduler: CampaignScheduler, app, capability: str,
                         ordinal: int, fingerprint: str = ""):
    state = scheduler.load_state()
    # Derived actions enter the plan before they are prepared.  Resume bounded
    # scheduler passes until THIS action reaches its own approval boundary;
    # other pending operations remain untouched and no request is issued here.
    for _ in range(8):
        approval = next((a for a in state.approvals
                         if a.get("status") == "pending"
                         and a.get("capability_id") == capability
                         and (not fingerprint or
                              str(a.get("fingerprint", "")) ==
                              fingerprint)), None)
        if approval is not None:
            break
        state = scheduler.resume(max_iterations=1)
    approval = _pending(state, capability, fingerprint)
    before = len(app.requests)
    root = Path(str(approval["operation"]["root"]))
    issue_operation(
        root, approval_reference="approve-multi-%d" % ordinal,
        authorization_reference="authorize-multi-%d" % ordinal,
        issued_epoch=int(time.time()))
    record_execution_approval(
        root, approval_reference="final-multi-%d" % ordinal)
    state = scheduler.record_approval(
        str(approval["fingerprint"]), "final-multi-%d" % ordinal,
        advance=False)
    # One iteration resumes the approved operation; a second allows the normal
    # idle derivation/report path to run.  No GUI handler executes a request.
    state = scheduler.run(max_iterations=4)
    assert len(app.requests) == before + 1, (
        capability, state.terminal_reason, state.events[-4:])
    return state


def test_real_phase31_cross_family_chain_restart_and_guardian(
        loopback, tmp_path: Path) -> None:
    app = loopback
    data_dir = tmp_path / "data"
    _write_tree(data_dir)
    program = _program()
    evidence = _evidence()
    collaborators = ProductionCollaborators(
        data_dir=data_dir, program=program, evidence=evidence,
        current_epoch=int(time.time()), campaign_id=CAMPAIGN_ID)
    scheduler = CampaignScheduler(
        campaign_id=CAMPAIGN_ID, data_dir=data_dir,
        collaborators=collaborators)
    state = scheduler.launch(_plan(), tick=1)
    assert state.approvals and not app.requests, (
        "preparation must stop before an operator-approved request")

    state = _approve_and_execute(
        scheduler, app, "controlled_duplicate_parameter_observation", 1)
    assert len(state.observations) == 1
    assert state.observations[-1].detail.get("family_evidence"), (
        "the real execution did not retain family evidence")
    # The normal idle pass derives both a swapped duplicate-binding action and
    # the behavioral value variation.  Execute the latter; the former remains
    # genuinely pending and must not block independent research.
    behavioral = next(a for a in state.plan["assets"][0]["actions"]
                      if a.get("behavior_class") == "reflection")
    assert behavioral["capability_id"] == \
        "controlled_evidence_parameter_observation"
    assert behavioral["dependencies"], "the behavior has no exact parent"
    from agent.campaign_scheduler import operation_fingerprint
    # The provenance-backed surface operation is the one this test executes:
    # it carries the request-identity provenance the evidence increment
    # requires and uses the application-named key.  The behavioral action is
    # a second, independent derivation and correctly stays pending.
    surface_action = next(
        a for a in state.plan["assets"][0]["actions"]
        if a.get("capability_id") ==
        "controlled_evidence_parameter_observation"
        and a.get("behavior_class") != "reflection"
        and (a.get("selection_factors") or {}).get(
            "application_provenance"))
    surface_fingerprint = operation_fingerprint(LOCAL_HOST, surface_action)
    state = _approve_and_execute(
        scheduler, app, "controlled_evidence_parameter_observation", 2,
        fingerprint=surface_fingerprint)

    # The real Content-Length delta equals the input-length delta, so the
    # existing derivation adds one benign reflection-context marker request.
    reflection_summary = scheduler._derive_reflection_context_follow_ups(state)
    reflection = next((a for a in state.plan["assets"][0]["actions"]
                       if a.get("capability_id") ==
                       "controlled_reflection_context_observation"), None)
    assert reflection is not None, json.dumps({
        "reflection_summary": reflection_summary,
        "differential_results": state.differential_results,
        "actions": state.plan["assets"][0]["actions"],
        "observations": [{
            "id": o.observation_id, "kind": o.kind,
            "response": (o.detail or {}).get("response_observation"),
            "inputs": (o.detail or {}).get("resolved_inputs"),
        } for o in state.observations],
        "cursor": state.plan.get("reflection_context_derived"),
    }, indent=2, default=str)
    assert reflection["resolved_inputs"]["marker_value"] == "bbhrefmarker"
    assert reflection["dependencies"], "the marker has no evidence parent"
    state = _approve_and_execute(
        scheduler, app, "controlled_reflection_context_observation", 3)
    assert len(app.requests) == 3
    assert len(state.observations) == 3
    assert all(o.detail.get("family_evidence", {}).get("record")
               for o in state.observations)

    scheduler._converge_multi_class(state)
    supported_dependencies = [
        e for e, v in zip(state.candidate_edges, state.edge_validations)
        if e.get("rule") == "evidence_derivation"
        and v.get("status") == "supported"]
    assert supported_dependencies, state.edge_validations
    demonstrated = [c for c in state.chains
                    if c.get("status") == "demonstrated"
                    and int(c.get("hops", 0) or 0) >= 2]
    assert demonstrated, json.dumps({
        "observations": [{"id": o.observation_id,
                          "depends_on": (o.detail or {}).get("depends_on"),
                          "family": (o.detail or {}).get("family_evidence")}
                         for o in state.observations],
        "supported_dependencies": supported_dependencies,
        "validations": state.edge_validations,
        "chains": state.chains,
    }, indent=2, default=str)
    chain = demonstrated[0]
    assert {t.get("edge_type") for t in chain["transitions"]} == {"depends_on"}
    assert state.candidate_findings
    # The candidate may be projected from the one-hop relation of the same
    # retained evidence rather than the two-hop chain selected above; what
    # matters is that every cited observation is an executed observation of
    # this campaign and that no verification is queued without a comparator.
    observation_ids = {o.observation_id for o in state.observations}
    candidate = state.candidate_findings[0]
    assert {e.get("observation_id") for e in candidate["evidence"]} <= \
        observation_ids
    assert candidate["independently_validated"] is False
    assert candidate["verification_eligibility"]["eligible"] is False
    assert state.verification_requests == ()
    assert all(f["independently_validated"] is False
               for f in state.candidate_findings)
    assert state.research_state["stage_b"]["final"] is True
    # Another operation remains pending: research was not stopped by deriving
    # the candidate, and pending work was not counted as completed.
    assert any(a.get("status") == "pending" for a in state.approvals)

    scheduler._persist(state)
    recovered = CampaignScheduler(
        campaign_id=CAMPAIGN_ID, data_dir=data_dir).load_state()
    assert recovered is not None
    assert len(recovered.observations) == 3
    assert len(recovered.candidate_findings) == len(state.candidate_findings)
    assert recovered.research_state["stage_b"]["final"] is True
    previous = len(recovered.candidate_findings)
    recovered.chains = CampaignScheduler(
        campaign_id=CAMPAIGN_ID, data_dir=data_dir)._analyze_chains(recovered)
    assert len(recovered.candidate_findings) == previous

    # No raw preview or synthetic secret can appear in any durable JSON file.
    for artifact in data_dir.rglob("*.json"):
        text = artifact.read_text(encoding="utf-8", errors="replace")
        assert SECRET_CANARY not in text, str(artifact)
        assert "response_body_preview" not in text, str(artifact)

    # Guardian is evaluated before selection, budget debit or the frozen
    # runner.  Re-present one prepared operation with an explicit rejection:
    # the actual loopback request count must remain unchanged.
    root = Path(str(next(a for a in state.approvals
                         if a.get("capability_id") ==
                         "controlled_reflection_context_observation")
                    ["operation"]["root"]))
    refusal = execute_authorized_operation(
        root, current_epoch=int(time.time()),
        guardian=type("RejectingGuardian", (), {
            "register_envelope": lambda self, *args, **kwargs: None,
            "check_authorization": lambda self, *args, **kwargs:
                GuardianVerdict(
                    verdict=GuardianDecision.REJECT,
                    reason=GuardianReason.SCOPE_VIOLATION,
                    detail="fixture refusal")})())
    assert refusal["executed"] is False
    assert refusal["stop_reason"] == "guardian_refused"
    assert refusal["requests_made"] == 0
    assert len(app.requests) == 3
    assert [r["path"] for r in app.requests] == [
        "/reflect?note=alpha&note=beta",
        "/reflect?note=bbhdup-one&note=bbhdup-two",
        "/reflect?note=bbhrefmarker",
    ]


def test_family_write_failure_is_executed_inconclusive_not_replayed(
        loopback, tmp_path: Path, monkeypatch) -> None:
    app = loopback
    data_dir = tmp_path / "data"
    _write_tree(data_dir)
    prepared = prepare_campaign(
        data_dir=data_dir, program=_program(),
        program_path=data_dir / "programs" / "127001.json",
        evidence=_evidence(),
        capability_id="controlled_duplicate_parameter_observation",
        target_inputs={"hostname": LOCAL_HOST, "target_path": "/reflect",
                       "query_key": "note", "first_value": "alpha",
                       "second_value": "beta"},
        current_epoch=int(time.time()), operation_identity="opfp-family-error",
        research_stage="stage_a")
    assert not prepared.blocked
    root = Path(prepared.root)
    issue_operation(
        root, approval_reference="approve-family-error",
        authorization_reference="authorize-family-error",
        issued_epoch=int(time.time()))
    record_execution_approval(root, approval_reference="final-family-error")
    monkeypatch.setattr(
        "agent.multi_class_research.capture_family_evidence",
        lambda *args, **kwargs: (_ for _ in ()).throw(OSError("fixture write")))
    outcome = execute_authorized_operation(
        root, current_epoch=int(time.time()))
    assert outcome["executed"] is True
    assert outcome["requests_made"] == 1
    assert outcome["family_analysis_error"] == "OSError"
    assert outcome["family_evidence"] is None
    assert outcome["response_observation"] is not None
    assert len(app.requests) == 1


def test_zero_request_runner_is_not_executed_evidence(
        loopback, tmp_path: Path) -> None:
    app = loopback
    data_dir = tmp_path / "data"
    _write_tree(data_dir)
    prepared = prepare_campaign(
        data_dir=data_dir, program=_program(),
        program_path=data_dir / "programs" / "127001.json",
        evidence=_evidence(),
        capability_id="controlled_duplicate_parameter_observation",
        target_inputs={"hostname": LOCAL_HOST, "target_path": "/reflect",
                       "query_key": "note", "first_value": "alpha",
                       "second_value": "beta"},
        current_epoch=int(time.time()), operation_identity="opfp-zero-runner",
        research_stage="stage_a")
    root = Path(prepared.root)
    issue_operation(
        root, approval_reference="approve-zero-runner",
        authorization_reference="authorize-zero-runner",
        issued_epoch=int(time.time()))
    record_execution_approval(root, approval_reference="final-zero-runner")
    from agent import campaign_preparation
    manager = campaign_preparation._manager_for(root)
    runner, error = campaign_preparation.resolve_live_runner(
        manager, root, prepared.campaign_id)
    assert error is None
    runner.requests_made = 0
    runner.run = lambda *args, **kwargs: ("COMPLETED", None, None)
    outcome = execute_authorized_operation(
        root, runner=runner, current_epoch=int(time.time()))
    assert outcome["executed"] is False
    assert outcome["stop_reason"] == "runner_no_transport"
    assert outcome["requests_made"] == 0
    assert len(app.requests) == 0
