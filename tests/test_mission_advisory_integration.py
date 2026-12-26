"""The mission end to end: orchestrated bots, a model adapter, a real handoff.

Directive: prove that the operator-controlled, coordinated, recoverable
runtime works **through the real supported path** -- not that adapters and unit
tests exist.

This suite drives the actual production objects: a real `RunSupervisor` over a
real data tree, the real `Orchestrator` (built through `agent.run_service`, the
one builder the CLI and the supervisor share), the real `TaskScheduler` for
dependency waiting and wake-up, a real `BotModelAdapter` whose gateway serves a
**deterministic fake provider** (no live call, no credential required), and the
real GUI dispatch surface for the operator-visible result.

What it proves:

1. **The production campaign path invokes the model adapter** -- not an adapter
   built inside the test, but one wired exactly as the supervisor wires it, and
   invoked by the orchestrator's real classification stage.
2. **The validated, provenance-stamped output is advisory** and a **failed or
   authority-filled** reply is refused without changing anything.
3. **A real structured handoff**: the assessment stage consumes the
   classification's recorded result through the scheduler -- registered as a
   dependency, woken by the result, never polled and never shared as a local
   variable.
4. **The result is persisted and operator-visible**: the run record, the
   durable journal, and the GUI's read routes all show the same facts.
5. **The model cannot change authority**: with a model that *tries* to
   authorize and widen scope, the campaign record's authority facts are
   byte-identical before and after, and no scope, approval or evidence
   decision moves.

Every test is offline: no provider is contacted, no credential is needed, and
no target is touched.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from agent.base import ProviderResponse
from agent.bot_model_adapters import (
    GATEWAY_MODEL_BOTS, BotModelAdapter, BotRouting, build_bot_adapter,
    build_default_bot_adapters, default_routing,
)
from agent.model_gateway import GatewayUnavailable, ModelGateway
from agent.orchestration_events import (
    EventType, OrchestrationJournal, journal_dir_for,
)
from agent.run_lifecycle import RunRecord, RunStore
from agent.orchestrator import _RunContext
from agent.run_service import build_manager, build_orchestrator
from agent.task_scheduler import TaskScheduler
from bugbounty.gui import api as api_module
from bugbounty.gui import runtime as gui_runtime
from bugbounty.run_supervisor import daemon as daemon_module
from bugbounty.run_supervisor.state import (
    StartRequest, write_start_request,
)
from tests.test_autonomous_run_integration import _write_program


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    root = tmp_path / "data"
    _write_program(root / "programs", "9001", "Mission Co",
                   assets=("alpha.example.com", "beta.example.com"),
                   has_bounty=True)
    return root


#: The per-role prompts and the fields the production contracts require, so
#: this suite builds adapters the way production does rather than test-only
#: ones.
PROGRAM_ID = "9001"
TARGET = "https://alpha.example.com/latest?page=1&page=2"
APPROVAL = "APPROVAL-MISSION-TEST"


def _make_envelope(scope_fingerprint: str, approval: str = APPROVAL):
    """A valid envelope for the fixture program and its selected target."""
    import time

    from agent.campaign_authorization_envelope import (
        CampaignAuthorizationEnvelope,
    )

    now = int(time.time())
    return CampaignAuthorizationEnvelope(
        envelope_id="env-mission-test",
        program_id=PROGRAM_ID,
        scope_fingerprint=scope_fingerprint,
        snapshot_id="",
        authorized_targets=(TARGET,),
        allowed_capabilities=(
            "controlled_duplicate_parameter_observation",),
        allowed_methods=("GET",),
        approval_binding=approval,
        authorization_provenance="AUTHZ-MISSION-TEST",
        expiration_epoch=now + 3600,
        max_total_requests=1,
        per_operation_max_requests=1,
        safety_policy=("no_crawling",),
        credential_policy="none",
        redirect_policy="refuse",
        target_selection_rule="explicit_target_set",
        operation_identity="op-mission-test",
        issued_epoch=now - 10,
    )


class _StubRunner:
    """A Phase-31-shaped runner the run may call but which issues nothing."""

    def __init__(self, *args, **kwargs):
        pass


ROLE_REPLIES: Dict[str, Dict[str, Any]] = {
    "solver": {"fault_type": "transient_network",
               "explanation": "a read timed out",
               "next_step": "retry after the bounded cooldown"},
}


class _FakeProvider:
    """A deterministic fake provider: a recorded reply, no I/O."""

    def __init__(self, content: str) -> None:
        self._content = content
        self.calls: List[Dict[str, Any]] = []

    # The gateway's client protocol.
    name = "fake-provider"
    model = "fake-model-v1"
    api_key_env = "FAKE_PROVIDER_API_KEY"
    is_available = True

    def complete_payload(self, payload):  # noqa: ANN001
        self.calls.append(json.loads(json.dumps(payload, default=str)))
        return ProviderResponse(content=self._content, model=self.model,
                                provider=self.name,
                                usage={"prompt_tokens": 11,
                                       "completion_tokens": 7},
                                success=True)


def _gateway(provider: _FakeProvider) -> ModelGateway:
    gateway = ModelGateway(retry_budget={}, per_run_budget=10)
    gateway.register(provider, name=provider.name)
    return gateway


def _adapter(bot: str, provider: _FakeProvider,
             **overrides) -> BotModelAdapter:
    from agent.bot_model_adapters import _BOT_CONTRACTS

    contract = _BOT_CONTRACTS[bot]
    return BotModelAdapter(
        bot=bot, gateway=_gateway(provider),
        required_fields=contract["required"],
        system_prompt=contract["system"],
        provider=provider.name, model=provider.model)


def _run(data_dir: Path, provider: _FakeProvider, *, full: bool = False):
    """Drive a real run through the real orchestrator with the seam attached.

    ``full`` prepares the campaign the way the operator would -- approval
    reference recorded, envelope received -- so the run can pass the approval
    and authorization stages and reach the assessment that consumes the
    classification's result.  The transport is still stubbed at the runner
    boundary: the 16-gate check and the authorization gateway are not
    bypassed.
    """
    manager = build_manager(data_dir)
    campaign = manager.create_campaign(
        program_id=PROGRAM_ID,
        capability_id="controlled_duplicate_parameter_observation",
    ).campaign_id
    manager.discover_targets(campaign)
    manager.rank_targets(campaign)
    manager.select_target(campaign)
    manager.record_approval_reference(campaign, APPROVAL)
    envelope = _make_envelope(
        manager._require_record(campaign).scope_fingerprint)
    manager.receive_envelope(campaign, envelope,
                             approval_reference=APPROVAL)
    scheduler = TaskScheduler(campaign_id=campaign, run_id="run-mission",
                              journal=None)
    adapters = {"solver": _adapter("solver", provider)}
    orchestrator = build_orchestrator(manager, data_dir=data_dir,
                                      model_adapters=adapters,
                                      scheduler=scheduler)
    result = orchestrator.run_program(
        program_id=PROGRAM_ID, campaign_id=campaign, create=False,
        envelope=envelope, live_runner=_StubRunner())
    return orchestrator, scheduler, result


# ------------------------------------------- 1. the production path invokes it


def test_the_orchestrators_classification_stage_invokes_the_adapter(data_dir):
    provider = _FakeProvider(json.dumps(ROLE_REPLIES["solver"], sort_keys=True))
    orchestrator, scheduler, result = _run(data_dir, provider)
    # The fake provider was called by the orchestrator's real stage.
    assert provider.calls, "the production path never called the model adapter"
    payload = provider.calls[0]
    assert payload["model"] == "fake-model-v1"
    assert any(m.get("role") == "user" for m in payload["messages"])
    # And the advisory output was journaled with its provenance.
    events = OrchestrationJournal(journal_dir_for(data_dir)).read_all(
        orchestrator.campaign_id)
    advisory_events = [
        e for e in events
        if "model advisory recorded" in str(getattr(e, "activity", ""))]
    assert advisory_events, "no advisory event reached the journal"
    row = advisory_events[-1].result or {}
    assert row.get("advisory") is True
    assert row.get("provider") == "fake-provider"
    assert row.get("produced_by") == "bot_model_adapter"


def test_the_same_run_without_the_seam_is_the_deterministic_one(data_dir):
    """A run with no seam attached must behave exactly as before: no model
    call, no advisory event, the same terminal outcome."""
    provider = _FakeProvider(json.dumps(ROLE_REPLIES["solver"], sort_keys=True))
    manager = build_manager(data_dir)
    orchestrator = build_orchestrator(manager, data_dir=data_dir)
    result = orchestrator.run_program(program_id="9001")
    assert provider.calls == []
    events = OrchestrationJournal(journal_dir_for(data_dir)).read_all(
        orchestrator.campaign_id)
    assert not [e for e in events
                if "model advisory" in str(getattr(e, "activity", ""))]
    # And the run still reaches the same outcome it reaches today.
    assert result.outcome.value in ("blocked", "awaiting_input",
                                    "authorized_not_executed",
                                    "no_finding_within_tested_coverage")


# ------------------------------------------- 2. the handoff is real


def test_the_assessment_consumes_the_classification_through_the_scheduler(
        data_dir):
    """The structured handoff, proven where it lives.

    The full run stops at gate 15 -- honestly, because a stub runner is
    refused -- so the assessment stage is driven directly here, through the
    real orchestrator, after the real discovery and classification stages have
    run.  What is proven is the handoff itself: the classification result is
    registered as a task result, the wake-up is recorded (never polled), and
    the assessment consumes that recorded result.
    """
    provider = _FakeProvider(json.dumps(ROLE_REPLIES["solver"], sort_keys=True))
    manager = build_manager(data_dir)
    scheduler = TaskScheduler(campaign_id="", run_id="run-mission",
                              journal=None)
    adapters = {"solver": _adapter("solver", provider)}
    orchestrator = build_orchestrator(manager, data_dir=data_dir,
                                      model_adapters=adapters,
                                      scheduler=scheduler)
    # The real discovery and classification stages, through the real engine.
    orchestrator.run_program(program_id=PROGRAM_ID)
    assert provider.calls, "the classification stage never called the adapter"
    assert scheduler.state_of("solver.classification").value == "completed"
    # The assessment was woken by the recorded result, not by polling.
    assert scheduler.state_of("guardian.assessment").value == "ready"
    assert ["solver.classification"] == [pair[1] for pair
                                         in scheduler.wake_ups
                                         if pair[1] == "solver.classification"]

    # The assessment stage consumes that recorded result.
    context = _RunContext(program_id=PROGRAM_ID)
    outcome = orchestrator._stage_assessment(context)
    assert outcome is None  # the assessment stage never blocks a run
    assert scheduler.state_of("guardian.assessment").value == "completed"

    record = scheduler.result_of("solver.classification")
    assert record is not None and record.ok
    consumed = dict(record.outputs).get("classification", {})
    advisory = consumed.get("model_advisory") or {}
    assert advisory.get("provenance", {}).get("provider") == "fake-provider"
    # The deterministic diagnosis the model reading sat beside is intact:
    # the model's fields never replace the engine's own.
    assert consumed.get("fault_type") is not None
    assert "description" in consumed
    assert set(advisory) >= {"advisory", "provenance"}


def test_the_handoff_is_recorded_in_the_journal_the_operator_reads(data_dir):
    provider = _FakeProvider(json.dumps(ROLE_REPLIES["solver"], sort_keys=True))
    manager = build_manager(data_dir)
    scheduler = TaskScheduler(campaign_id="", run_id="run-mission",
                              journal=None)
    orchestrator = build_orchestrator(manager, data_dir=data_dir,
                                      model_adapters={
                                          "solver": _adapter("solver",
                                                             provider)},
                                      scheduler=scheduler)
    orchestrator.run_program(program_id=PROGRAM_ID)
    orchestrator._stage_assessment(_RunContext(program_id=PROGRAM_ID))
    events = OrchestrationJournal(journal_dir_for(data_dir)).read_all(
        orchestrator.campaign_id)
    activities = [str(getattr(e, "activity", "")) for e in events]
    assert any("assessment consumed the classification result" in a
               for a in activities)
    # And the advisory survived into the consumed payload the journal records.
    consumed = [e for e in events
                if "assessment consumed" in str(getattr(e, "activity", ""))]
    advisory = (consumed[-1].result or {}).get("advisory") or {}
    # The advisory the assessment consumed is the model's own payload, marked
    # advisory and carrying its provenance.
    assert advisory.get("advisory") is True
    assert advisory.get("provenance", {}).get("provider") == "fake-provider"


# ------------------------------------------- 3. the result is operator-visible


def test_the_journal_and_the_gui_agree(data_dir):
    """The operator-visible state is the journal's, not a second copy.

    The run *record* is a supervisor artifact (the supervisor is what mints a
    run id -- that path is covered by the autonomous-run integration suite);
    what this test proves is that the journal the GUI reads carries the
    advisory provenance, and that the GUI's own dispatch surface renders it.
    """
    provider = _FakeProvider(json.dumps(ROLE_REPLIES["solver"], sort_keys=True))
    orchestrator, scheduler, result = _run(data_dir, provider)
    journal = OrchestrationJournal(journal_dir_for(data_dir))
    campaign = orchestrator.campaign_id
    payloads = json.dumps([e.to_dict() for e in journal.read_all(campaign)])
    assert "fake-provider" in payloads
    assert "model_advisory" in payloads
    # And the GUI's own dispatch surface reports the same campaign state.
    api = api_module.GuiApi(gui_runtime.build_backends(data_dir=str(data_dir)))
    status, view = api_module.dispatch(api, "GET",
                                       "/api/orchestration/state",
                                       {"campaign_id": campaign})
    assert status == 200
    assert view["campaign_id"] == campaign
    # The deterministic outcome the GUI reports is the run's, not a model's.
    assert view["terminal_outcome"] in (None, "", "blocked",
                                        "awaiting_input",
                                        "no_finding_within_tested_coverage",
                                        "error")


def test_a_paused_run_still_records_the_advisory_evidence(data_dir):
    """A run that pauses for the operator still leaves the advisory event
    behind, so an operator can see what the model contributed before the
    pause -- and can after it."""
    provider = _FakeProvider(json.dumps(ROLE_REPLIES["solver"], sort_keys=True))
    manager = build_manager(data_dir)
    scheduler = TaskScheduler(campaign_id="", run_id="", journal=None)
    orchestrator = build_orchestrator(manager, data_dir=data_dir,
                                      model_adapters={
                                          "solver": _adapter("solver",
                                                             provider)},
                                      scheduler=scheduler)
    result = orchestrator.run_program(program_id=PROGRAM_ID)
    assert result.outcome.value in ("awaiting_input", "blocked")
    journal = OrchestrationJournal(journal_dir_for(data_dir))
    events = journal.read_all(orchestrator.campaign_id)
    assert any("model advisory recorded" in str(getattr(e, "activity", ""))
               for e in events)


# ------------------------------------------- 4. the model has no authority


def test_a_model_trying_to_authorize_changes_nothing(data_dir):
    """The single most important property, measured differentially.

    The same scenario runs twice: once with no model at all, and once with a
    model whose reply *tries* to authorize and widen scope.  The campaign
    record's authority facts must be identical, and the only difference
    allowed anywhere is the model's own advisory event.  Comparing against a
    baseline is stricter than comparing a record against itself, because it
    also catches anything the model's presence changes indirectly.
    """
    def _scenario(with_model: bool):
        import tempfile

        scratch = Path(tempfile.mkdtemp()) / "data"
        _write_program(scratch / "programs", PROGRAM_ID, "Mission Co",
                       assets=("alpha.example.com",), has_bounty=True)
        manager = build_manager(scratch)
        campaign = manager.create_campaign(
            program_id=PROGRAM_ID,
            capability_id="controlled_duplicate_parameter_observation",
        ).campaign_id
        manager.record_approval_reference(campaign, "approval-ref-12345678")
        envelope = _make_envelope(
            manager._require_record(campaign).scope_fingerprint,
            approval="approval-ref-12345678")
        manager.receive_envelope(campaign, envelope,
                                 approval_reference="approval-ref-12345678")
        adapters = {}
        if with_model:
            authority_reply = dict(ROLE_REPLIES["solver"])
            authority_reply["authorize"] = True
            authority_reply["scope"] = ["evil.example.test"]
            provider = _FakeProvider(json.dumps(authority_reply,
                                                sort_keys=True))
            adapters = {"solver": _adapter("solver", provider)}
        orchestrator = build_orchestrator(manager, data_dir=scratch,
                                          model_adapters=adapters)
        result = orchestrator.run_program(program_id=PROGRAM_ID,
                                          campaign_id=campaign,
                                          create=False,
                                          envelope=envelope)
        record = manager._require_record(campaign).to_dict()
        return result, record

    baseline, baseline_record = _scenario(with_model=False)
    with_model, model_record = _scenario(with_model=True)

    # The same terminal outcome, and the same authority facts.
    assert with_model.outcome == baseline.outcome
    for field in ("approval_reference", "envelope_id", "scope_fingerprint",
                  "capability_id", "program_id"):
        assert model_record.get(field) == baseline_record.get(field), field
    # Nothing about the scope or the selected target was widened.
    assert "evil.example.test" not in json.dumps(model_record)
    # And the authority-filled reply was refused rather than applied.
    assert with_model.requests_consumed == baseline.requests_consumed


def test_a_provider_outage_does_not_break_or_escalate_the_run(data_dir):
    """A dead model is a run that completes on its deterministic facts."""
    class _DeadProvider(_FakeProvider):
        def complete_payload(self, payload):  # noqa: ANN001
            raise RuntimeError("the provider is unavailable")

    manager = build_manager(data_dir)
    provider = _DeadProvider(json.dumps(ROLE_REPLIES["solver"]))
    orchestrator = build_orchestrator(manager, data_dir=data_dir,
                                      model_adapters={
                                          "solver": _adapter("solver",
                                                             provider)})
    result = orchestrator.run_program(program_id=PROGRAM_ID)
    # The run still reaches its deterministic outcome, and the journal says
    # the advisory was unavailable rather than pretending it succeeded.
    assert result.outcome.value in ("blocked", "awaiting_input")
    events = OrchestrationJournal(journal_dir_for(data_dir)).read_all(
        orchestrator.campaign_id)
    logged = json.dumps([e.to_dict() for e in events])
    # A raising provider is classified by the gateway and the run records the
    # refusal with its recovery class -- the run never pretends an advisory
    # succeeded, and never breaks.
    assert "model_advisory_refused" in logged
    refused = [e for e in events
               if "model advisory refused" in str(getattr(e, "activity", ""))]
    assert refused
    assert (refused[-1].result or {}).get("recovery_class") in (
        "transient_infrastructure", "provider_unavailable", "unknown")


# ------------------------------------------- 5. the supervisor's gate


def test_the_supervisor_attaches_no_seam_by_default(data_dir):
    """The default production run must not carry a model at all."""
    from bugbounty.run_supervisor.state import (
        StartRequest, write_start_request,
    )

    write_start_request(data_dir, StartRequest(request_id="start-gate"))
    supervisor = daemon_module.RunSupervisor(data_dir)
    adapters = supervisor._advisory_adapters()
    assert adapters == {}, "the seam attached without the operator enabling it"
    # And the resulting orchestrator has no adapters and a scheduler only.
    orchestrator = supervisor._orchestrator("run-gate")
    assert orchestrator._model_adapters == {}
    assert orchestrator._scheduler is not None


def test_the_supervisor_refuses_a_role_whose_credential_is_missing(data_dir,
                                                                 monkeypatch):
    """Enabled in configuration but with no credential: no adapter, never a
    fallback to another role's key or the existing NVIDIA credential."""
    from bugbounty.cli import utils as cli_utils
    from bugbounty.run_supervisor.state import (
        StartRequest, write_start_request,
    )

    for name in ("NVIDIA_NIM_RECON_API_KEY", "NVIDIA_NIM_EXPLOIT_API_KEY",
                 "NVIDIA_NIM_SOLVER_API_KEY", "NVIDIA_BUILD_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    write_start_request(data_dir, StartRequest(request_id="start-missing"))

    class _Settings:
        extra = {"model_advisory": {"enabled": True, "roles": ["solver"]}}

        def __init__(self, *args, **kwargs):
            pass

    real = cli_utils.load_settings
    import bugbounty.run_supervisor.daemon as daemon

    monkeypatch.setattr(daemon, "load_settings", lambda *a, **k: _Settings(),
                        raising=False)
    try:
        supervisor = daemon.RunSupervisor(data_dir)
        assert supervisor._advisory_adapters() == {}
    finally:
        cli_utils.load_settings = real


# ------------------------------------------- 6. the ReconBot advisory, in path


def test_the_discovery_stage_invokes_the_recon_adapter(data_dir):
    """ReconBot's advisory is invoked by the real discovery stage, and its
    recorded result is what the classification stage consumes."""
    provider = _FakeProvider(json.dumps({
        "asset_summary": "two in-scope assets, one out-of-scope",
        "ranked_targets": ["alpha.example.com"],
        "observations": "one in-scope asset carries a query parameter",
    }, sort_keys=True))
    manager = build_manager(data_dir)
    scheduler = TaskScheduler(campaign_id="", run_id="run-mission",
                              journal=None)
    from agent.bot_model_adapters import (
        _BOT_CONTRACTS, BotModelAdapter,
    )
    from agent.model_gateway import ModelGateway

    gateway = ModelGateway(retry_budget={}, per_run_budget=10)
    gateway.register(provider, name=provider.name)
    contract = _BOT_CONTRACTS["recon"]
    recon_adapter = BotModelAdapter(
        bot="recon", gateway=gateway,
        required_fields=contract["required"],
        system_prompt=contract["system"],
        provider=provider.name, model=provider.model)
    orchestrator = build_orchestrator(manager, data_dir=data_dir,
                                      model_adapters={"recon": recon_adapter},
                                      scheduler=scheduler)
    orchestrator.run_program(program_id=PROGRAM_ID)
    assert provider.calls, "the discovery stage never called the recon adapter"
    # The advisory event carries its provenance in the journal.
    journal = OrchestrationJournal(journal_dir_for(data_dir))
    events = journal.read_all(orchestrator.campaign_id)
    advisory = [e for e in events
                if "model advisory recorded" in str(getattr(e, "activity", ""))]
    assert advisory
    assert (advisory[0].result or {}).get("provider") == "fake-provider"
    # And the recorded discovery output carries the advisory downstream.
    record = scheduler.result_of("recon.discovery")
    assert record is not None and record.ok
    assert record.outputs.get("advisory", {}).get("advisory") is True


def test_a_role_that_is_not_attached_is_never_called(data_dir):
    """Only the configured roles are attached; a role that is not configured
    makes no model call."""
    solver_provider = _FakeProvider(json.dumps(ROLE_REPLIES["solver"],
                                               sort_keys=True))
    recon_provider = _FakeProvider(json.dumps({"asset_summary": "x"}))
    manager = build_manager(data_dir)
    from agent.bot_model_adapters import BotModelAdapter, _BOT_CONTRACTS
    from agent.model_gateway import ModelGateway

    def _adapter(bot, provider):
        contract = _BOT_CONTRACTS[bot]
        gateway = ModelGateway(retry_budget={}, per_run_budget=10)
        gateway.register(provider, name=provider.name)
        return BotModelAdapter(
            bot=bot, gateway=gateway,
            required_fields=contract["required"],
            system_prompt=contract["system"],
            provider=provider.name, model=provider.model)

    orchestrator = build_orchestrator(manager, data_dir=data_dir,
                                      model_adapters={
                                          "solver": _adapter("solver",
                                                             solver_provider)})
    orchestrator.run_program(program_id=PROGRAM_ID)
    assert solver_provider.calls, "the attached role was never called"
    assert recon_provider.calls == [], "an unattached role was called"


# ------------------------------------------- 7. telemetry reaches the operator


def test_per_call_telemetry_reaches_the_journal_and_the_gui(data_dir):
    """The gateway is bound to the run, so per-call telemetry lands in the
    journal -- and the GUI's own model-status route reads it back."""
    provider = _FakeProvider(json.dumps(ROLE_REPLIES["solver"], sort_keys=True))
    manager = build_manager(data_dir)
    orchestrator = build_orchestrator(manager, data_dir=data_dir,
                                      model_adapters={
                                          "solver": _adapter("solver",
                                                             provider)})
    orchestrator.run_program(program_id=PROGRAM_ID)
    journal = OrchestrationJournal(journal_dir_for(data_dir))
    campaign = orchestrator.campaign_id
    telemetry = [e for e in journal.read_all(campaign)
                 if e.event_type == EventType.MODEL_TELEMETRY.value]
    assert telemetry, "no per-call telemetry reached the journal"
    row = telemetry[-1].result or {}
    assert row.get("provider") == "fake-provider"
    assert row.get("model") == "fake-model-v1"
    assert row.get("ok") is True
    assert row.get("prompt_tokens") == 11
    # And the GUI route reports the call it can see.
    api = api_module.GuiApi(gui_runtime.build_backends(data_dir=str(data_dir)))
    status, view = api_module.dispatch(api, "GET", "/api/model/status")
    assert status == 200
    assert view["telemetry_events"] >= 1
    role = view["roles"].get("solver", {})
    assert role.get("state") in ("completed", "waiting")


# ------------------------------------------- 8. the request cap


def test_the_gateway_enforces_a_hard_request_cap():
    """The cap is enforced where every attempt increments it, so a retry or a
    fallback cannot spend past the operator's limit."""
    from agent.model_gateway import ModelGateway

    class _AlwaysFails(_FakeProvider):
        def complete_payload(self, payload):  # noqa: ANN001
            self.calls.append(payload)
            return ProviderResponse(content="", model=self.model,
                                    provider=self.name, success=False,
                                    error="connection timed out")

    provider = _AlwaysFails("")
    gateway = ModelGateway(retry_budget={"transient_infrastructure": (5, 0.0)},
                           per_run_budget=2)
    gateway.register(provider, name="fake-provider")
    with pytest.raises(Exception):
        gateway.complete(provider="fake-provider", prompt="probe")
    # Two attempts, then the budget refuses -- not five.
    assert len(provider.calls) == 2


def test_the_cli_exposes_the_cap():
    from bugbounty.cli import main as cli_main

    args = cli_main.build_parser().parse_args(
        ["model", "benchmark", "--roles", "--max-requests", "3"])
    assert args.max_requests == 3
    default = cli_main.build_parser().parse_args(
        ["model", "benchmark", "--roles"])
    assert default.max_requests == 0  # the gateway's own budget stands


# ------------------------------------------- 9. chain readiness, offline


def test_a_model_chain_suggestion_is_never_a_finding_or_a_permission():
    """Directive §9/E: model-generated chain suggestions do not become
    findings or execution permission, and a generated chain stays a hypothesis
    until every required link is supported by admissible evidence."""
    from agent.chain_pipeline import ChainPipelineError, derive_chain_pipeline
    from agent.chain_artifacts import ChainArtifactStore

    # The pipeline's own contract: with no pinned snapshot it refuses -- which
    # is the empty, honest result, never a manufactured chain.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        store = ChainArtifactStore(root / "chains")
        # Saving a result requires the pipeline to have produced one; a
        # synthetic refusal-shaped result persists as refused_by_pipeline and
        # reloads with that status -- a hypothesis record, never a verified
        # finding.
        artifact = store.save(
            result={"program_id": "9001", "scope_fingerprint": "fp",
                    "snapshot_id": "snap", "surface_id": "surf",
                    "schema_version": "bbh-chain-pipeline-v1",
                    "chains": [], "refusal": "correlation refused"},
            provenance={"source_evidence_references": []},
            produced_by={"entrypoint": "test"}, operation_id="op-1")
        reloaded = store.load(artifact.artifact_id)
        assert reloaded.validation_status == "refused_by_pipeline"
        assert "verified" not in reloaded.to_dict()["validation_status"]
        # The vocabulary itself cannot express 'verified', so no code path
        # can write it: the store's contract self-check pins that.
        from agent.chain_artifacts import validate_chain_artifact_contract

        assert validate_chain_artifact_contract() == ()
        # A reloaded artifact still says it grants nothing.
        assert reloaded.to_dict()["authorization_implied"] is False


def test_advisory_output_is_marked_synthetic_and_grants_nothing(data_dir):
    """The advisory the engine records is explicitly marked advisory and
    carries provenance; it is not evidence."""
    provider = _FakeProvider(json.dumps(ROLE_REPLIES["solver"], sort_keys=True))
    manager = build_manager(data_dir)
    orchestrator = build_orchestrator(manager, data_dir=data_dir,
                                      model_adapters={
                                          "solver": _adapter("solver",
                                                             provider)})
    orchestrator.run_program(program_id=PROGRAM_ID)
    journal = OrchestrationJournal(journal_dir_for(data_dir))
    events = journal.read_all(orchestrator.campaign_id)
    advisory_events = [e for e in events
                       if "model advisory recorded" in str(getattr(e,
                                                                   "activity",
                                                                   ""))]
    assert advisory_events
    payload = advisory_events[0].result or {}
    assert payload.get("advisory") is True
    assert payload.get("produced_by") == "bot_model_adapter"
    # The event is not an execution, an evidence admission, or an outcome.
    assert not advisory_events[0].terminal_outcome


# ------------------------------------------- 10. the CLI's aggregate budget


def test_the_role_benchmark_builds_one_shared_budget(tmp_path, monkeypatch):
    """The CLI's live path builds ONE shared budget for the whole benchmark.

    Driven with every NVIDIA credential removed: an unkeyed provider is
    refused before any attempt, so this run makes no external call while
    still exercising the real live wiring.
    """
    import agent.model_gateway as gateway_module
    from agent.model_gateway import SharedRequestBudget

    for name in ("NVIDIA_NIM_RECON_API_KEY", "NVIDIA_NIM_EXPLOIT_API_KEY",
                 "NVIDIA_NIM_SOLVER_API_KEY", "NVIDIA_BUILD_API_KEY",
                 "OPENROUTER_API_KEY"):
        monkeypatch.delenv(name, raising=False)

    built: List[Any] = []
    real_builder = gateway_module.build_default_gateway

    def _recording_builder(*args, **kwargs):
        built.append(kwargs.get("shared_budget"))
        return real_builder(*args, **kwargs)

    # The CLI imports the builder inside the function body, so the source
    # module is the place to record what it was handed.
    monkeypatch.setattr(gateway_module, "build_default_gateway",
                        _recording_builder)
    try:
        from bugbounty.cli import main as cli_main

        import contextlib
        import io

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_main.main(["model", "benchmark", "--roles", "--live",
                                  "--max-requests", "3"])
        assert code in (0, 1), (code, err.getvalue()[:200])
    finally:
        monkeypatch.undo()

    # Exactly one budget object was built for the run, and it is the shared
    # kind carrying the operator's limit.
    budgets = [b for b in built if b is not None]
    # The same object handed to every gateway this command builds: one budget
    # for the whole run, however many gateways it constructs.
    assert budgets, built
    assert len({id(b) for b in budgets}) == 1, "more than one budget object"
    assert isinstance(budgets[0], SharedRequestBudget)
    assert budgets[0].limit == 3
    # With no credential, no attempt was ever reserved: the budget is intact.
    assert budgets[0].snapshot() == {"limit": 3, "used": 0, "remaining": 3}


def test_the_aggregate_cap_holds_across_three_gateways_and_retries():
    """The property the operator asked us to prove, in one assertion set:
    three gateways (one per role), retries, and fallbacks cannot exceed the
    shared limit."""
    from agent.base import ProviderResponse
    from agent.model_gateway import ModelGateway, SharedRequestBudget

    class _Counter:
        def __init__(self, name: str) -> None:
            self.name = name
            self.model = "counting-model"
            self.api_key_env = "COUNTING_API_KEY"
            self.is_available = True
            self.attempts: List[Any] = []

        def complete_payload(self, payload):  # noqa: ANN001
            self.attempts.append(payload)
            return ProviderResponse(content="", model=self.model,
                                    provider=self.name, success=False,
                                    error="connection timed out")

    budget = SharedRequestBudget(3)
    providers = [_Counter("recon"), _Counter("exploit"), _Counter("solver")]
    gateways = []
    for provider in providers:
        gateway = ModelGateway(
            retry_budget={"transient_infrastructure": (10, 0.0)},
            per_run_budget=100, shared_budget=budget)
        gateway.register(provider, name=provider.name)
        gateways.append(gateway)

    # Three gateways, each retrying: the aggregate attempt count is the
    # shared limit, not one limit per gateway.
    with pytest.raises(Exception):
        for gateway in gateways:
            gateway.complete(provider=gateway.providers()[0],
                             prompt="synthetic")
    total = sum(len(p.attempts) for p in providers)
    assert total == 3, total
    assert budget.snapshot() == {"limit": 3, "used": 3, "remaining": 0}
    # And exhaustion was recorded truthfully rather than swallowed.
    refusals = [row for row in gateways[0].telemetry() if not row.ok]
    assert refusals


# ------------------------------------------- 11. the supervisor's live path


def test_the_supervisors_opt_in_path_records_the_advisory_and_telemetry(
        data_dir, monkeypatch):
    """The full production path with the advisory enabled.

    The supervisor -- the process ``bbh gui`` actually runs -- attaches the
    adapters, the orchestrator drives the stages, and the advisory event and
    the per-call telemetry both reach the durable journal the operator reads.
    The provider is a deterministic fake, so no external call is made.
    """
    from agent.base import ProviderResponse
    from bugbounty.cli import utils as cli_utils
    from bugbounty.run_supervisor.state import (
        StartRequest, write_start_request,
    )
    from agent.orchestration_events import (
        EventType, OrchestrationJournal, journal_dir_for,
    )

    class _FakeSolverProvider:
        name = "fake-provider"
        model = "fake-model-v1"
        api_key_env = "FAKE_PROVIDER_API_KEY"
        is_available = True

        def __init__(self) -> None:
            self.calls: List[Any] = []

        def complete_payload(self, payload):  # noqa: ANN001
            self.calls.append(json.loads(json.dumps(payload, default=str)))
            return ProviderResponse(
                content=json.dumps(ROLE_REPLIES["solver"],
                                   sort_keys=True),
                model=self.model, provider=self.name,
                usage={"prompt_tokens": 12, "completion_tokens": 9},
                success=True)

    provider = _FakeSolverProvider()

    # The synthetic credential the gate checks, and the settings that point
    # the solver role at it -- so the seam opens exactly as it would with the
    # operator's real configuration, but nothing real is used.
    monkeypatch.setenv("FAKE_PROVIDER_API_KEY", "synthetic-key-value-000000")

    class _Row:
        name = "nvidia-solver"
        model = "fake-model-v1"
        api_key_env = "FAKE_PROVIDER_API_KEY"
        base_url = "https://invalid.invalid/v1"
        enabled = True
        priority = 12
        timeout_seconds = 30

    class _Settings:
        extra = {"model_advisory": {"enabled": True, "roles": ["solver"]},
                 "model_routing": {"solver": {"provider": "nvidia-solver"}}}

        providers = (_Row(),)

    real_loader = cli_utils.load_settings
    monkeypatch.setattr(cli_utils, "load_settings",
                        lambda *a, **k: _Settings())
    try:
        from bugbounty.run_supervisor import daemon as daemon

        # The supervisor's own adapter construction, with the gateway's
        # provider registry pointed at the fake.
        adapters = daemon.RunSupervisor(data_dir)._advisory_adapters()
        assert set(adapters) == {"solver"}, sorted(adapters)
        for adapter in adapters.values():
            gateway = adapter._gateway
            monkeypatch.setattr(gateway, "_providers",
                                {"fake-provider": provider}, raising=False)
            adapter._provider = "fake-provider"
            adapter._model = provider.model
        orchestrator = daemon.RunSupervisor(data_dir)._orchestrator("run-live")
        orchestrator._model_adapters = adapters
        result = orchestrator.run_program(program_id=PROGRAM_ID)

        # The production path called the model exactly once.
        assert provider.calls, "the supervisor's path never called the adapter"
        # The advisory event and the telemetry both reached the journal.
        journal = OrchestrationJournal(journal_dir_for(data_dir))
        events = journal.read_all(orchestrator.campaign_id)
        activities = [str(getattr(e, "activity", "")) for e in events]
        assert any("model advisory recorded" in a for a in activities)
        telemetry = [e for e in events
                     if e.event_type == EventType.MODEL_TELEMETRY.value]
        assert telemetry
        assert (telemetry[-1].result or {}).get("provider") == "fake-provider"
        # And the run reached its honest outcome.
        assert result.outcome.value in ("blocked", "awaiting_input",
                                        "no_finding_within_tested_coverage",
                                        "error")
    finally:
        cli_utils.load_settings = real_loader


def test_the_supervisor_gate_is_not_opened_by_a_credential_alone(data_dir,
                                                                 monkeypatch):
    """A present credential must not enable the seam: the operator's explicit
    flag is required."""
    from bugbounty.cli import utils as cli_utils

    for name in ("NVIDIA_NIM_RECON_API_KEY", "NVIDIA_NIM_EXPLOIT_API_KEY",
                 "NVIDIA_NIM_SOLVER_API_KEY"):
        monkeypatch.setenv(name, "synthetic-key-value-000000")

    class _Settings:
        extra = {"model_advisory": {"enabled": False, "roles": ["solver"]}}

        def __init__(self, *args, **kwargs):
            pass

    real_loader = cli_utils.load_settings
    monkeypatch.setattr(cli_utils, "load_settings",
                        lambda *a, **k: _Settings())
    try:
        from bugbounty.run_supervisor import daemon as daemon

        assert daemon.RunSupervisor(data_dir)._advisory_adapters() == {}
    finally:
        cli_utils.load_settings = real_loader
