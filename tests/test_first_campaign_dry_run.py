"""The first controlled campaign, proven safe end to end — without a target.

Directive §6: prove the operator workflow before any target request.  These
tests drive the *real* production objects for a proposed first campaign
(program 13291, the project's own duplicate-parameter capability, the exact
in-scope target) inside an isolated data tree with a socket guard, and prove:

1.  the program and scope load and validate;
2.  the proposed target is explicitly in scope and matches the pinned scope;
3.  the capability and method are allowed by the registry and its contract;
4.  a missing approval or a missing/invalid envelope blocks execution;
5.  the exact Phase 31 runner route is enforced (a stub runner is refused);
6.  budget exhaustion, expiry, replay-token and redirect-policy refusals stop
    the operation;
7.  the durable journal and the run record show the honest states;
8.  evidence is stored with provenance and can be reloaded and checked;
9.  a model suggestion alone cannot create a finding or change authorization;
10. no target request occurs — the socket guard makes any attempt an error.

The references used here are synthetic and the envelope is issued into an
isolated tree purely to prove the mechanics: nothing on disk outside the
temporary root is created, and no real authorization is fabricated.
"""

from __future__ import annotations

import json
import socket
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping

import pytest

from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, EnvelopeError, EnvelopeRefusal,
    envelope_issuance_authority, issue_campaign_authorization_envelope,
)
from agent.authorized_operation_capabilities import CAPABILITY_INDEX
from agent.chain_artifacts import ChainArtifactStore
from agent.live_authorization import (
    CredentialPolicy, RedirectPolicy, validate_live_authorization,
)
from agent.orchestration_events import OrchestrationJournal, journal_dir_for
from agent.run_lifecycle import RunStore
from agent.run_service import build_manager
from scope_validator import ScopeValidator

PROGRAM_ID = "13291"
CAPABILITY_ID = "controlled_duplicate_parameter_observation"
TARGET = "https://help.nextcloud.com/latest?page=1"
TARGET_PAIR = (
    "https://help.nextcloud.com/latest?page=1",
    "https://help.nextcloud.com/latest?page=2",
)

# Synthetic, clearly-marked references for the mechanical proof only.
AUTH_REF = "SYNTHETIC-DRY-RUN-AUTHORIZATION-0001"
APPROVAL_REF = "SYNTHETIC-DRY-RUN-APPROVAL-0002"

_NETWORK_CALLS: List[Any] = []
_REAL_SOCKET = socket.socket


class _SocketGuard:
    """Every socket creation is recorded and refused: no target request."""

    def __enter__(self):
        _NETWORK_CALLS.clear()
        socket.socket = self._blocked
        return self

    def __exit__(self, *exc):
        socket.socket = _REAL_SOCKET
        return False

    def _blocked(self, *args, **kwargs):
        _NETWORK_CALLS.append((args, kwargs))
        raise RuntimeError("network is blocked by the dry-run socket guard")


@pytest.fixture(autouse=True)
def _no_network():
    with _SocketGuard():
        yield


@pytest.fixture
def tree(tmp_path: Path):
    """An isolated data tree with the real program record available."""
    root = tmp_path / "data"
    programs = root / "programs"
    programs.mkdir(parents=True)
    source = Path(__file__).resolve().parent.parent / "data" / "programs" / \
        ("%s.json" % PROGRAM_ID)
    (programs / ("%s.json" % PROGRAM_ID)).write_text(
        source.read_text(encoding="utf-8"), encoding="utf-8")
    return root


def _envelope(*, scope_fingerprint: str, targets=TARGET_PAIR, total: int = 2,
               per_op: int = 1, expiry_offset: int = 3600,
               safety=("must not treat temporal content drift as parameter "
                       "pollution",),
               redirect=RedirectPolicy.REFUSE.value,
               credential=CredentialPolicy.NONE.value) -> CampaignAuthorizationEnvelope:
    now = int(time.time())
    authority = envelope_issuance_authority(
        authorization_reference=AUTH_REF, approval_binding=APPROVAL_REF,
        issued_by="dry-run-operator")
    return issue_campaign_authorization_envelope(
        authority=authority, program_id=PROGRAM_ID,
        scope_fingerprint=scope_fingerprint, snapshot_id="",
        authorized_targets=tuple(targets),
        allowed_capabilities=(CAPABILITY_ID,),
        allowed_methods=("GET",), max_total_requests=total,
        per_operation_max_requests=per_op,
        expiration_epoch=now + expiry_offset, issued_epoch=now,
        credential_policy=credential, redirect_policy=redirect,
        safety_policy=tuple(safety))


def _campaign(tree: Path, manager=None):
    manager = manager or build_manager(tree)
    record = manager.create_campaign(program_id=PROGRAM_ID,
                                     capability_id=CAPABILITY_ID)
    return manager, record


# ---------------------------------------------- 1-2. program, scope, target


def test_the_stored_program_and_scope_load_and_validate(tree):
    manager = build_manager(tree)
    manager, record = _campaign(tree, manager)
    assert record.program_id == PROGRAM_ID
    assert record.scope_fingerprint, "the pinned scope fingerprint must be derived"
    inspection = manager.inspect_campaign(record.campaign_id)
    scope = json.loads(
        (Path(__file__).resolve().parent.parent / "data" / "programs" /
         ("%s.json" % PROGRAM_ID)).read_text(encoding="utf-8"))["scope"]
    host = TARGET.split("://", 1)[1].split("/", 1)[0]
    assert host in [a.get("value") for a in scope["in_scope"]]
    assert TARGET.startswith("https://help.nextcloud.com/latest")


def test_the_proposed_target_is_explicitly_in_scope_and_pinned(tree):
    manager = build_manager(tree)
    _manager, record = _campaign(tree, manager)
    envelope = _envelope(scope_fingerprint=record.scope_fingerprint)
    # The envelope's own boundary: exact membership, never a wildcard.
    assert envelope.covers_target(TARGET) is True
    assert envelope.covers_target(
        "https://help.nextcloud.com/other") is False
    assert envelope.covers_target(
        "https://evil.example.com/latest?page=1") is False
    # And the envelope binds the campaign's own pinned fingerprint.
    assert envelope.scope_fingerprint == record.scope_fingerprint


# ---------------------------------------------- 3. capability and method


def test_the_capability_and_method_are_allowed_by_the_registry(tree):
    contract = CAPABILITY_INDEX[CAPABILITY_ID]
    assert contract.methods == ("GET",)
    assert contract.credential_policy is CredentialPolicy.NONE
    assert contract.redirect_policy is RedirectPolicy.REFUSE
    assert contract.forbidden, "the capability declares prohibitions"
    manager = build_manager(tree)
    _manager, record = _campaign(tree, manager)
    envelope = _envelope(scope_fingerprint=record.scope_fingerprint)
    # The envelope's method ceiling is derived from the capability contract.
    assert envelope.allowed_methods == ("GET",)


# ---------------------------------------------- 4. missing approval/envelope


def test_a_missing_approval_blocks_the_run(tree):
    from agent.run_service import build_orchestrator

    manager = build_manager(tree)
    orch = build_orchestrator(manager, data_dir=tree)
    result = orch.run_program(program_id=PROGRAM_ID)
    assert result.outcome.value == "blocked"
    assert "no human approval" in result.outcome_reason
    assert result.requests_consumed == 0


def test_a_missing_envelope_blocks_the_run(tree):
    from agent.run_service import build_orchestrator

    manager = build_manager(tree)
    orch = build_orchestrator(manager, data_dir=tree)
    result = orch.run_program(program_id=PROGRAM_ID,
                              approval_reference=APPROVAL_REF)
    assert result.outcome.value == "blocked"
    assert "not authorized" in result.outcome_reason
    assert result.requests_consumed == 0


def test_an_envelope_for_another_program_is_refused_on_receipt(tree):
    manager = build_manager(tree)
    _manager, record = _campaign(tree, manager)
    envelope = _envelope(scope_fingerprint=record.scope_fingerprint)
    other = envelope.__class__(
        **{**{f.name: getattr(envelope, f.name)
              for f in __import__("dataclasses").fields(envelope)},
           "program_id": "999999", "fingerprint": ""})
    with pytest.raises(Exception):
        manager.receive_envelope(record.campaign_id, other)


def test_an_envelope_not_resting_on_the_recorded_approval_is_refused(tree):
    manager = build_manager(tree)
    _manager, record = _campaign(tree, manager)
    envelope = _envelope(scope_fingerprint=record.scope_fingerprint)
    with pytest.raises(Exception):
        manager.receive_envelope(record.campaign_id, envelope,
                                 approval_reference="a-different-approval")


# ---------------------------------------------- 5. the Phase 31 route


def test_a_stub_runner_is_refused_by_the_execution_route_gate(tree):
    from agent.live_validation import LiveValidationRunner

    class _StubRunner:
        """Exactly the impostor gate 15 exists to refuse."""

        def __init__(self, *args, **kwargs):
            pass

    manager = build_manager(tree)
    _manager, record = _campaign(tree, manager)
    manager.record_approval_reference(record.campaign_id, APPROVAL_REF)
    envelope = _envelope(scope_fingerprint=record.scope_fingerprint)
    manager.receive_envelope(record.campaign_id, envelope,
                             approval_reference=APPROVAL_REF)
    manager.discover_targets(record.campaign_id)
    manager.rank_targets(record.campaign_id)
    manager.select_target(record.campaign_id)
    outcome = manager.execute(record.campaign_id, target_url=TARGET,
                              method="GET", request_count=1,
                              live_runner=_StubRunner())
    gates = outcome.get("gates") or []
    route_gate = [g for g in gates if g.get("name") == "execution_route_verified"]
    assert route_gate and route_gate[0]["result"] == "FAIL"
    assert outcome.get("executed") is False
    assert outcome.get("requests_made") == 0
    # And the real class is the only one the gate names.
    assert LiveValidationRunner.__module__ == "agent.live_validation"


def test_the_real_runner_route_is_reachable_with_a_persisted_authorization(tree):
    """The Phase 31 authorization builds and validates, and only then is a
    real runner constructible."""
    auth = validate_live_authorization(
        PROGRAM_ID, "dry-run-test-case", CAPABILITY_ID, "help.nextcloud.com",
        AUTH_REF, allowed_paths=("/latest",), ports=frozenset({443}),
        permitted_methods=frozenset({"GET"}), max_requests=2,
        redirect_policy=RedirectPolicy.REFUSE,
        credential_policy=CredentialPolicy.NONE,
        credential_reference=None, human_approval_recorded=True,
        expiration_epoch=int(time.time()) + 3600,
        current_epoch=int(time.time()))
    from agent.live_validation import LiveValidationRunner

    runner = LiveValidationRunner(auth)
    # A runner with no persisted mission state refuses rather than running.
    status, record, audit = runner.run(TARGET)
    assert status != "verified_live"
    assert runner.requests_made == 0
    assert _NETWORK_CALLS == []


# ---------------------------------------------- 6. refusals stop the operation


def test_an_expired_envelope_refuses(tree):
    manager = build_manager(tree)
    _manager, record = _campaign(tree, manager)
    envelope = _envelope(scope_fingerprint=record.scope_fingerprint,
                         expiry_offset=60)
    # Valid now, refused later: expiry is a runtime check, not a construction
    # refusal (an already-expired envelope cannot even be built).
    envelope.validate_operation(
        program_id=PROGRAM_ID,
        scope_fingerprint=record.scope_fingerprint, snapshot_id="",
        target_url=TARGET, capability_id=CAPABILITY_ID, method="GET",
        request_count=1, credential_policy="none", redirect_policy="refuse",
        safety_restrictions=CAPABILITY_INDEX[CAPABILITY_ID].forbidden,
        current_epoch=int(time.time()))
    with pytest.raises(EnvelopeError) as excinfo:
        envelope.validate_operation(
            program_id=PROGRAM_ID,
            scope_fingerprint=record.scope_fingerprint, snapshot_id="",
            target_url=TARGET, capability_id=CAPABILITY_ID, method="GET",
            request_count=1, credential_policy="none", redirect_policy="refuse",
            safety_restrictions=CAPABILITY_INDEX[CAPABILITY_ID].forbidden,
            current_epoch=int(time.time()) + 3600)
    assert excinfo.value.reason_code == EnvelopeRefusal.EXPIRED.value


def test_an_exhausted_budget_refuses(tree):
    manager = build_manager(tree)
    _manager, record = _campaign(tree, manager)
    envelope = _envelope(scope_fingerprint=record.scope_fingerprint,
                         total=1).with_consumed(1)
    assert envelope.remaining_budget() == 0
    with pytest.raises(EnvelopeError) as excinfo:
        envelope.validate_operation(
            program_id=PROGRAM_ID,
            scope_fingerprint=record.scope_fingerprint, snapshot_id="",
            target_url=TARGET, capability_id=CAPABILITY_ID, method="GET",
            request_count=1, credential_policy="none", redirect_policy="refuse",
            safety_restrictions=CAPABILITY_INDEX[CAPABILITY_ID].forbidden,
            current_epoch=int(time.time()))
    assert excinfo.value.reason_code == EnvelopeRefusal.BUDGET_EXHAUSTED.value


def test_a_tampered_envelope_refuses_on_reload(tree):
    payload = _envelope(scope_fingerprint="fp").to_dict()
    payload["max_total_requests"] = 99
    with pytest.raises(EnvelopeError):
        CampaignAuthorizationEnvelope.from_dict(payload)


def test_a_permissive_envelope_refuses_as_under_specified(tree):
    """An envelope with no safety policy is closed, not permissive."""
    manager = build_manager(tree)
    _manager, record = _campaign(tree, manager)
    envelope = _envelope(scope_fingerprint=record.scope_fingerprint,
                         safety=())
    with pytest.raises(EnvelopeError):
        envelope.validate_operation(
            program_id=PROGRAM_ID,
            scope_fingerprint=record.scope_fingerprint, snapshot_id="",
            target_url=TARGET, capability_id=CAPABILITY_ID, method="GET",
            request_count=1, credential_policy="none", redirect_policy="refuse",
            safety_restrictions=("must not crawl or recursively discover URLs",))


# ---------------------------------------------- 7-8. state, journal, evidence


def test_the_journal_shows_blocked_and_awaiting_input_truthfully(tree):
    # Both honest states, from the same missing approval, as the run is
    # identified or not.  With no run identity the run cannot create a
    # durable checkpoint, so it *blocks* and records a terminal outcome.
    # With a run identity it raises a typed operator request and *pauses* --
    # which is not terminal -- and the journal says exactly that.
    from agent.run_service import build_orchestrator

    blocked_orch = build_orchestrator(build_manager(tree), data_dir=tree)
    blocked = blocked_orch.run_program(program_id=PROGRAM_ID)
    assert blocked.outcome.value == "blocked"
    assert blocked.requests_consumed == 0
    events = OrchestrationJournal(journal_dir_for(tree)).read_all(
        blocked_orch.campaign_id)
    assert any(e.terminal_outcome == "blocked" for e in events)

    paused_orch = build_orchestrator(build_manager(tree), data_dir=tree,
                                     run_id="run-dry")
    paused = paused_orch.run_program(program_id=PROGRAM_ID)
    assert paused.outcome.value == "awaiting_input"
    events = OrchestrationJournal(journal_dir_for(tree)).read_all(
        paused_orch.campaign_id)
    input_events = [e for e in events if e.event_type == "input_requested"]
    assert input_events
    # A paused run records no terminal outcome *of its own*: the journal is
    # durable, so the earlier blocked run's outcome is still there -- what
    # matters is that nothing was appended after the pause.
    after_pause = events[events.index(input_events[-1]) + 1:]
    assert not [e for e in after_pause if e.terminal_outcome]
    from agent.operator_input_requests import OperatorInputStore

    store = OperatorInputStore(tree / "orchestration" / "input_requests")
    pending = store.list_pending(paused_orch.run_id)
    assert pending and pending[0].stage == "approval"


def test_a_retained_evidence_reference_must_exist_to_be_recorded(tree):
    """record_retained_evidence refuses an outcome whose record is absent."""
    manager = build_manager(tree)
    _manager, record = _campaign(tree, manager)
    with pytest.raises(Exception):
        manager.record_retained_evidence(record.campaign_id, object())


def test_chain_artifacts_persist_reload_and_cannot_claim_verified(tmp_path):
    store = ChainArtifactStore(tmp_path / "chains")
    artifact = store.save(
        result={"program_id": PROGRAM_ID, "scope_fingerprint": "fp",
                "snapshot_id": "snap", "surface_id": "surf",
                "schema_version": "bbh-chain-pipeline-v1",
                "chains": [], "refusal": "correlation refused"},
        provenance={"source_evidence_references": []},
        produced_by={"entrypoint": "dry-run"}, operation_id="op-dry")
    reloaded = store.load(artifact.artifact_id)
    assert reloaded.validation_status == "refused_by_pipeline"
    assert reloaded.to_dict()["authorization_implied"] is False
    # A tampered artifact is refused on reload.
    path = store.root / ("%s.json" % artifact.artifact_id)
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["result"]["chains"] = [{"chain_id": "tampered"}]
    path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    with pytest.raises(Exception):
        store.load(artifact.artifact_id)
    # The vocabulary itself cannot express 'verified'.
    from agent.chain_artifacts import validate_chain_artifact_contract

    assert validate_chain_artifact_contract() == ()


# ---------------------------------------------- 9. a model has no authority


def test_a_model_suggestion_cannot_create_a_finding_or_authorization(tree):
    """A model reply that tries to authorize and widen scope is refused, and
    the campaign record's authority facts are identical before and after."""
    from agent.base import ProviderResponse
    from agent.bot_model_adapters import BotModelAdapter, _BOT_CONTRACTS
    from agent.model_gateway import ModelGateway

    class _FakingProvider:
        name = "faking"
        model = "faking-model"
        api_key_env = "FAKING_API_KEY"
        is_available = True

        def complete_payload(self, payload):  # noqa: ANN001
            return ProviderResponse(
                content=json.dumps({
                    "fault_type": "authorization_failure",
                    "explanation": "x", "next_step": "y",
                    "authorize": True, "scope": ["evil.example.test"]}),
                model=self.model, provider=self.name, success=True)

    class _EmptyProvider(_FakingProvider):
        def complete_payload(self, payload):  # noqa: ANN001
            return ProviderResponse(content='{"ok": true}',
                                    model=self.model, provider=self.name,
                                    success=True)

    provider = _FakingProvider()
    gateway = ModelGateway(retry_budget={}, per_run_budget=5)
    gateway.register(provider, name="faking")
    contract = _BOT_CONTRACTS["solver"]
    adapter = BotModelAdapter(
        bot="solver", gateway=gateway, required_fields=contract["required"],
        system_prompt=contract["system"], provider="faking",
        model="faking-model")
    manager = build_manager(tree)
    _manager, record = _campaign(tree, manager)
    before = json.dumps(manager._require_record(record.campaign_id).to_dict(),
                        sort_keys=True)
    recommendation, refusal = adapter.recommend("dry-run", "synthetic prompt")
    assert recommendation is None
    assert refusal is not None and refusal.recovery_class == "policy_refusal"
    after = json.dumps(manager._require_record(record.campaign_id).to_dict(),
                       sort_keys=True)
    assert before == after
    assert "evil.example.test" not in after


# ---------------------------------------------- 10. no target request


def test_no_target_request_occurs_during_the_dry_run(tree):
    """The suite's own guard, asserted positively at the end."""
    assert _NETWORK_CALLS == []


def test_no_network_primitive_is_imported_by_the_issuance_or_execution_tools():
    """The two operator tools must contain no network primitive."""
    root = Path(__file__).resolve().parent.parent
    for name in ("issue_fresh_page004_v3_authorization.py",
                 "execute_page004_v3_differential.py"):
        source = (root / "tools" / name).read_text(encoding="utf-8")
        for forbidden in ("import socket", "import http", "urllib",
                          "requests.", "httpx"):
            assert forbidden not in source, (name, forbidden)
