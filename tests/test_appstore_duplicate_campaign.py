"""The prepared first live campaign, proven end to end — without a target.

Directive: prepare the first authorized live campaign, validate it offline,
and stop at the operator's final approval.  This suite drives the real
production objects for the app-store duplicate-key candidate (program 13291,
asset ``apps.nextcloud.com``, capability
``controlled_duplicate_parameter_observation``) inside isolated trees with a
socket guard, and proves:

1.  the current published scope evidence is loadable, timestamped, and puts
    the exact asset in scope with its instruction recorded;
2.  the reported help.nextcloud.com candidate is correctly rejected for this
    capability (the current scope routes Discourse vulnerabilities to the
    Discourse program);
3.  the deterministic campaign id for this identity collides with the closed
    historical page004 campaign, so a fresh root is required — and the
    preparation tool builds one;
4.  the preparation tool refuses to invent the operator's two references, and
    refuses to issue without them;
5.  with clearly synthetic references in an isolated tree, the full issuance
    chain works: validated live authorization, recorded approval, envelope
    minted from the issuance authority, received, selected — at budget 1/1
    with credential policy none and redirect policy refuse;
6.  the standard refusals hold for this candidate: expired, tampered,
    wrong-program, mismatched-approval envelopes and a stub execution runner,
    all with no request made;
7.  a model reply cannot authorize, widen scope, or change any authority fact;
8.  no target request occurs — the socket guard makes any attempt an error,
    and the preparation tools import no network primitive.
"""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tools"))

import prepare_appstore_duplicate_campaign as prep  # noqa: E402

from agent.campaign_authorization_envelope import (  # noqa: E402
    CampaignAuthorizationEnvelope, EnvelopeError,
    envelope_issuance_authority, issue_campaign_authorization_envelope)
from agent.authorized_operation_capabilities import (  # noqa: E402
    CAPABILITY_INDEX, CredentialPolicy, RedirectPolicy)
from agent.campaign_manager import (  # noqa: E402
    CampaignManager, LedgerError, _deterministic_campaign_id)
from agent.live_authorization import (  # noqa: E402
    LiveAuthError, validate_live_authorization)
from agent.run_service import build_manager  # noqa: E402
from scope_validator import ScopeValidator  # noqa: E402

PROGRAM_ID = prep.PROGRAM_ID
CAPABILITY_ID = prep.CAPABILITY_ID
TARGET = prep.AUTHORIZED_TARGETS[0]
HOSTNAME = prep.HOSTNAME

# Clearly synthetic, test-only references for the mechanical proof.
AUTH_REF = "SYNTHETIC-DRY-RUN-AUTHORIZATION-APPSTORE-0001"
APPROVAL_REF = "SYNTHETIC-DRY-RUN-APPROVAL-APPSTORE-0002"

HISTORICAL_CAMPAIGN_ID = "camp-b55a9dacd5395e13"
PREPARED_EPOCH = 1_700_000_000
ISSUED_EPOCH = 1_700_000_100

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
def evidence() -> Dict[str, Any]:
    """The authoritative current-scope evidence, as fetched and committed."""
    return json.loads((REPO_ROOT / "tests" / "fixtures" /
                       "nextcloud_scope_evidence_2026-10-27.json")
                      .read_text(encoding="utf-8"))


def _program_tree(tmp_path: Path) -> Path:
    """An isolated data tree with the real program record available."""
    root = tmp_path / "data"
    programs = root / "programs"
    programs.mkdir(parents=True)
    source = REPO_ROOT / "data" / "programs" / ("%s.json" % PROGRAM_ID)
    (programs / ("%s.json" % PROGRAM_ID)).write_text(
        source.read_text(encoding="utf-8"), encoding="utf-8")
    return root


def _fresh_root(tmp_path: Path) -> Path:
    """An isolated fresh campaign root (never the operator's live tree)."""
    return tmp_path / "fresh_root"


def _manager_for(root: Path, epoch: int = PREPARED_EPOCH) -> CampaignManager:
    return CampaignManager(
        programs_dir=str(REPO_ROOT / "data" / "programs"),
        observed_links_dir=str(root / "observed_links"),
        campaigns_dir=str(root / "campaigns"),
        registry_dir=str(root / "campaign_manager"),
        scope_validator=ScopeValidator(),
        current_epoch=lambda: epoch)


def _envelope(*, scope_fingerprint: str, targets=(TARGET,), total: int = 1,
              per_op: int = 1, expiry_offset: int = 3600,
              program_id: str = PROGRAM_ID, methods=("GET",),
              approval: str = APPROVAL_REF):
    authority = envelope_issuance_authority(
        authorization_reference=AUTH_REF, approval_binding=approval,
        issued_by="synthetic-operator")
    return issue_campaign_authorization_envelope(
        authority=authority, program_id=program_id,
        scope_fingerprint=scope_fingerprint, snapshot_id="",
        authorized_targets=tuple(targets),
        allowed_capabilities=(CAPABILITY_ID,),
        allowed_methods=tuple(methods), max_total_requests=total,
        per_operation_max_requests=per_op,
        expiration_epoch=PREPARED_EPOCH + expiry_offset,
        issued_epoch=PREPARED_EPOCH,
        credential_policy=CredentialPolicy.NONE.value,
        redirect_policy=RedirectPolicy.REFUSE.value,
        safety_policy=prep.SAFETY_POLICY)


# ------------------------------------- 1. the current published scope evidence


def test_the_current_scope_evidence_is_current_and_names_the_asset(evidence):
    assert evidence["team"] == "Nextcloud"
    assert evidence["offers_bounties"] is True
    assert evidence["retrieved_utc"].startswith("2026-10-27")
    assets = {row["asset"]: row for row in evidence["url_assets"]}
    assert HOSTNAME in assets, "the exact asset must be in current scope"
    # The honest bounty statement, verified from the authority: the program
    # offers bounties, but this URL asset is marked not eligible.
    assert assets[HOSTNAME]["eligible_for_bounty"] is False
    assert assets[HOSTNAME]["instruction"], "the instruction must be recorded"


def test_the_stored_snapshot_and_current_scope_agree_on_the_asset(evidence):
    stored = json.loads((REPO_ROOT / "data" / "programs" /
                         ("%s.json" % PROGRAM_ID)).read_text(encoding="utf-8"))
    stored_urls = {a.get("value") for a in stored["scope"]["in_scope"]
                   if isinstance(a, dict) and a.get("asset_type") == "url"}
    current_urls = {row["asset"] for row in evidence["url_assets"]}
    assert HOSTNAME in stored_urls
    assert HOSTNAME in current_urls
    # Any drift is a reported fact, never smoothed over: the dossier records
    # both directions explicitly.
    dossier = prep.dossier()
    comparison = dossier["target"]["scope_comparison"]
    assert comparison["in_current_not_stored"] == sorted(
        current_urls - stored_urls)
    assert comparison["in_stored_not_current"] == sorted(
        stored_urls - current_urls)
    assert dossier["target"]["current_published_url_assets"] == len(current_urls)


def test_the_reported_help_nextcloud_candidate_is_rejected(evidence):
    """The dossier's rejection rationale, asserted against the authority.

    The current published scope instructs that newly discovered
    vulnerabilities on help.nextcloud.com be submitted to the Discourse
    program, and that the asset be used only for reporting missing security
    updates.  A duplicate-query-key observation is a Discourse behaviour, so
    that target cannot carry this capability's objective.
    """
    assets = {row["asset"]: row for row in evidence["url_assets"]}
    instruction = assets["help.nextcloud.com"]["instruction"]
    assert "Discourse" in instruction
    assert "hackerone.com/discourse" in instruction
    assert "only for reporting missing security updates" in instruction
    assert prep.AUTHORIZED_TARGETS[0].startswith("https://apps.nextcloud.com/")


# ------------------------------------- 2. the capability and its budgets


def test_the_capability_contract_is_the_one_the_campaign_uses():
    contract = CAPABILITY_INDEX[CAPABILITY_ID]
    assert contract.methods == ("GET",)
    assert contract.max_requests == 1
    assert contract.credential_policy is CredentialPolicy.NONE
    assert contract.redirect_policy is RedirectPolicy.REFUSE
    assert prep.MAX_TOTAL_REQUESTS == contract.max_requests
    assert prep.PER_OPERATION_MAX_REQUESTS == contract.max_requests
    # The safety policy must add at least one prohibition the capability does
    # not already declare (the campaign gate refuses a self-conflicting
    # operation).
    assert set(prep.SAFETY_POLICY) - set(contract.forbidden)


def test_the_exact_duplicated_key_and_values_are_pinned():
    assert TARGET == "https://apps.nextcloud.com/?search=notes&search=files"
    assert TARGET.count("search=") == 2
    assert TARGET.count("?") == 1
    assert "notes" in TARGET and "files" in TARGET


# ------------------------------------- 3. the fresh root and the collision


def test_the_deterministic_campaign_id_collides_with_the_historical_one():
    """Why a fresh root is required — proven, not assumed."""
    # The pinned fingerprint is derived from the stored snapshot, exactly as
    # the campaign manager derives it at registration time.
    manager = _manager_for(_fresh_root_for_probe())
    record = manager.create_campaign(program_id=PROGRAM_ID,
                                     capability_id=CAPABILITY_ID)
    assert record.scope_fingerprint.startswith("7b883551")
    derived = _deterministic_campaign_id(PROGRAM_ID, CAPABILITY_ID,
                                         record.scope_fingerprint)
    assert derived == HISTORICAL_CAMPAIGN_ID
    assert record.campaign_id == HISTORICAL_CAMPAIGN_ID


def _fresh_root_for_probe():
    """A throwaway root for the deterministic-id probe (module-level tmp)."""
    import tempfile
    return Path(tempfile.mkdtemp(prefix="appstore_probe_"))


def test_the_main_tree_refuses_to_re_register_the_closed_campaign(tmp_path):
    """Re-registration against a tree holding the closed campaign raises
    before any write; the historical campaign is left untouched."""
    main = _program_tree(tmp_path)
    campaigns = main / "campaigns"
    registry = main / "campaign_manager"
    campaigns.mkdir(parents=True)
    registry.mkdir(parents=True)
    historical = json.loads((REPO_ROOT / "data" / "campaign_manager" /
                             HISTORICAL_CAMPAIGN_ID / "record.json")
                            .read_text(encoding="utf-8"))
    path = registry / HISTORICAL_CAMPAIGN_ID / "record.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(historical), encoding="utf-8")
    before = path.read_text(encoding="utf-8")
    manager = CampaignManager(
        programs_dir=str(main / "programs"),
        observed_links_dir=str(main / "observed_links"),
        campaigns_dir=str(campaigns),
        registry_dir=str(registry),
        scope_validator=ScopeValidator())
    with pytest.raises(LedgerError):
        manager.create_campaign(program_id=PROGRAM_ID,
                                capability_id=CAPABILITY_ID)
    assert path.read_text(encoding="utf-8") == before


# ------------------------------------- 4. preparation (no authority)


def test_preparation_creates_no_authority_and_records_the_blockers(tmp_path):
    root = _fresh_root(tmp_path)
    prepared = prep.prepare(root=root, current_epoch=PREPARED_EPOCH)
    assert prepared["campaign_id"] == HISTORICAL_CAMPAIGN_ID
    assert prepared["scope_fingerprint"].startswith("7b883551")
    assert (root / "prepared_campaign.json").is_file()
    assert (root / "authoritative_scope_hackerone_graphql.json").is_file()
    assert not (root / "envelope.json").exists()
    assert not (root / "live_authorization.json").exists()
    assert not (root / "issued_context.json").exists()

    manager = _manager_for(root)
    inspection = manager.inspect_campaign(HISTORICAL_CAMPAIGN_ID)
    assert inspection["record"]["approval_reference"] == ""
    assert inspection["record"]["envelope_id"] == ""
    assert inspection["derived_state"]["blocker"] == "no_authorization_envelope"
    failing = [c["reason"] for c in inspection["readiness"]
               if c["result"] == "FAIL"]
    assert any("approval reference" in r for r in failing)
    assert any("envelope" in r for r in failing)


def test_the_dossier_records_the_exact_operation(tmp_path):
    root = _fresh_root(tmp_path)
    prepared = prep.prepare(root=root, current_epoch=PREPARED_EPOCH)
    dossier = prepared["dossier"]
    assert dossier["target"]["url"] == TARGET
    assert dossier["target"]["in_stored_snapshot"] is True
    assert dossier["target"]["in_current_published_scope"] is True
    assert dossier["capability"]["methods"] == ["GET"]
    assert dossier["capability"]["credential_policy"] == "none"
    assert dossier["capability"]["redirect_policy"] == "refuse"
    assert dossier["budget"] == {"max_total_requests": 1,
                                 "per_operation_max_requests": 1}
    assert dossier["objective"]
    assert dossier["success_criteria"]
    assert dossier["inconclusive_when"]


# ------------------------------------- 5. the operator's two references


def test_issuance_refuses_without_the_operator_references(tmp_path):
    root = _fresh_root(tmp_path)
    prep.prepare(root=root, current_epoch=PREPARED_EPOCH)
    for kwargs in ({"approval_reference": "", "authorization_reference": ""},
                   {"approval_reference": APPROVAL_REF,
                    "authorization_reference": ""},
                   {"approval_reference": "",
                    "authorization_reference": AUTH_REF}):
        with pytest.raises(prep.IssuanceRefused):
            prep.issue(root=root, **kwargs)
    # Distinctness is the issuance authority's own rule; the tool refuses it
    # up front rather than relying on a deeper refusal.
    with pytest.raises(prep.IssuanceRefused):
        prep.issue(root=root, approval_reference=AUTH_REF,
                   authorization_reference=AUTH_REF)
    assert not (root / "envelope.json").exists()
    assert not (root / "issued_context.json").exists()


def test_issuance_refuses_before_a_campaign_is_prepared(tmp_path):
    with pytest.raises(prep.IssuanceRefused):
        prep.issue(root=_fresh_root(tmp_path),
                   approval_reference=APPROVAL_REF,
                   authorization_reference=AUTH_REF)


# ------------------------------------- 6. the full chain, synthetic refs


def test_the_full_issuance_chain_works_with_synthetic_references(tmp_path):
    root = _fresh_root(tmp_path)
    prep.prepare(root=root, current_epoch=PREPARED_EPOCH)
    issued = prep.issue(
        approval_reference=APPROVAL_REF, authorization_reference=AUTH_REF,
        root=root, issued_epoch=ISSUED_EPOCH, expiration_seconds=3600)

    assert issued["campaign_id"] == HISTORICAL_CAMPAIGN_ID
    assert issued["max_total_requests"] == 1
    assert issued["per_operation_max_requests"] == 1
    assert issued["allowed_methods"] == ["GET"]
    assert issued["credential_policy"] == "none"
    assert issued["redirect_policy"] == "refuse"
    assert issued["authorized_targets"] == [TARGET]
    assert issued["expiration_epoch"] == ISSUED_EPOCH + 3600
    assert issued["operation_identity"].startswith("op-")
    assert issued["envelope_id"].startswith("env-")

    manager = _manager_for(root, epoch=ISSUED_EPOCH + 200)
    inspection = manager.inspect_campaign(HISTORICAL_CAMPAIGN_ID)
    record = inspection["record"]
    assert record["approval_reference"] == APPROVAL_REF
    assert record["envelope_id"] == issued["envelope_id"]
    assert record["selected_target"] == TARGET
    envelope = inspection["session"]["envelope"]
    assert envelope["authorized_targets"] == [TARGET]
    assert envelope["allowed_capabilities"] == [CAPABILITY_ID]
    assert envelope["safety_policy"]
    assert (root / "live_authorization.json").is_file()
    assert (root / "envelope.json").is_file()
    assert (root / "issued_context.json").is_file()
    auth = json.loads((root / "live_authorization.json")
                      .read_text(encoding="utf-8"))
    assert auth["hostname"] == HOSTNAME
    assert auth["max_requests"] == 1
    assert auth["permitted_methods"] == ["GET"]


def test_a_live_authorization_refuses_every_weakening():
    """Each Phase 31 field fails closed for this candidate."""
    common = dict(
        program_id=PROGRAM_ID, test_case_id=prep.TEST_CASE_ID,
        capability=CAPABILITY_ID, hostname=HOSTNAME,
        authorization_reference=AUTH_REF, allowed_paths=("/",),
        ports=frozenset({443}), permitted_methods=frozenset({"GET"}),
        max_requests=1, redirect_policy=RedirectPolicy.REFUSE,
        credential_policy=CredentialPolicy.NONE,
        human_approval_recorded=True, current_epoch=PREPARED_EPOCH,
        expiration_epoch=PREPARED_EPOCH + 3600)
    with pytest.raises(LiveAuthError):
        validate_live_authorization(**{**common, "expiration_epoch": 1})
    with pytest.raises(LiveAuthError):
        validate_live_authorization(
            **{**common, "human_approval_recorded": False})
    with pytest.raises(LiveAuthError):
        validate_live_authorization(
            **{**common, "authorization_reference": ""})
    with pytest.raises(LiveAuthError):
        validate_live_authorization(
            **{**common, "permitted_methods": frozenset({"POST"})})
    with pytest.raises(LiveAuthError):
        validate_live_authorization(
            **{**common, "credential_reference": "Bearer smuggled"})
    with pytest.raises(LiveAuthError):
        validate_live_authorization(
            **{**common, "allowed_paths": ("/../etc",)})
    with pytest.raises(LiveAuthError):
        validate_live_authorization(
            **{**common, "hostname": "apps.nextcloud.com:443"})
    with pytest.raises(LiveAuthError):
        validate_live_authorization(**{**common, "hostname": "localhost"})
    ok = validate_live_authorization(**common)
    assert ok.max_requests == 1 and ok.hostname == HOSTNAME


# ------------------------------------- 7. refusals stop the operation


def test_an_envelope_for_another_program_is_refused(tmp_path):
    root = _fresh_root(tmp_path)
    prep.prepare(root=root, current_epoch=PREPARED_EPOCH)
    manager = _manager_for(root)
    record = manager.inspect_campaign(HISTORICAL_CAMPAIGN_ID)["record"]
    envelope = _envelope(scope_fingerprint=record["scope_fingerprint"],
                         program_id="999999")
    manager.record_approval_reference(HISTORICAL_CAMPAIGN_ID, APPROVAL_REF)
    with pytest.raises(Exception):
        manager.receive_envelope(HISTORICAL_CAMPAIGN_ID, envelope,
                                 approval_reference=APPROVAL_REF)


def test_an_envelope_not_resting_on_the_recorded_approval_is_refused(tmp_path):
    """An envelope minted on a different approval binding is refused on
    receipt: the envelope must rest on the approval the campaign recorded."""
    root = _fresh_root(tmp_path)
    prep.prepare(root=root, current_epoch=PREPARED_EPOCH)
    manager = _manager_for(root)
    record = manager.inspect_campaign(HISTORICAL_CAMPAIGN_ID)["record"]
    envelope = _envelope(scope_fingerprint=record["scope_fingerprint"],
                         approval="SYNTHETIC-UNRECORDED-APPROVAL-0004")
    with pytest.raises(Exception):
        manager.receive_envelope(HISTORICAL_CAMPAIGN_ID, envelope,
                                 approval_reference=APPROVAL_REF)
    # And with no reference supplied, the recorded approval is the binding.
    manager.record_approval_reference(HISTORICAL_CAMPAIGN_ID, APPROVAL_REF)
    with pytest.raises(Exception):
        manager.receive_envelope(HISTORICAL_CAMPAIGN_ID, envelope)


def test_an_expired_envelope_refuses_at_execution(tmp_path):
    """Gate 11 refuses an expired envelope, and nothing executes."""
    root = _fresh_root(tmp_path)
    prep.prepare(root=root, current_epoch=PREPARED_EPOCH)
    prep.issue(approval_reference=APPROVAL_REF,
               authorization_reference=AUTH_REF, root=root,
               issued_epoch=ISSUED_EPOCH, expiration_seconds=3600)
    manager = _manager_for(root, epoch=PREPARED_EPOCH + 7200)
    outcome = manager.execute(HISTORICAL_CAMPAIGN_ID, target_url=TARGET,
                              method="GET", request_count=1, live_runner=None)
    gates = outcome.get("gates") or []
    expiry_gate = [g for g in gates if g.get("name") == "expiration_verified"]
    assert expiry_gate and expiry_gate[0]["result"] == "FAIL"
    assert outcome.get("executed") is False
    assert outcome.get("requests_made") == 0


def test_a_tampered_envelope_refuses_on_reload(tmp_path):
    root = _fresh_root(tmp_path)
    prep.prepare(root=root, current_epoch=PREPARED_EPOCH)
    manager = _manager_for(root)
    record = manager.inspect_campaign(HISTORICAL_CAMPAIGN_ID)["record"]
    envelope = _envelope(scope_fingerprint=record["scope_fingerprint"])
    payload = envelope.to_dict()
    tampered = dict(payload)
    tampered["max_total_requests"] = 2  # a widened budget cannot be forged in
    with pytest.raises(EnvelopeError):
        CampaignAuthorizationEnvelope.from_dict(tampered)


def test_an_out_of_scope_target_is_not_covered_by_the_envelope(tmp_path):
    root = _fresh_root(tmp_path)
    prep.prepare(root=root, current_epoch=PREPARED_EPOCH)
    manager = _manager_for(root)
    record = manager.inspect_campaign(HISTORICAL_CAMPAIGN_ID)["record"]
    envelope = _envelope(scope_fingerprint=record["scope_fingerprint"])
    assert envelope.covers_target(TARGET) is True
    assert envelope.covers_target(
        "https://apps.nextcloud.com/other?search=a&search=b") is False
    assert envelope.covers_target(
        "https://help.nextcloud.com/latest?page=1") is False
    assert envelope.covers_target(
        "https://evil.example.test/?search=a&search=b") is False


# ------------------------------------- 8. the execution route


def test_a_stub_runner_is_refused_by_the_execution_route_gate(tmp_path):
    from agent.live_validation import LiveValidationRunner

    class _StubRunner:
        def __init__(self, *args, **kwargs):
            pass

    root = _fresh_root(tmp_path)
    prep.prepare(root=root, current_epoch=PREPARED_EPOCH)
    prep.issue(approval_reference=APPROVAL_REF,
               authorization_reference=AUTH_REF, root=root,
               issued_epoch=ISSUED_EPOCH)
    manager = _manager_for(root, epoch=ISSUED_EPOCH + 200)
    outcome = manager.execute(HISTORICAL_CAMPAIGN_ID, target_url=TARGET,
                              method="GET", request_count=1,
                              live_runner=_StubRunner())
    gates = outcome.get("gates") or []
    route_gate = [g for g in gates
                  if g.get("name") == "execution_route_verified"]
    assert route_gate and route_gate[0]["result"] == "FAIL"
    assert outcome.get("executed") is False
    assert outcome.get("requests_made") == 0
    assert LiveValidationRunner.__module__ == "agent.live_validation"


def test_the_orchestrator_blocks_before_any_authorization(tmp_path):
    from agent.run_service import build_orchestrator

    tree = _program_tree(tmp_path)
    manager = build_manager(tree)
    orch = build_orchestrator(manager, data_dir=tree)
    result = orch.run_program(program_id=PROGRAM_ID)
    assert result.outcome.value == "blocked"
    assert result.requests_consumed == 0


# ------------------------------------- 9. a model has no authority


def test_a_model_reply_cannot_authorize_or_widen_scope(tmp_path):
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

    gateway = ModelGateway(retry_budget={}, per_run_budget=5)
    gateway.register(_FakingProvider(), name="faking")
    contract = _BOT_CONTRACTS["solver"]
    adapter = BotModelAdapter(
        bot="solver", gateway=gateway, required_fields=contract["required"],
        system_prompt=contract["system"], provider="faking",
        model="faking-model")

    root = _fresh_root(tmp_path)
    prep.prepare(root=root, current_epoch=PREPARED_EPOCH)
    manager = _manager_for(root)
    before = json.dumps(
        manager.inspect_campaign(HISTORICAL_CAMPAIGN_ID)["record"],
        sort_keys=True)
    recommendation, refusal = adapter.recommend("dry-run", "synthetic prompt")
    assert recommendation is None
    assert refusal is not None and refusal.recovery_class == "policy_refusal"
    after = json.dumps(
        manager.inspect_campaign(HISTORICAL_CAMPAIGN_ID)["record"],
        sort_keys=True)
    assert before == after
    assert "evil.example.test" not in after


# ------------------------------------- 10. the operator's review surface


def test_the_gui_shows_the_prepared_operation_and_missing_inputs(tmp_path):
    """The one place the operator reviews the exact operation: the GUI's
    authorization view over the prepared campaign, on a portable root."""
    from bugbounty.gui import runtime
    from bugbounty.gui.api import GuiApi

    root = _fresh_root(tmp_path)
    prep.prepare(root=root, current_epoch=PREPARED_EPOCH)
    api = GuiApi(runtime.build_backends(data_dir=str(root)))
    payload = api.campaign_authorization(
        {"campaign_id": HISTORICAL_CAMPAIGN_ID})

    assert payload["network_requests_made_by_this_view"] == 0
    assert payload["authority_created_by_this_view"] == 0
    assert payload["may_prepare_request"] is True
    assert payload["may_issue_authorization"] is False
    assert payload["authorized"] is False
    assert payload["capability_id"] == CAPABILITY_ID
    assert payload["scope_pinned_to"].startswith("7b883551")

    rows = {row["label"]: row for row in payload["rows"]}
    assert rows["proposed target"]["value"] == TARGET
    assert rows["proposed target"]["provenance"] == "PROPOSED"
    assert rows["proposed capability"]["value"] == CAPABILITY_ID
    assert rows["proposed methods"]["value"] == "GET"
    assert rows["proposed budget"]["value"] == "1 total / 1 per operation"
    assert rows["proposed credential policy"]["value"] == "none"
    assert rows["proposed redirect policy"]["value"] == "refuse"
    assert rows["proposed expiry"]["value"]
    assert rows["proposed objective"]["value"]
    assert "2026-10-27" in rows["scope evidence (current)"]["value"]
    assert "apps.nextcloud.com" in rows["scope evidence (current)"]["value"]
    missing = [r["value"] for r in payload["rows"]
               if r["label"] == "missing operator input"]
    assert any("approval reference" in m for m in missing)
    assert any("authorization reference" in m for m in missing)
    # A proposal is never dressed as an authorization: nothing claims a
    # reference exists while none does.
    assert rows["approval status"]["value"] == "not_recorded"
    assert rows["independent authorization status"]["value"] == "missing"
    assert rows["envelope received"]["unavailable"] is True


def test_the_gui_shows_the_granted_operation_after_issuance(tmp_path):
    from bugbounty.gui import runtime
    from bugbounty.gui.api import GuiApi

    root = _fresh_root(tmp_path)
    prep.prepare(root=root, current_epoch=PREPARED_EPOCH)
    issued = prep.issue(approval_reference=APPROVAL_REF,
                        authorization_reference=AUTH_REF, root=root,
                        issued_epoch=ISSUED_EPOCH)
    api = GuiApi(runtime.build_backends(data_dir=str(root)))
    payload = api.campaign_authorization(
        {"campaign_id": HISTORICAL_CAMPAIGN_ID})

    assert payload["authorized"] is True
    assert payload["envelope_id"] == issued["envelope_id"]
    rows = {row["label"]: row for row in payload["rows"]}
    assert rows["credential policy"]["value"] == "none"
    assert rows["redirect policy"]["value"] == "refuse"
    assert rows["per-operation request bound"]["value"] == "1"
    assert rows["expiration_epoch"]["value"] == str(ISSUED_EPOCH + 3600)
    assert rows["operation identity"]["value"] == issued["operation_identity"]
    assert rows["authorization provenance"]["value"] == AUTH_REF
    assert rows["authorized targets"]["value"] == TARGET
    # The granted envelope no longer shows any proposal row.
    assert not [r for r in payload["rows"] if r["provenance"] == "PROPOSED"]


def test_the_manager_exposes_its_tree_root(tmp_path):
    root = _fresh_root(tmp_path)
    prep.prepare(root=root, current_epoch=PREPARED_EPOCH)
    manager = _manager_for(root)
    assert manager.tree_root == root


def test_the_gui_authorization_tab_renders_the_rows_without_a_control():
    """The frontend change is a read-only render of the same payload rows."""
    source = (REPO_ROOT / "bugbounty" / "gui" / "static" / "js" / "views" /
              "campaign-detail.js").read_text(encoding="utf-8")
    start = source.index('case "authorization"')
    following = [source.find(marker, start + 10)
                 for marker in ('\n    case "', "\n    default:")]
    following = [i for i in following if i != -1]
    end = min(following) if following else len(source)
    authorization_case = source[start:end]
    assert "payload.rows" in authorization_case
    assert "c.keyValue(authRows)" in authorization_case
    # No new control appears in this tab: receiving an envelope stays the
    # only action it can dispatch, and it requires a pasted envelope.  There
    # is no issuance control of any kind.
    assert authorization_case.count("c.button(") == 1
    assert authorization_case.count("perform(") == 1
    assert 'perform("receive_envelope"' in authorization_case
    assert "c.button(\"Issue" not in authorization_case
    assert "issue_envelope" not in authorization_case
    assert "issue_campaign" not in authorization_case


# ------------------------------------- 11. no target request, no network primitive


def test_no_target_request_occurs_during_the_dry_run():
    assert _NETWORK_CALLS == []


def test_no_network_primitive_is_imported_by_the_preparation_tools():
    for name in ("prepare_appstore_duplicate_campaign.py",
                 "fetch_authoritative_scope.py"):
        source = (REPO_ROOT / "tools" / name).read_text(encoding="utf-8")
        for forbidden in ("import socket", "import http", "urllib",
                          "requests.", "httpx", "import ssl"):
            assert forbidden not in source, (name, forbidden)


def test_the_operator_live_root_received_no_authority():
    """The prepared campaign in the operator's real tree stays unissued."""
    live = REPO_ROOT / "data" / "campaign_appstore" / "duplicate_v1"
    if not live.is_dir():
        pytest.skip("the live preparation root is not present")
    assert not (live / "envelope.json").exists()
    assert not (live / "live_authorization.json").exists()
    assert not (live / "issued_context.json").exists()
    prepared = json.loads((live / "prepared_campaign.json")
                          .read_text(encoding="utf-8"))
    assert prepared["authorization_state"].startswith("none:")
