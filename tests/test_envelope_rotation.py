"""Regression coverage for bounded envelope ROTATION within one campaign.

The operator budget model spends an operator allowance as *successive bounded
envelopes*, but a campaign binds exactly one envelope and the binding was
immutable -- so once an envelope's budget was spent, that campaign could never
be authorized again. That blocked every multi-batch campaign (it blocked the
NBA non-production sweep, which needs one bounded authorization per batch of
hosts).

The fix permits a NEW envelope to replace a bound one ONLY when the bound one is
provably exhausted. These tests pin that the permission is exactly as narrow as
intended:

  * an UNEXHAUSTED bound envelope can never be replaced (the tamper case);
  * an EXHAUSTED bound envelope may be replaced;
  * rotation is recorded in the campaign ledger as ``envelope_rotated``;
  * rotation grants NO authority of its own: the successor must still present
    the approval the campaign recorded;
  * the per-envelope budget ceiling is unchanged by rotation.
"""
import json

import pytest

from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, EnvelopeError, EnvelopeRefusal,
    envelope_issuance_authority, issue_campaign_authorization_envelope)
from agent.campaign_manager import CampaignIsolationError
from agent.campaign_manager import CampaignManager
from models.scope import Scope
from scope_validator import ScopeValidator

NOW = 1_800_000_000
LATER = NOW + 3600
CAP = "controlled_principal_object_observation"
TARGET = "https://about.gitlab.com/"
OTHER = "https://gitlab.com/"
OBJECTIVE = "bounded rotation test"


def _program(program_id="264"):
    from models.program import Program
    scope = Scope.from_dict({
        "program_id": program_id,
        "in_scope": [{"value": "gitlab.com", "asset_type": "domain"}],
        "out_of_scope": [],
    })
    return Program(program_id=program_id, name="test", platform=None,
                   status=None, reward=None, url="https://example.test",
                   last_reviewed="", notes="", scope=scope,
                   restrictions=())


def _manager(tmp_path, program):
    registry = tmp_path / "campaign_manager"
    registry.mkdir(exist_ok=True)
    programs_dir = tmp_path / "programs"
    programs_dir.mkdir(exist_ok=True)
    (programs_dir / (program.program_id + ".json")).write_text(json.dumps({
        "program_id": program.program_id, "name": program.name,
        "platform": None, "status": None, "reward": None,
        "url": program.url, "last_reviewed": "", "notes": "",
        "scope": program.scope.to_dict(), "restrictions": [],
    }), encoding="utf-8")
    return CampaignManager(
        programs_dir=str(programs_dir),
        observed_links_dir=str(tmp_path / "links"),
        campaigns_dir=str(tmp_path / "campaigns"),
        registry_dir=str(registry),
        scope_validator=ScopeValidator(),
        current_epoch=lambda: NOW)


def _envelope(manager, campaign_id, *, targets, max_total,
              approval_binding="appr-001", auth_ref="USER-TEST-AUTH-001"):
    scope_fp = manager.inspect_campaign(campaign_id)["record"][
        "scope_fingerprint"]
    authority = envelope_issuance_authority(
        authorization_reference=auth_ref,
        approval_binding=approval_binding, issued_by="operator")
    return issue_campaign_authorization_envelope(
        authority=authority, program_id="264", scope_fingerprint=scope_fp,
        snapshot_id="", authorized_targets=tuple(targets),
        target_selection_rule="explicit_target_set",
        allowed_capabilities=(CAP,), allowed_methods=("GET",),
        max_total_requests=max_total, per_operation_max_requests=1,
        issued_epoch=NOW, expiration_epoch=LATER,
        safety_policy=("no_crawling",))


def _campaign_with_envelope(tmp_path, *, max_total, targets=(TARGET,)):
    program = _program()
    manager = _manager(tmp_path, program)
    record = manager.create_campaign(
        program_id=program.program_id, capability_id=CAP,
        objective=OBJECTIVE, snapshot_id="")
    cid = record.campaign_id
    manager.start_campaign(cid)
    manager.discover_targets(cid)
    envelope = _envelope(manager, cid, targets=targets, max_total=max_total)
    manager.receive_envelope(cid, envelope, approval_reference="appr-001")
    manager.select_target(cid)
    return manager, cid, envelope


def _spend(manager, campaign_id, count):
    """Advance consumed budget exactly the way a real execution does.

    ``CampaignCoordinator.execute_authorized_campaign`` calls
    ``envelope.with_consumed(request_count)``, which recomputes the fingerprint
    (requests_consumed participates in it), then persists the advanced envelope
    and session counter. The rotation precondition reads the envelope material,
    so the fixture must mirror that precisely.
    """
    import dataclasses
    session = manager._coordinator.resume_campaign(campaign_id)
    advanced_envelope = manager._coordinator._envelope.with_consumed(count)
    advanced = dataclasses.replace(
        session, requests_consumed=count,
        envelope=advanced_envelope.to_dict(), replay_token="")
    object.__setattr__(advanced, "replay_token",
                       advanced.replay_fingerprint())
    manager._coordinator._session = advanced
    manager._coordinator._envelope = advanced_envelope
    manager._coordinator._persist(
        advanced, envelope=advanced_envelope.to_dict(),
        requests_consumed=count)


def test_unexhausted_envelope_cannot_be_replaced(tmp_path):
    """The core tamper guard must survive the rotation permission."""
    manager, cid, first = _campaign_with_envelope(tmp_path, max_total=3)
    successor = _envelope(manager, cid, targets=(OTHER,), max_total=3)
    with pytest.raises(EnvelopeError) as exc:
        manager.receive_envelope(cid, successor,
                                 approval_reference="appr-001")
    assert exc.value.reason_code == EnvelopeRefusal.TAMPERED.value
    assert "unexhausted" in str(exc.value)


def test_exhausted_envelope_may_be_replaced(tmp_path):
    """Once the bound envelope is fully spent, a fresh one may take over."""
    manager, cid, first = _campaign_with_envelope(tmp_path, max_total=1)
    _spend(manager, cid, 1)                 # fully exhausted
    successor = _envelope(manager, cid, targets=(OTHER,), max_total=2)
    updated = manager.receive_envelope(cid, successor,
                                       approval_reference="appr-001")
    assert updated.envelope_id == successor.envelope_id
    assert successor.fingerprint != first.fingerprint  # ids collide by design
    # the rotation is auditable
    events = [e for e in manager._ledger(cid).replay()
              if e.kind == "envelope_rotated"]
    assert len(events) == 1
    assert events[0].detail["exhausted_envelope_id"] == first.envelope_id
    assert events[0].detail["incoming_envelope_id"] == successor.envelope_id


def test_rotation_does_not_relax_the_approval_binding(tmp_path):
    """Rotation grants no authority: the recorded approval still governs."""
    manager, cid, first = _campaign_with_envelope(tmp_path, max_total=1)
    stranger = _envelope(manager, cid, targets=(OTHER,), max_total=2,
                         approval_binding="appr-SOMEONE-ELSE")
    with pytest.raises(CampaignIsolationError):
        manager.receive_envelope(cid, stranger,
                                 approval_reference="appr-001")


def test_per_envelope_budget_ceiling_is_unchanged_by_rotation(tmp_path):
    """Rotation must not become a way to exceed the per-envelope ceiling."""
    manager, cid, first = _campaign_with_envelope(tmp_path, max_total=1)
    with pytest.raises(Exception):
        _envelope(manager, cid, targets=(OTHER,), max_total=99)


def test_same_envelope_with_changed_material_is_still_tampering(tmp_path):
    manager, cid, first = _campaign_with_envelope(tmp_path, max_total=3)
    mutated = first.to_dict()
    mutated["authorized_targets"] = [OTHER]
    with pytest.raises(EnvelopeError):
        manager.receive_envelope(cid,
                                 CampaignAuthorizationEnvelope.from_dict(mutated),
                                 approval_reference="appr-001")
