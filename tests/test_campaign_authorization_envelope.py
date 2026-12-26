"""Tests for the campaign authorization envelope (operator-runbook task 11).

Every test here is offline and deterministic.  No network, no credentials, no
Phase 31 execution.  The tests assert the *boundary*, not any execution.
"""

from __future__ import annotations

import json
import os

import pytest

from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, EnvelopeError, EnvelopeOperationRequest,
    EnvelopeRefusal, envelope_issuance_authority,
    issue_campaign_authorization_envelope, validate_campaign_envelope,
    validate_envelope_registry,
)
from agent.live_authorization import CredentialPolicy, RedirectPolicy

SCOPE = "a" * 64
NOW = 1_000_000_000
LATER = 2_000_000_000
CAP = "controlled_duplicate_parameter_observation"
TARGET = "https://about.gitlab.com/"


def _authority():
    return envelope_issuance_authority(
        authorization_reference="USER-TEST-AUTH-001",
        approval_binding="appr-test-approval-001",
        issued_by="operator")


def _envelope(**overrides):
    kwargs = dict(
        authority=_authority(), program_id="264", scope_fingerprint=SCOPE,
        snapshot_id="snap-1", authorized_targets=(TARGET,),
        allowed_capabilities=(CAP,), max_total_requests=1,
        per_operation_max_requests=1, expiration_epoch=LATER, issued_epoch=NOW,
        safety_policy=("no_scope_expansion", "no_credential_use"))
    kwargs.update(overrides)
    return issue_campaign_authorization_envelope(**kwargs)


def _request(**overrides):
    kwargs = dict(program_id="264", scope_fingerprint=SCOPE, snapshot_id="snap-1",
                  target_url=TARGET, capability_id=CAP, method="GET",
                  request_count=1, credential_policy=CredentialPolicy.NONE.value,
                  redirect_policy=RedirectPolicy.REFUSE.value)
    kwargs.update(overrides)
    return EnvelopeOperationRequest(**kwargs)


class TestEnvelopeIssuance:
    def test_an_envelope_requires_an_issuance_authority(self):
        with pytest.raises(EnvelopeError) as exc:
            issue_campaign_authorization_envelope(
                authority="not-an-authority", program_id="264",
                scope_fingerprint=SCOPE, snapshot_id="snap-1",
                authorized_targets=(TARGET,), allowed_capabilities=(CAP,),
                max_total_requests=1, per_operation_max_requests=1,
                expiration_epoch=LATER, issued_epoch=NOW)
        assert exc.value.reason_code == EnvelopeRefusal.SELF_ISSUED.value

    def test_authority_requires_both_recorded_references(self):
        for kwargs in (dict(authorization_reference="", approval_binding="b",
                            issued_by="op"),
                       dict(authorization_reference="a", approval_binding="",
                            issued_by="op"),
                       dict(authorization_reference="a", approval_binding="b",
                            issued_by="")):
            with pytest.raises(EnvelopeError) as exc:
                envelope_issuance_authority(**kwargs)
            assert exc.value.reason_code == EnvelopeRefusal.PROVENANCE_MISSING.value

    def test_authorization_and_approval_must_be_distinct(self):
        with pytest.raises(EnvelopeError) as exc:
            envelope_issuance_authority(authorization_reference="SAME",
                                        approval_binding="SAME", issued_by="op")
        assert exc.value.reason_code == EnvelopeRefusal.PROVENANCE_MISSING.value

    def test_the_campaign_engine_module_does_not_import_issuance(self):
        import inspect
        import agent.campaign_lifecycle as lifecycle
        import agent.campaign_target_selection as selection
        for module in (lifecycle, selection):
            source = inspect.getsource(module)
            assert "issue_campaign_authorization_envelope" not in source, (
                module.__name__ + " must not be able to issue an envelope")
            assert "envelope_issuance_authority" not in source, (
                module.__name__ + " must not be able to mint an authority")


class TestEnvelopeBounds:
    def test_envelope_is_immutable(self):
        envelope = _envelope()
        with pytest.raises(Exception):
            envelope.max_total_requests = 99

    def test_total_budget_ceiling(self):
        with pytest.raises(EnvelopeError) as exc:
            _envelope(max_total_requests=11)
        assert exc.value.reason_code == EnvelopeRefusal.BUDGET_INSUFFICIENT.value

    def test_per_operation_bound_ceiling(self):
        with pytest.raises(EnvelopeError) as exc:
            _envelope(per_operation_max_requests=5)
        assert exc.value.reason_code == EnvelopeRefusal.PER_OPERATION_EXCEEDED.value

    def test_per_operation_may_not_exceed_total(self):
        with pytest.raises(EnvelopeError) as exc:
            _envelope(max_total_requests=1, per_operation_max_requests=2)
        assert exc.value.reason_code == EnvelopeRefusal.PER_OPERATION_EXCEEDED.value

    def test_unregistered_capability_is_refused(self):
        with pytest.raises(EnvelopeError) as exc:
            _envelope(allowed_capabilities=("nonexistent_capability_xyz",))
        assert exc.value.reason_code == EnvelopeRefusal.CAPABILITY_UNREGISTERED.value

    def test_unknown_target_rule_is_refused(self):
        with pytest.raises(EnvelopeError) as exc:
            issue_campaign_authorization_envelope(
                authority=_authority(), program_id="264",
                scope_fingerprint=SCOPE, snapshot_id="snap-1",
                authorized_targets=(TARGET,), target_selection_rule="bogus_rule",
                allowed_capabilities=(CAP,), max_total_requests=1,
                per_operation_max_requests=1, expiration_epoch=LATER,
                issued_epoch=NOW)
        assert exc.value.reason_code == EnvelopeRefusal.TARGET_RULE_UNKNOWN.value

    def test_explicit_rule_must_name_targets(self):
        with pytest.raises(EnvelopeError) as exc:
            _envelope(authorized_targets=())
        assert exc.value.reason_code == EnvelopeRefusal.TARGET_OUTSIDE.value

    def test_non_get_head_method_refused(self):
        with pytest.raises(EnvelopeError) as exc:
            _envelope(allowed_methods=("POST",))
        assert exc.value.reason_code == EnvelopeRefusal.METHOD_OUTSIDE.value

    def test_a_finite_expiration_is_required(self):
        with pytest.raises(EnvelopeError):
            _envelope(expiration_epoch=0)
        with pytest.raises(EnvelopeError):
            _envelope(issued_epoch=LATER, expiration_epoch=NOW)

    def test_registry_self_check_is_clean(self):
        assert validate_envelope_registry() == ()


class TestEnvelopeTamperDetection:
    def test_roundtrip_preserves_identity(self):
        envelope = _envelope()
        restored = CampaignAuthorizationEnvelope.from_dict(envelope.to_dict())
        assert restored.envelope_id == envelope.envelope_id
        assert restored.fingerprint == envelope.fingerprint
        assert restored.covers_target(TARGET)

    def test_a_mutated_field_is_detected_as_tampering(self):
        payload = _envelope().to_dict()
        payload["max_total_requests"] = 9
        with pytest.raises(EnvelopeError) as exc:
            CampaignAuthorizationEnvelope.from_dict(payload)
        assert exc.value.reason_code in (EnvelopeRefusal.TAMPERED.value,
                                         EnvelopeRefusal.NOT_AN_ENVELOPE.value)

    def test_a_mutated_target_is_detected_as_tampering(self):
        payload = _envelope().to_dict()
        payload["authorized_targets"] = ["https://evil.example/"]
        with pytest.raises(EnvelopeError):
            CampaignAuthorizationEnvelope.from_dict(payload)

    def test_wrong_schema_is_refused(self):
        payload = _envelope().to_dict()
        payload["schema_version"] = "bbh-something-else-v1"
        with pytest.raises(EnvelopeError) as exc:
            CampaignAuthorizationEnvelope.from_dict(payload)
        assert exc.value.reason_code == EnvelopeRefusal.SCHEMA_MISMATCH.value

    def test_a_non_envelope_object_is_refused(self):
        with pytest.raises(EnvelopeError) as exc:
            validate_campaign_envelope("not-an-envelope", _request())
        assert exc.value.reason_code == EnvelopeRefusal.NOT_AN_ENVELOPE.value


class TestEnvelopeRefusals:
    def setup_method(self):
        self.envelope = _envelope()

    def _check(self, **overrides):
        try:
            validate_campaign_envelope(self.envelope, _request(**overrides),
                                       current_epoch=NOW + 1)
            return None
        except EnvelopeError as exc:
            return exc.reason_code

    def test_in_envelope_passes(self):
        assert self._check() is None

    def test_program_mismatch(self):
        assert self._check(program_id="999") == EnvelopeRefusal.PROGRAM_MISMATCH.value

    def test_scope_mismatch(self):
        assert self._check(scope_fingerprint="b" * 64) == \
            EnvelopeRefusal.SCOPE_MISMATCH.value

    def test_snapshot_mismatch(self):
        assert self._check(snapshot_id="snap-2") == \
            EnvelopeRefusal.SNAPSHOT_MISMATCH.value

    def test_target_outside_envelope(self):
        assert self._check(target_url="https://evil.example/") == \
            EnvelopeRefusal.TARGET_OUTSIDE.value

    def test_hostname_prefix_is_not_authorization(self):
        # A target under the same hostname but not explicitly named must still
        # refuse: prefix matching would be scope expansion.
        assert self._check(target_url="https://about.gitlab.com/deep/path") == \
            EnvelopeRefusal.TARGET_OUTSIDE.value

    def test_capability_outside_envelope(self):
        assert self._check(capability_id="controlled_bounded_race_observation") == \
            EnvelopeRefusal.CAPABILITY_OUTSIDE.value

    def test_method_outside_envelope(self):
        assert self._check(method="HEAD") == EnvelopeRefusal.METHOD_OUTSIDE.value

    def test_budget_exhausted(self):
        advanced = self.envelope.with_consumed(1)
        with pytest.raises(EnvelopeError) as exc:
            validate_campaign_envelope(advanced, _request(), current_epoch=NOW + 1)
        assert exc.value.reason_code == EnvelopeRefusal.BUDGET_EXHAUSTED.value

    def test_budget_insufficient(self):
        envelope = _envelope(max_total_requests=1)
        assert envelope.with_consumed(0).remaining_budget() == 1
        with pytest.raises(EnvelopeError) as exc:
            validate_campaign_envelope(envelope, _request(request_count=2),
                                       current_epoch=NOW + 1)
        assert exc.value.reason_code == EnvelopeRefusal.BUDGET_INSUFFICIENT.value

    def test_per_operation_exceeded(self):
        envelope = _envelope(max_total_requests=4, per_operation_max_requests=1)
        with pytest.raises(EnvelopeError) as exc:
            validate_campaign_envelope(envelope, _request(request_count=2),
                                       current_epoch=NOW + 1)
        assert exc.value.reason_code == EnvelopeRefusal.PER_OPERATION_EXCEEDED.value

    def test_credential_policy_mismatch(self):
        assert self._check(
            credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY.value) == \
            EnvelopeRefusal.CREDENTIAL_MISMATCH.value

    def test_redirect_policy_mismatch(self):
        assert self._check(
            redirect_policy=RedirectPolicy.SAME_HOST_ONLY.value) == \
            EnvelopeRefusal.REDIRECT_MISMATCH.value

    def test_expiration(self):
        with pytest.raises(EnvelopeError) as exc:
            validate_campaign_envelope(self.envelope, _request(),
                                       current_epoch=LATER)
        assert exc.value.reason_code == EnvelopeRefusal.EXPIRED.value

    def test_safety_conflict(self):
        envelope = _envelope(safety_policy=("no_duplicate_parameter_binding",))
        with pytest.raises(EnvelopeError) as exc:
            validate_campaign_envelope(
                envelope,
                _request(safety_restrictions=("no_duplicate_parameter_binding",)),
                current_epoch=NOW + 1)
        assert exc.value.reason_code == EnvelopeRefusal.SAFETY_CONFLICT.value

    def test_an_envelope_without_safety_policy_is_closed(self):
        envelope = _envelope(safety_policy=())
        with pytest.raises(EnvelopeError) as exc:
            validate_campaign_envelope(envelope, _request(), current_epoch=NOW + 1)
        assert exc.value.reason_code == EnvelopeRefusal.SAFETY_CONFLICT.value

    def test_consumption_never_exceeds_the_bound(self):
        envelope = _envelope(max_total_requests=2)
        assert envelope.with_consumed(2).remaining_budget() == 0
        with pytest.raises(EnvelopeError):
            envelope.with_consumed(3)
        with pytest.raises(EnvelopeError):
            envelope.with_consumed(-1)


class TestApprovalDoesNotMintAuthorization:
    def test_approval_and_authorization_are_separate_fields(self):
        envelope = _envelope()
        assert envelope.approval_binding != envelope.authorization_provenance

    def test_the_envelope_carries_no_execution_grant(self):
        envelope = _envelope()
        payload = envelope.to_dict()
        assert "execution_authorized" not in payload or \
            payload.get("execution_authorized") is not True
        # A clean validation is a boundary pass, not an execution grant.
        validate_campaign_envelope(envelope, _request(), current_epoch=NOW + 1)
        assert envelope.requests_consumed == 0
