"""A persisted Phase 31 authorization record re-validates on load.

The frozen Phase 31 module publishes the writer and the fail-closed builder
but no reader, and the CLI used to call a ``from_dict`` that never existed
inside a bare ``except Exception``.  The ``AttributeError`` was swallowed every
time, so the Phase 31 route was unreachable from ``bbh campaign execute`` no
matter what the operator persisted.  The reader now lives at the CLI boundary,
built on the frozen module's own builder, and the property that makes it safe
is that it re-derives and re-validates instead of trusting the bytes.

Every test here is a way a persisted record could lie, and the answer is the
same each time: ``LiveAuthError``, and nothing that behaves like an
authorization is constructed.
"""

from __future__ import annotations

import json

import pytest

from agent.live_authorization import (
    LIVE_AUTH_SCHEMA_VERSION, CredentialPolicy, LiveAuthError,
    RedirectPolicy, validate_live_authorization)
from bugbounty.cli.commands.campaign import _load_persisted_authorization as load


def _auth(**changes):
    fields = {
        "program_id": "264",
        "test_case_id": "tc-duplicate-parameter-about-gitlab-com",
        "capability": "controlled_duplicate_parameter_observation",
        "hostname": "about.gitlab.com",
        "authorization_reference": "USER-TEST-AUTH-001",
        "allowed_paths": ("/",),
        "ports": frozenset({443}),
        "permitted_methods": frozenset({"GET"}),
        "max_requests": 1,
        "redirect_policy": RedirectPolicy.REFUSE,
        "credential_policy": CredentialPolicy.NONE,
        "human_approval_recorded": True,
        "expiration_epoch": 2_000_000_000,
        "current_epoch": 0,
    }
    fields.update(changes)
    return validate_live_authorization(**fields)


class TestRoundTrip:
    def test_a_valid_record_round_trips(self):
        auth = _auth()
        restored = load(json.loads(json.dumps(
            auth.to_dict())))
        assert restored == auth

    def test_round_trip_is_idempotent(self):
        once = load(_auth().to_dict())
        twice = load(once.to_dict())
        assert once.to_dict() == twice.to_dict()

    def test_the_credential_reference_round_trips(self):
        auth = _auth(credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY,
                     credential_reference="opaque-ref-0123456789abcdef")
        restored = load(auth.to_dict())
        assert restored.credential_reference == "opaque-ref-0123456789abcdef"
        assert restored.credential_policy is \
            CredentialPolicy.AUTHORIZED_INPUT_ONLY


class TestTheRecordMustStillQualify:
    """A field that would be rejected at build time is rejected at load time."""

    @pytest.mark.parametrize("name,value", [
        ("program_id", ""),
        ("test_case_id", ""),
        ("capability", ""),
        ("authorization_reference", ""),
        ("hostname", "not a hostname"),
        ("allowed_paths", ["/", "../etc"]),
        ("ports", [22]),
        ("permitted_methods", ["POST"]),
        ("max_requests", 99),
        ("expiration_epoch", 0),
        ("human_approval_recorded", False),
    ])
    def test_the_field_is_refused(self, name, value):
        payload = _auth().to_dict()
        payload[name] = value
        with pytest.raises(LiveAuthError):
            load(payload)

    def test_a_credential_reference_under_policy_none_is_refused(self):
        payload = _auth().to_dict()
        payload["credential_reference"] = "cred-opaque-0123456789abcdef"
        with pytest.raises(LiveAuthError):
            load(payload)

    def test_an_unknown_redirect_policy_is_refused(self):
        payload = _auth().to_dict()
        payload["redirect_policy"] = "follow-always"
        with pytest.raises(LiveAuthError):
            load(payload)

    def test_expiration_is_not_adjudicated_at_load_time(self):
        """An expired window is not an authorization, but loading is not use.

        The record loads for inspection; the expiration gate and the runner
        decide whether it may still be used.
        """
        payload = _auth(expiration_epoch=1_000, current_epoch=0).to_dict()
        restored = load(payload)
        assert restored.expiration_epoch == 1_000


class TestStructuralRefusals:
    def test_a_wrong_schema_version_is_refused(self):
        payload = _auth().to_dict()
        payload["schema_version"] = "bbh-live-auth-v2"
        with pytest.raises(LiveAuthError) as exc_info:
            load(payload)
        assert "another model of authorization" in str(exc_info.value)

    @pytest.mark.parametrize("missing", [
        "ports", "allowed_paths", "permitted_methods", "redirect_policy",
        "credential_policy", "expiration_epoch", "max_requests",
        "human_approval_recorded", "program_id", "test_case_id", "capability",
        "hostname", "authorization_reference",
    ])
    def test_a_missing_field_is_refused(self, missing):
        payload = _auth().to_dict()
        del payload[missing]
        with pytest.raises(LiveAuthError) as exc_info:
            load(payload)
        assert "missing a required field" in str(exc_info.value)

    def test_a_malformed_field_is_refused_not_stringified(self):
        payload = _auth().to_dict()
        payload["ports"] = "443"
        with pytest.raises(LiveAuthError) as exc_info:
            load(payload)
        assert "malformed" in str(exc_info.value)

    def test_a_string_port_is_not_silently_iterated(self):
        """``"443"`` must not become the port set {3, 4} by accident."""
        payload = _auth().to_dict()
        payload["ports"] = "443"
        restored = None
        try:
            restored = load(payload)
        except LiveAuthError:
            pass
        assert restored is None, "a string port field was coerced, not refused"

    def test_a_non_object_payload_is_refused(self):
        with pytest.raises(LiveAuthError):
            load("lauth-...")

    def test_the_schema_version_is_the_current_one(self):
        assert LIVE_AUTH_SCHEMA_VERSION == "bbh-live-auth-v1"


class TestIntegrity:
    """A record edited after issuance must not load.

    The ``auth_id`` digest covers the identity fields: program, test case,
    hostname, capability, authorization reference and (when present) the
    credential reference.  A change to any of those breaks the digest and the
    record is refused.  Fields the digest does not cover -- paths, methods,
    ports, budget, window -- are not protected by the digest; they are
    constrained by re-validation here and bound again by the execution gates,
    which is stated rather than papered over.
    """

    @pytest.mark.parametrize("name,value", [
        ("hostname", "evil.example.com"),
        ("capability", "controlled_principal_object_observation"),
        ("program_id", "999"),
        ("test_case_id", "tc-some-other-test-case"),
        ("authorization_reference", "USER-EVIL-AUTH-002"),
    ])
    def test_an_identity_field_changed_does_not_match_its_own_auth_id(
            self, name, value):
        payload = _auth().to_dict()
        payload[name] = value
        with pytest.raises(LiveAuthError) as exc_info:
            load(payload)
        assert "auth_id does not match" in str(exc_info.value)

    def test_a_recomputed_auth_id_loads_as_a_new_authorization(self):
        """Changing an identity field and re-deriving the id is a new record.

        It loads -- and it still must clear every validation rule, plus the
        campaign's own program and capability checks, before it is any use.
        """
        payload = _auth().to_dict()
        payload["hostname"] = "docs.gitlab.com"
        recomputed = _auth(hostname="docs.gitlab.com")
        payload["auth_id"] = recomputed.auth_id
        restored = load(payload)
        assert restored.hostname == "docs.gitlab.com"
        assert restored.auth_id == recomputed.auth_id

    @pytest.mark.parametrize("name,value", [
        ("allowed_paths", ["/", "/admin"]),
        ("permitted_methods", ["GET", "HEAD"]),
        ("max_requests", 10),
    ])
    def test_a_field_outside_the_digest_is_still_constrained(self, name, value):
        """Not covered by the digest, but not unconstrained.

        Such a record loads as the different-but-valid authorization it now
        describes; the request budget it names is bound again by the budget
        gate and by the runner at execution time, never by the digest alone.
        """
        payload = _auth().to_dict()
        payload[name] = value
        restored = load(payload)
        assert getattr(restored, name) == (
            frozenset(value) if name in ("permitted_methods",) else
            (tuple(value) if name == "allowed_paths" else value))

    def test_a_field_outside_the_digest_still_cannot_violate_the_rules(self):
        payload = _auth().to_dict()
        payload["max_requests"] = 99
        with pytest.raises(LiveAuthError):
            load(payload)
