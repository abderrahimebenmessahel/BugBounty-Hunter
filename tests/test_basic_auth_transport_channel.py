"""Regression tests for the HTTP Basic transport channel (Privy appSecretAuth).

Privy's documented scheme for /v1/* is HTTP Basic with the app id as username
and the app secret as password.  This tests the three layers the channel
crosses:

1. the typed transport material (fixed header name + scheme, base64 payload),
2. the authenticated execution context (second credential reference resolved
   through the same one-take source),
3. the frozen evidence adapter (accepts Basic material, redacts the encoded
   value AND the raw username/password pair).

No network.  No real credential material.  Sentinel values only.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import agent.authenticated_execution_context as _aec  # noqa: E402
from agent.authenticated_execution_context import (  # noqa: E402
    AuthenticatedExecutionContext, AuthenticatedExecutionError)
from agent.controlled_execution import ControlledOperationCategory  # noqa: E402
from agent.credential_resolution import (  # noqa: E402
    CredentialMaterialHandle, CredentialResolutionError, CredentialSourceKind,
    CredentialTransportMaterial, CredentialTransportType,
    build_transport_material)
from agent.credential_source_production import HumanSuppliedCredentialSource  # noqa: E402

APP_ID = "app-id-own-documented"
APP_SECRET = "app-secret-own-sentinel"  # sentinel value; never a real secret
PRIMARY_REF = "credential-ref-privy-bearer-003"
PASSWORD_REF = "credential-ref-privy-app-secret-001"


class TestBasicTransportMaterial(unittest.TestCase):
    def test_fixed_header_name_and_scheme(self):
        handle = CredentialMaterialHandle(
            value=f"{APP_ID}:{APP_SECRET}",
            source_kind=CredentialSourceKind.HUMAN_SUPPLIED,
            transport_type=CredentialTransportType.BASIC_AUTH)
        name, value = build_transport_material(handle).take()
        self.assertEqual(name, "Authorization")
        self.assertTrue(value.startswith("Basic "))

    def test_base64_payload_is_username_colon_password(self):
        handle = CredentialMaterialHandle(
            value=f"{APP_ID}:{APP_SECRET}",
            source_kind=CredentialSourceKind.HUMAN_SUPPLIED,
            transport_type=CredentialTransportType.BASIC_AUTH)
        _, value = build_transport_material(handle).take()
        decoded = base64.b64decode(value[len("Basic "):]).decode("utf-8")
        self.assertEqual(decoded, f"{APP_ID}:{APP_SECRET}")
        self.assertEqual(decoded.split(":", 1)[0], APP_ID)
        self.assertEqual(decoded.split(":", 1)[1], APP_SECRET)

    def test_material_is_single_read(self):
        handle = CredentialMaterialHandle(
            value=f"{APP_ID}:{APP_SECRET}",
            source_kind=CredentialSourceKind.HUMAN_SUPPLIED,
            transport_type=CredentialTransportType.BASIC_AUTH)
        material = build_transport_material(handle)
        material.take()
        with self.assertRaises(CredentialResolutionError):
            material.take()

    def test_repr_never_carries_material(self):
        handle = CredentialMaterialHandle(
            value=f"{APP_ID}:{APP_SECRET}",
            source_kind=CredentialSourceKind.HUMAN_SUPPLIED,
            transport_type=CredentialTransportType.BASIC_AUTH)
        material = build_transport_material(handle)
        self.assertNotIn(APP_SECRET, repr(material))
        self.assertNotIn(APP_ID, repr(material))
        self.assertNotIn(APP_SECRET, str(material))

    def test_serialization_refused(self):
        handle = CredentialMaterialHandle(
            value=f"{APP_ID}:{APP_SECRET}",
            source_kind=CredentialSourceKind.HUMAN_SUPPLIED,
            transport_type=CredentialTransportType.BASIC_AUTH)
        material = build_transport_material(handle)
        for call in (material.to_dict, material.to_json):
            with self.assertRaises(CredentialResolutionError):
                call()

    def test_unsupported_types_still_fail_closed(self):
        for transport in (CredentialTransportType.COOKIE_SESSION,
                          CredentialTransportType.API_KEY):
            with self.assertRaises(CredentialResolutionError):
                CredentialTransportMaterial(
                    transport_type=transport,
                    header_name="Authorization", header_value="Bearer x")


class TestBasicExecutionContext(unittest.TestCase):
    """The second credential reference resolves through the same one-take source."""

    def _context(self, password_ref=None, bindings=None):
        source = HumanSuppliedCredentialSource(
            bindings if bindings is not None
            else {PRIMARY_REF: APP_ID, PASSWORD_REF: APP_SECRET})
        return AuthenticatedExecutionContext(
            program_id="73506", mission_id="msn-basic",
            authorization_id="lauth-basic", request_id="req-basic",
            method="GET",
            canonical_url_digest=AuthenticatedExecutionContext.url_digest(
                "https://dashboard.privy.io/v1/accounts"),
            credential_reference=PRIMARY_REF,
            basic_password_credential_reference=password_ref,
            expires_epoch=2_000_000_000, source=source), source

    def test_context_records_the_second_reference(self):
        ctx, _ = self._context(password_ref=PASSWORD_REF)
        self.assertEqual(ctx.basic_password_credential_reference, PASSWORD_REF)

    def test_context_defaults_to_none_without_a_second_reference(self):
        ctx, _ = self._context(password_ref=None)
        self.assertIsNone(ctx.basic_password_credential_reference)

    def test_empty_second_reference_is_refused(self):
        with self.assertRaises(AuthenticatedExecutionError):
            self._context(password_ref="  ", bindings={PRIMARY_REF: APP_ID})

    def test_second_reference_is_validated_as_opaque(self):
        # a reference containing whitespace/newline is rejected by the boundary
        with self.assertRaises(AuthenticatedExecutionError):
            self._context(password_ref="ref with space",
                          bindings={PRIMARY_REF: APP_ID})

    def test_claim_builds_basic_material(self):
        ctx, source = self._context(password_ref=PASSWORD_REF)
        material = ctx._claim_from_live_validation(
            program_id=ctx.program_id, mission_id=ctx.mission_id,
            authorization_id=ctx.authorization_id, request_id=ctx.request_id,
            method="GET", url="https://dashboard.privy.io/v1/accounts",
            authorization_credential_reference=PRIMARY_REF,
            live_validation_seal=_aec._LIVE_VALIDATION_SEAL)
        name, value = material.take_for_adapter()
        self.assertEqual(name, "Authorization")
        self.assertTrue(value.startswith("Basic "))
        decoded = base64.b64decode(value[len("Basic "):]).decode("utf-8")
        self.assertEqual(decoded, f"{APP_ID}:{APP_SECRET}")
        # both refs consumed exactly once
        self.assertTrue(source.exhausted)

    def test_claim_without_second_reference_still_builds_bearer(self):
        ctx, source = self._context(
            password_ref=None, bindings={PRIMARY_REF: APP_SECRET})
        material = ctx._claim_from_live_validation(
            program_id=ctx.program_id, mission_id=ctx.mission_id,
            authorization_id=ctx.authorization_id, request_id=ctx.request_id,
            method="GET", url="https://dashboard.privy.io/v1/accounts",
            authorization_credential_reference=PRIMARY_REF,
            live_validation_seal=_aec._LIVE_VALIDATION_SEAL)
        name, value = material.take_for_adapter()
        self.assertEqual(name, "Authorization")
        self.assertTrue(value.startswith("Bearer "))

    def test_missing_password_ref_is_not_resolvable(self):
        # the password reference was never bound: resolution must fail closed
        ctx, _ = self._context(
            password_ref=PASSWORD_REF, bindings={PRIMARY_REF: APP_ID})
        with self.assertRaises(AuthenticatedExecutionError):
            ctx._claim_from_live_validation(
                program_id=ctx.program_id, mission_id=ctx.mission_id,
                authorization_id=ctx.authorization_id, request_id=ctx.request_id,
                method="GET", url="https://dashboard.privy.io/v1/accounts",
                authorization_credential_reference=PRIMARY_REF,
                live_validation_seal=_aec._LIVE_VALIDATION_SEAL)


class TestBasicUsernameOnlyExecutionContext(unittest.TestCase):
    """The key-as-username scheme: the API key Base64-encodes as the username
    and the password is blank (Insightly's documented scheme)."""

    def _context(self, bindings=None, **kw):
        source = HumanSuppliedCredentialSource(
            bindings if bindings is not None else {PRIMARY_REF: APP_ID})
        kw.setdefault("basic_username_only", True)
        return AuthenticatedExecutionContext(
            program_id="48043", mission_id="msn-insightly",
            authorization_id="lauth-insightly", request_id="req-insightly",
            method="GET",
            canonical_url_digest=AuthenticatedExecutionContext.url_digest(
                "https://api.na1.insightly.com/v3.1/Users/Me"),
            credential_reference=PRIMARY_REF,
            expires_epoch=2_000_000_000, source=source, **kw), source

    def test_flag_is_recorded(self):
        ctx, _ = self._context()
        self.assertTrue(ctx.basic_username_only)

    def test_flag_defaults_false_and_keeps_existing_behaviour(self):
        ctx, _ = self._context(basic_username_only=False)
        self.assertFalse(ctx.basic_username_only)

    def test_flag_and_password_ref_are_mutually_exclusive(self):
        with self.assertRaises(AuthenticatedExecutionError):
            self._context(bindings={PRIMARY_REF: APP_ID, PASSWORD_REF: APP_SECRET},
                          basic_password_credential_reference=PASSWORD_REF)

    def test_non_boolean_flag_is_refused(self):
        with self.assertRaises(AuthenticatedExecutionError):
            self._context(bindings={PRIMARY_REF: APP_ID},
                          basic_username_only="yes")

    def test_claim_builds_basic_material_with_blank_password(self):
        ctx, source = self._context()
        material = ctx._claim_from_live_validation(
            program_id=ctx.program_id, mission_id=ctx.mission_id,
            authorization_id=ctx.authorization_id, request_id=ctx.request_id,
            method="GET", url="https://api.na1.insightly.com/v3.1/Users/Me",
            authorization_credential_reference=PRIMARY_REF,
            live_validation_seal=_aec._LIVE_VALIDATION_SEAL)
        name, value = material.take_for_adapter()
        self.assertEqual(name, "Authorization")
        self.assertTrue(value.startswith("Basic "))
        decoded = base64.b64decode(value[len("Basic "):]).decode("utf-8")
        self.assertEqual(decoded, f"{APP_ID}:")
        # only the primary reference was consumed, exactly once
        self.assertTrue(source.exhausted)

    def test_material_is_single_read(self):
        ctx, _ = self._context()
        material = ctx._claim_from_live_validation(
            program_id=ctx.program_id, mission_id=ctx.mission_id,
            authorization_id=ctx.authorization_id, request_id=ctx.request_id,
            method="GET", url="https://api.na1.insightly.com/v3.1/Users/Me",
            authorization_credential_reference=PRIMARY_REF,
            live_validation_seal=_aec._LIVE_VALIDATION_SEAL)
        material.take_for_adapter()
        with self.assertRaises(Exception):
            material.take_for_adapter()


class _Resp:
    def __init__(self, body=b"{}"):
        self._body = body
        self.headers = {"Content-Type": "application/json"}
        self.status_code = 200
        self.url = "https://dashboard.privy.io/v1/accounts"

    def iter_content(self, chunk_size=8192):
        yield self._body

    def close(self):
        pass


URL = "https://dashboard.privy.io/v1/accounts"


def _basic_value(payload: str) -> str:
    return "Basic " + base64.b64encode(payload.encode()).decode("ascii")


def _make_request(test_parameters: dict) -> ControlledResearchRequest:
    from agent.controlled_execution import ControlledExecutionGate
    from agent.research_planning import EvidenceReference, EvidenceType
    from agent.approval_gate import BoundedResearchPlan
    from agent.approval_gate import (AuthorizationDecision, DecisionType)
    from ingestion.transport import (PROVENANCE_TOKEN_FACTORY,
                                     ProvenanceClassification)
    token = PROVENANCE_TOKEN_FACTORY.create(
        "HttpHackerOneProgramTransport", request_id="basic-auth-test")
    assert token.classification is ProvenanceClassification.EXECUTION_AUTHORIZED
    plan = BoundedResearchPlan(
        task_id="tc-basic-auth", program_id="73506",
        decision=DecisionType.APPROVED, reviewer="human-operator",
        decision_rationale="operator directive",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="in-scope dashboard.privy.io GET",
        title="basic auth test", description="basic auth test",
        category="reconnaissance", priority="high", rationale="basic auth test",
        operation_category="live_validation",
        evidence_references=[EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="url",
            source_value=URL, program_id="73506")],
        authorized_scope_summary="hostname dashboard.privy.io, GET, port 443",
        applicable_restrictions=["no crawling", "no fuzzing"],
        provenance_token=token)
    request = ControlledExecutionGate().create_controlled_request(
        plan, ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="basic auth test")
    object.__setattr__(request, "test_parameters", dict(test_parameters))
    return request


def _permit(header_value):
    """Build a real one-take permit.

    The adapter's sanction gate is an isinstance check against the module's
    own permit type, so a stand-in duck type is refused by design; the permit
    is built through the same constructor the production claim path uses.
    """
    material = CredentialTransportMaterial(
        transport_type=(CredentialTransportType.BASIC_AUTH
                        if header_value.startswith("Basic ")
                        else CredentialTransportType.BEARER_TOKEN),
        header_name="Authorization", header_value=header_value)
    return _aec._AuthenticatedTransportPermit(material, _aec._PERMIT_SEAL)


def _run_adapter(header_value, server_body):
    """Run the adapter end-to-end with a mocked transport.

    Returns (result, sent_headers).  Mirrors the proven setup in
    test_documented_app_id_header.py: provenance token, scope validator and
    rate limiter are all satisfied so the request actually reaches the
    (mocked) transport.
    """
    from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
    from scope_validator import AuthorizationResult, ScopeValidator
    import types
    request = _make_request({"test_case_id": "tc-basic-auth",
                             "documented_app_id": APP_ID})
    adapter = HttpGetEvidenceAdapter(scope_validator=ScopeValidator())
    sent = {}

    def fake_get(url, **kwargs):
        sent["url"] = url
        sent["headers"] = dict(kwargs.get("headers") or {})
        return _Resp(server_body)

    adapter.rate_limiter = types.SimpleNamespace(
        try_acquire=lambda host: (True, "ok"))
    with mock.patch("agent.http_get_evidence_adapter.requests.get", fake_get),             mock.patch.object(ScopeValidator, "validate",
                              lambda self, program_id, host:
                              AuthorizationResult.AUTHORIZED),             mock.patch.object(ScopeValidator, "validate_url",
                              lambda self, program_id, url:
                              AuthorizationResult.AUTHORIZED):
        result = adapter.collect_evidence(
            request, authenticated_permit=_permit(header_value))
    return result, sent


class TestAdapterBasicChannel(unittest.TestCase):
    """The frozen adapter must accept Basic material and redact it fully."""

    def test_basic_header_is_attached(self):
        value = _basic_value(f"{APP_ID}:{APP_SECRET}")
        _, sent = _run_adapter(value, b"{}")
        self.assertEqual(sent["headers"]["Authorization"], value)
        self.assertEqual(sent["headers"]["privy-app-id"], APP_ID)

    def test_encoded_basic_value_is_redacted_from_preview(self):
        encoded = base64.b64encode(
            f"{APP_ID}:{APP_SECRET}".encode()).decode("ascii")
        value = "Basic " + encoded
        # a hostile endpoint reflects the encoded credential
        result, _ = _run_adapter(value, ('{"echo":"' + encoded + '"}').encode())
        blob = json.dumps(_lines(result))
        self.assertNotIn(encoded, blob)
        self.assertIn("[REDACTED]", blob)

    def test_raw_secret_is_redacted_from_preview(self):
        value = _basic_value(f"{APP_ID}:{APP_SECRET}")
        # a hostile endpoint echoes the raw password (not the encoded form)
        result, _ = _run_adapter(value, ('{"echo":"' + APP_SECRET + '"}').encode())
        blob = json.dumps(_lines(result))
        self.assertNotIn(APP_SECRET, blob)

    def test_raw_username_is_redacted_from_preview(self):
        value = _basic_value(f"{APP_ID}:{APP_SECRET}")
        result, _ = _run_adapter(value, ('{"echo":"' + APP_ID + '"}').encode())
        blob = json.dumps(_lines(result))
        self.assertNotIn(APP_ID, blob)

    def test_bearer_material_still_accepted(self):
        _, sent = _run_adapter("Bearer opaque-value", b"{}")
        self.assertEqual(sent["headers"]["Authorization"], "Bearer opaque-value")

    def test_non_bearer_non_basic_is_rejected(self):
        """Only Bearer and Basic are sanctioned, and the invariant is enforced
        where the material is built, so no unsanctioned value can ever reach
        the adapter's header assignment."""
        with self.assertRaises(CredentialResolutionError):
            CredentialTransportMaterial(
                transport_type=CredentialTransportType.BEARER_TOKEN,
                header_name="X-Auth", header_value="Bearer x")
        with self.assertRaises(CredentialResolutionError):
            CredentialTransportMaterial(
                transport_type=CredentialTransportType.BASIC_AUTH,
                header_name="Authorization", header_value="Digest x")


def _lines(result) -> list:
    if isinstance(result, tuple):
        result = result[0]
    return list(getattr(result, "evidence_collected", []) or [])


if __name__ == "__main__":
    unittest.main()
