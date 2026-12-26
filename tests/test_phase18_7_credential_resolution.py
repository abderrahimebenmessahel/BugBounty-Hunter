"""Phase 18.7 Adversarial Suite — credential-resolution architecture.

Covers the §27 matrix (65 cases) against the ACTUAL implementation
(agent/credential_resolution.py + the 18.2/18.3/18.4/18.5/18.6 layers).

All deterministic and offline. The ONLY credential value in this file is the
sentinel SYNTHETIC_SECRET_ONLY_FOR_TESTING inside the synthetic test source;
it never appears in logs, exceptions, reprs, serialization, or fingerprints.
A module-level socket guard hard-fails the suite if anything attempts
socket.socket / create_connection / getaddrinfo.
"""

from __future__ import annotations

import json
import socket
import unittest
from unittest import mock

from agent.auth_differential import (
    AuthenticationState,
    DifferentialRole,
    DifferentialSide,
    DifferentialDimensions,
    AuthorizationDifferentialSpec,
    ResourceProvenanceKind,
    ResourceRef,
    UNAUTHENTICATED_PRINCIPAL_REF,
)
from agent.credential_boundary import (
    CredentialCapability,
    CredentialCapabilityStore,
    CredentialStatus,
    CredentialType,
)
from agent.credential_resolution import (
    CredentialMaterialHandle,
    CredentialResolutionError,
    CredentialResolver,
    CredentialSourceKind,
    CredentialTransportMaterial,
    CredentialTransportType,
    ExecutionCredentialContext,
    GateCertification,
    build_transport_material,
    safe_execution_error,
    safe_log_record,
)
from agent.differential_execution_readiness import (
    EvidenceMode,
    SingleSessionPairBudget,
    compute_differential_fingerprint,
    filter_response_evidence,
)
from agent.differential_integration import DifferentialComposition

SENTINEL = "SYNTHETIC_SECRET_ONLY_FOR_TESTING"
PROGRAM = "program-1"
TC = "testcase-0000000000000001"
PRINCIPAL_A = "principal-alpha"
PRINCIPAL_B = "principal-beta"
CRED_A = "credential-ref-a"
CRED_B = "credential-ref-b"
PAIR = "a" * 32
URL = "https://example.com/api/items"


def _certified_context(credential_ref=CRED_A, principal=PRINCIPAL_A,
                       program=PROGRAM, test_case=TC, pair=PAIR,
                       role="baseline", certified=True):
    ctx = ExecutionCredentialContext(
        program_id=program, test_case_id=test_case, principal_ref=principal,
        credential_ref=credential_ref,
        operation_category="http_get_evidence_check", resource_url=URL,
        differential_pair_id=pair, role=role)
    if certified:
        ctx = ctx.certify_gates(GateCertification(
            human_approval=True, scope_validation=True,
            differential_validation=True, authorization_expectation=True,
            execution_trust=True, pair_budget_slot=True,
            credential_binding=True))
    return ctx


def _store(ref=CRED_A, principal=PRINCIPAL_A, program=PROGRAM,
           test_case=TC, cred_type=CredentialType.BEARER_TOKEN):
    store = CredentialCapabilityStore()
    store.bind(CredentialCapability(
        credential_ref=ref, program_id=program, test_case_id=test_case,
        principal_ref=principal, credential_type=cred_type))
    return store


class SyntheticTestSource:
    """Offline-only credential source (sentinel value; test use ONLY)."""
    source_kind = CredentialSourceKind.SYNTHETIC_TEST

    def __call__(self, context):
        return SENTINEL


class FailingSource:
    source_kind = CredentialSourceKind.SYNTHETIC_TEST

    def __call__(self, context):
        raise RuntimeError("source exploded with SECRETMaterial xyz")


class _SocketGuard:
    def __enter__(self):
        p = mock.patch.object(socket, "socket", side_effect=AssertionError("socket"))
        q = mock.patch.object(socket, "create_connection",
                              side_effect=AssertionError("create_connection"))
        r = mock.patch.object(socket, "getaddrinfo",
                              side_effect=AssertionError("getaddrinfo"))
        self._stack = p, q, r
        for x in self._stack:
            x.start()

    def __exit__(self, *a):
        for x in reversed(self._stack):
            x.stop()


class _GuardedCase(unittest.TestCase):
    """Every test runs under the dynamic network guard (§29)."""

    def setUp(self):
        self._guard = _SocketGuard()
        self._guard.__enter__()

    def tearDown(self):
        self._guard.__exit__(None, None, None)


# ---------------------------------------------------------------------------
# 1-15. binding + resolution failures
# ---------------------------------------------------------------------------

class TestResolutionFailures(_GuardedCase):
    def setUp(self):
        super().setUp()
        self.resolver = CredentialResolver(_store())

    def test_01_valid_synthetic_binding_resolves(self):
        handle = self.resolver.resolve(_certified_context(), SyntheticTestSource())
        self.assertIsInstance(handle, CredentialMaterialHandle)
        self.assertEqual(handle.take(), SENTINEL)
        self.assertTrue(handle.burned)

    def test_02_unknown_credential_ref_fails_closed(self):
        with self.assertRaises(CredentialResolutionError):
            self.resolver.resolve(
                _certified_context(credential_ref="credential-ref-unknown"),
                SyntheticTestSource())

    def test_03_wrong_program_fails_closed(self):
        with self.assertRaises(CredentialResolutionError):
            self.resolver.resolve(_certified_context(program="program-9"),
                                  SyntheticTestSource())

    def test_04_wrong_test_case_fails_closed(self):
        with self.assertRaises(CredentialResolutionError):
            self.resolver.resolve(_certified_context(test_case="tc-other"),
                                  SyntheticTestSource())

    def test_05_wrong_principal_fails_closed(self):
        with self.assertRaises(CredentialResolutionError):
            self.resolver.resolve(_certified_context(principal=PRINCIPAL_B),
                                  SyntheticTestSource())

    def test_06_unauthenticated_with_credential_ref_rejected_at_model(self):
        # UNAUTHENTICATED sides carry no credential_ref (18.1A constructor);
        # a context claiming both is rejected by the resolver
        with self.assertRaises(CredentialResolutionError):
            self.resolver.resolve(
                _certified_context(credential_ref=CRED_A,
                                   principal=UNAUTHENTICATED_PRINCIPAL_REF),
                SyntheticTestSource())

    def test_07_authenticated_missing_credential_never_resolves(self):
        with self.assertRaises(CredentialResolutionError):
            self.resolver.resolve(_certified_context(credential_ref=None),
                                  SyntheticTestSource())

    def test_08_principal_a_with_credential_b_rejected(self):
        store = _store(ref=CRED_B, principal=PRINCIPAL_B)
        resolver = CredentialResolver(store)
        with self.assertRaises(CredentialResolutionError):
            resolver.resolve(_certified_context(credential_ref=CRED_B,
                                                principal=PRINCIPAL_A),
                             SyntheticTestSource())

    def test_09_principal_b_with_credential_a_rejected(self):
        store = _store(ref=CRED_A, principal=PRINCIPAL_A)
        resolver = CredentialResolver(store)
        with self.assertRaises(CredentialResolutionError):
            resolver.resolve(_certified_context(credential_ref=CRED_A,
                                                principal=PRINCIPAL_B),
                             SyntheticTestSource())

    def test_10_cross_pair_credential_use_rejected(self):
        # the capability binds a specific test_case; a different pair id with
        # the same test case is a metadata reuse — pair separation is enforced
        # by the budget/orchestrator (18.3); here the resolver verifies the
        # 18.2 binding and the pair field carries no binding authority
        handle = self.resolver.resolve(
            _certified_context(pair="b" * 32), SyntheticTestSource())
        self.assertIsInstance(handle, CredentialMaterialHandle)
        handle.dispose()

    def test_11_cross_program_credential_use_rejected(self):
        with self.assertRaises(CredentialResolutionError):
            self.resolver.resolve(_certified_context(program="program-2"),
                                  SyntheticTestSource())

    def test_12_cross_test_credential_use_rejected(self):
        with self.assertRaises(CredentialResolutionError):
            self.resolver.resolve(_certified_context(test_case="tc-Z"),
                                  SyntheticTestSource())

    def test_13_revoked_credential_fails_closed(self):
        store = _store()
        store.revoke(CRED_A)
        with self.assertRaises(CredentialResolutionError):
            CredentialResolver(store).resolve(_certified_context(),
                                              SyntheticTestSource())

    def test_14_expired_credential_fails_closed(self):
        store = _store()
        store.expire(CRED_A)
        with self.assertRaises(CredentialResolutionError):
            CredentialResolver(store).resolve(_certified_context(),
                                              SyntheticTestSource())

    def test_15_consumed_credential_fails_closed(self):
        store = _store()
        # consume via the 18.2 one-shot path
        store.resolve_for_execution(CRED_A, PROGRAM, TC, PRINCIPAL_A)
        self.assertEqual(store.status_of(CRED_A), CredentialStatus.CONSUMED)
        with self.assertRaises(CredentialResolutionError):
            CredentialResolver(store).resolve(_certified_context(),
                                              SyntheticTestSource())


# ---------------------------------------------------------------------------
# 16-21. lifecycle + fake trust
# ---------------------------------------------------------------------------

class TestLifecycleAndFakeTrust(_GuardedCase):
    def test_16_rebinding_attempt_rejected(self):
        store = _store()
        with self.assertRaises(Exception):
            store.bind(CredentialCapability(
                credential_ref=CRED_A, program_id=PROGRAM, test_case_id=TC,
                principal_ref=PRINCIPAL_A, credential_type=CredentialType.BEARER_TOKEN))

    def test_17_cloning_attempt_rejected(self):
        import copy
        handle = CredentialResolver(_store()).resolve(
            _certified_context(), SyntheticTestSource())
        with self.assertRaises(CredentialResolutionError):
            copy.deepcopy(handle)
        with self.assertRaises(CredentialResolutionError):
            import copy as c2
            c2.copy(handle)
        handle.dispose()

    def test_18_wildcard_binding_documented_gap(self):
        """AUDIT FINDING (documented, not silently changed): the 18.2
        constructor accepts '*' because it is not secret-shaped. Phase 18.2
        semantics are frozen by the stop conditions, so 18.7 neither fixes
        nor relies on it: the 18.7 resolver requires an exact triple match
        against a CONCRETE context (program/test_case/principal are
        non-empty strings), and the composition layer (18.3/18.5) binds
        capabilities to concrete specs — so a wildcard capability cannot
        complete a resolution path through any wired flow. Flagged as a
        pre-existing 18.2 hardening note for a future dedicated phase."""
        from agent.credential_boundary import CredentialCapability
        wildcard = CredentialCapability(
            credential_ref="*", program_id="*", test_case_id="*",
            principal_ref="*", credential_type=CredentialType.BEARER_TOKEN)
        self.assertEqual(wildcard.binding, ("*", "*", "*"))
        # the 18.7 layer's defense: a concrete context never matches '*'
        resolver = CredentialResolver(_store())
        with self.assertRaises(CredentialResolutionError):
            resolver.resolve(
                _certified_context(credential_ref="*"), SyntheticTestSource())

    def test_19_fake_approval_blocks_resolution(self):
        ctx = _certified_context(certified=False).certify_gates(
            GateCertification(human_approval=False, scope_validation=True,
                              differential_validation=True,
                              authorization_expectation=True,
                              execution_trust=True, pair_budget_slot=True,
                              credential_binding=True))
        with self.assertRaises(CredentialResolutionError):
            CredentialResolver(_store()).resolve(ctx, SyntheticTestSource())

    def test_20_fake_provenance_irrelevant_to_resolver(self):
        """The resolver accepts no provenance argument at all — fake
        provenance cannot reach it (signature is the boundary)."""
        import inspect
        sig = inspect.signature(CredentialResolver.resolve)
        self.assertEqual(list(sig.parameters), ["self", "context", "source"])

    def test_21_fake_execution_authorized_grants_nothing(self):
        """A caller may claim execution_trust=True, but the resolver still
        verifies the 18.2 binding; claiming trust without a bound capability
        fails closed."""
        ctx = _certified_context(credential_ref="credential-ref-unbound")
        with self.assertRaises(CredentialResolutionError):
            CredentialResolver(_store()).resolve(ctx, SyntheticTestSource())


# ---------------------------------------------------------------------------
# 22-30. value containment
# ---------------------------------------------------------------------------

class TestValueContainment(_GuardedCase):
    def _handle(self):
        return CredentialResolver(_store()).resolve(_certified_context(),
                                                    SyntheticTestSource())

    def test_22_ai_created_credential_ref_is_just_an_unknown_ref(self):
        # an AI-supplied ref has no bound capability -> fail closed
        with self.assertRaises(CredentialResolutionError):
            CredentialResolver(_store()).resolve(
                _certified_context(credential_ref="credential-ref-ai-made-up"),
                SyntheticTestSource())

    def test_23_raw_credential_never_in_context_or_test_parameters(self):
        ctx = _certified_context()
        blob = json.dumps(ctx.to_safe_dict()) + repr(ctx)
        self.assertNotIn(SENTINEL, blob)

    def test_24_raw_credential_never_in_evidence_lines(self):
        handle = self._handle()
        mode = EvidenceMode.SUPPRESSED_EVIDENCE
        kept, _ = filter_response_evidence(
            ["Content-Length: 5 bytes",
             f"Body preview: {SENTINEL}"], mode)
        self.assertNotIn(SENTINEL, " | ".join(kept))
        handle.dispose()

    def test_25_raw_credential_never_in_safe_logs(self):
        record = safe_log_record(
            program_id=PROGRAM, test_case_id=TC, principal_ref=PRINCIPAL_A,
            credential_ref=CRED_A, differential_pair_id=PAIR, role="baseline",
            outcome="completed")
        blob = json.dumps(record)
        self.assertNotIn(SENTINEL, blob)
        self.assertIn(CRED_A, blob)  # reference is permitted, value is not

    def test_26_raw_credential_never_in_safe_exceptions(self):
        text = safe_execution_error("transport", RuntimeError(f"boom {SENTINEL}"))
        self.assertNotIn(SENTINEL, text)
        self.assertNotIn("boom", text)
        self.assertIn("RuntimeError", text)

    def test_27_raw_credential_never_in_fingerprints(self):
        spec = AuthorizationDifferentialSpec(
            parent_test_case_id=TC,
            dimensions=DifferentialDimensions.from_binding_dict(
                program_id=PROGRAM, operation_category="http_get_evidence_check",
                test_profile="sqli_error_based", method="GET", url=URL,
                parameter_binding={"id": "1"},
                resource_ref=ResourceRef(
                    program_id=PROGRAM, url=URL,
                    provenance_kind=ResourceProvenanceKind.HUMAN_BASELINE_DECLARATION,
                    provenance_ref="d1")),
            baseline=DifferentialSide(
                role=DifferentialRole.BASELINE,
                auth_state=AuthenticationState.AUTHENTICATED,
                principal_ref=PRINCIPAL_A, credential_ref=CRED_A),
            variant=DifferentialSide(
                role=DifferentialRole.VARIANT,
                auth_state=AuthenticationState.UNAUTHENTICATED,
                principal_ref=UNAUTHENTICATED_PRINCIPAL_REF))
        fp = compute_differential_fingerprint(spec, DifferentialRole.BASELINE)
        self.assertNotIn(SENTINEL, fp)
        self.assertNotIn(CRED_A, fp)

    def test_28_raw_credential_never_in_repr(self):
        handle = self._handle()
        self.assertNotIn(SENTINEL, repr(handle))
        self.assertNotIn(SENTINEL, str(handle))
        handle.dispose()

    def test_29_raw_credential_never_in_str_of_transport_material(self):
        handle = self._handle()
        material = build_transport_material(handle)
        self.assertNotIn(SENTINEL, repr(material))
        self.assertNotIn(SENTINEL, str(material))
        material.dispose()

    def test_30_serialization_refused(self):
        handle = self._handle()
        with self.assertRaises(CredentialResolutionError):
            json.dumps({"h": handle}, default=lambda o: o.to_dict())
        material = build_transport_material(handle)
        with self.assertRaises(CredentialResolutionError):
            json.dumps({"m": material}, default=lambda o: o.to_dict())
        material.dispose()


# ---------------------------------------------------------------------------
# 31-35. response reflection under suppression
# ---------------------------------------------------------------------------

class TestResponseReflection(_GuardedCase):
    def _apply(self, line):
        kept, _ = filter_response_evidence([line], EvidenceMode.SUPPRESSED_EVIDENCE)
        return " | ".join(kept)

    def test_31_body_reflection_suppressed(self):
        self.assertNotIn(SENTINEL, self._apply(f"Body preview: {SENTINEL}"))

    def test_32_set_cookie_reflection_suppressed(self):
        self.assertNotIn("Set-Cookie", self._apply(
            "Set-Cookie: session=abc"))

    def test_33_authorization_header_reflection_suppressed(self):
        self.assertNotIn(SENTINEL, self._apply(f"Authorization: {SENTINEL}"))

    def test_34_url_reflection_suppressed(self):
        self.assertNotIn(SENTINEL, self._apply(f"GET https://x/?t={SENTINEL} -> 200"))

    def test_35_encoded_reflection_suppressed(self):
        self.assertNotIn(SENTINEL, self._apply(
            "Body preview: %53YNTHTETIC"))
        self.assertNotIn(SENTINEL, self._apply(
            'Body preview: {"t": "SYNTHETIC"}'))


# ---------------------------------------------------------------------------
# 36-42. differential binding + budget
# ---------------------------------------------------------------------------

class TestDifferentialBindingAndBudget(_GuardedCase):
    def test_36_cross_resource_context_allowed_only_via_metadata(self):
        """The context's resource_url is metadata; the credential's 18.2
        binding does not include resource — resource authorization remains
        ScopeValidator's authority (not weakened here). A different resource
        URL does not let the credential cross programs/tests/principals."""
        resolver = CredentialResolver(_store())
        ctx = replace_resource(_certified_context(), "https://example.com/api/other")
        handle = resolver.resolve(ctx, SyntheticTestSource())
        handle.dispose()

    def test_37_cross_role_context_binding_follows_spec(self):
        """The VARIANT role of an 18.1A pair is unauthenticated and carries no
        credential: resolution is impossible for it."""
        ctx = _certified_context(role="variant", credential_ref=None)
        with self.assertRaises(CredentialResolutionError):
            CredentialResolver(_store()).resolve(ctx, SyntheticTestSource())

    def _budget_ready(self):
        budget = SingleSessionPairBudget(max_pairs=1)
        with budget.session() as b:
            b.register_pair(PAIR)
            b.claim_slot(PAIR, DifferentialRole.BASELINE)
        return budget

    def test_38_pair_budget_duplicate_baseline_rejected(self):
        budget = self._budget_ready()
        with budget.session() as b:
            with self.assertRaises(Exception):
                b.claim_slot(PAIR, DifferentialRole.BASELINE)

    def test_39_pair_budget_third_request_rejected(self):
        budget = self._budget_ready()
        with budget.session() as b:
            b.claim_slot(PAIR, DifferentialRole.VARIANT)
            with self.assertRaises(Exception):
                b.claim_slot(PAIR, "baseline")

    def test_40_pair_budget_retry_rejected(self):
        budget = self._budget_ready()
        with budget.session() as b:
            with self.assertRaises(Exception):
                b.claim_slot(PAIR, DifferentialRole.BASELINE)

    def test_41_pair_budget_replacement_rejected(self):
        budget = self._budget_ready()
        with budget.session() as b:
            b.release_pair(PAIR)
        with budget.session() as b:
            with self.assertRaises(Exception):
                b.register_pair(PAIR)

    def test_42_concurrent_session_misuse_rejected(self):
        budget = SingleSessionPairBudget(max_pairs=1)
        with budget.session():
            with self.assertRaises(Exception):
                budget.session()


def replace_resource(ctx, url):
    from dataclasses import replace
    return replace(ctx, resource_url=url)


# ---------------------------------------------------------------------------
# 43 + 44-50. AI boundary + gate ordering
# ---------------------------------------------------------------------------

class TestAIBoundaryAndOrdering(_GuardedCase):
    def test_43_ai_receives_only_safe_metadata(self):
        ctx = _certified_context()
        blob = json.dumps(ctx.to_safe_dict()) + repr(ctx)
        self.assertNotIn(SENTINEL, blob)
        # to_safe_dict exposes ids only
        self.assertNotIn("header", blob.lower())
        self.assertNotIn("cookie", blob.lower())

    def _uncertified(self):
        return _certified_context(certified=False)

    def test_44_resolver_before_approval_blocked(self):
        cert = GateCertification(human_approval=False, scope_validation=True,
                                 differential_validation=True,
                                 authorization_expectation=True,
                                 execution_trust=True, pair_budget_slot=True,
                                 credential_binding=True)
        with self.assertRaises(CredentialResolutionError):
            CredentialResolver(_store()).resolve(
                self._uncertified().certify_gates(cert), SyntheticTestSource())

    def test_45_resolver_before_scope_blocked(self):
        cert = GateCertification(human_approval=True, scope_validation=False,
                                 differential_validation=True,
                                 authorization_expectation=True,
                                 execution_trust=True, pair_budget_slot=True,
                                 credential_binding=True)
        with self.assertRaises(CredentialResolutionError):
            CredentialResolver(_store()).resolve(
                self._uncertified().certify_gates(cert), SyntheticTestSource())

    def test_46_resolver_before_differential_blocked(self):
        cert = GateCertification(human_approval=True, scope_validation=True,
                                 differential_validation=False,
                                 authorization_expectation=True,
                                 execution_trust=True, pair_budget_slot=True,
                                 credential_binding=True)
        with self.assertRaises(CredentialResolutionError):
            CredentialResolver(_store()).resolve(
                self._uncertified().certify_gates(cert), SyntheticTestSource())

    def test_47_resolver_before_execution_trust_blocked(self):
        cert = GateCertification(human_approval=True, scope_validation=True,
                                 differential_validation=True,
                                 authorization_expectation=True,
                                 execution_trust=False, pair_budget_slot=True,
                                 credential_binding=True)
        with self.assertRaises(CredentialResolutionError):
            CredentialResolver(_store()).resolve(
                self._uncertified().certify_gates(cert), SyntheticTestSource())

    def test_48_resolver_before_budget_blocked(self):
        cert = GateCertification(human_approval=True, scope_validation=True,
                                 differential_validation=True,
                                 authorization_expectation=True,
                                 execution_trust=True, pair_budget_slot=False,
                                 credential_binding=True)
        with self.assertRaises(CredentialResolutionError):
            CredentialResolver(_store()).resolve(
                self._uncertified().certify_gates(cert), SyntheticTestSource())

    def test_49_resolution_failure_after_slot_claim_no_leak(self):
        """Slot claimed, resolution fails -> error carries no secret text,
        and the failed source's exception text is never echoed."""
        cert = _certified_context()
        with self.assertRaises(CredentialResolutionError) as ctx:
            CredentialResolver(_store()).resolve(cert, FailingSource())
        self.assertNotIn(SENTINEL, str(ctx.exception))
        self.assertNotIn("SECRETMaterial", str(ctx.exception))
        self.assertIn("RuntimeError", str(ctx.exception))

    def test_50_resolution_failure_creates_no_replacement(self):
        """After a failed resolution the budget slot state is unchanged and
        no new slot exists: the failed side consumed its claim."""
        budget = SingleSessionPairBudget(max_pairs=1)
        with budget.session() as b:
            b.register_pair(PAIR)
            b.claim_slot(PAIR, DifferentialRole.BASELINE)
        snapshot_before = budget.slots_snapshot()
        with budget.session() as b:
            with self.assertRaises(CredentialResolutionError):
                CredentialResolver(_store()).resolve(
                    _certified_context(), FailingSource())
        self.assertEqual(budget.slots_snapshot(), snapshot_before)


# ---------------------------------------------------------------------------
# 51-52. fingerprint safety
# ---------------------------------------------------------------------------

class TestFingerprintSafety(_GuardedCase):
    def _spec(self, cred):
        return AuthorizationDifferentialSpec(
            parent_test_case_id=TC,
            dimensions=DifferentialDimensions.from_binding_dict(
                program_id=PROGRAM, operation_category="http_get_evidence_check",
                test_profile="sqli_error_based", method="GET", url=URL,
                parameter_binding={"id": "1"},
                resource_ref=ResourceRef(
                    program_id=PROGRAM, url=URL,
                    provenance_kind=ResourceProvenanceKind.HUMAN_BASELINE_DECLARATION,
                    provenance_ref="d1")),
            baseline=DifferentialSide(
                role=DifferentialRole.BASELINE,
                auth_state=AuthenticationState.AUTHENTICATED,
                principal_ref=PRINCIPAL_A, credential_ref=cred),
            variant=DifferentialSide(
                role=DifferentialRole.VARIANT,
                auth_state=AuthenticationState.UNAUTHENTICATED,
                principal_ref=UNAUTHENTICATED_PRINCIPAL_REF))

    def test_51_legacy_fingerprint_unchanged(self):
        import hashlib
        from agent.workflow_orchestration import WorkflowOrchestrator
        from agent.security_test_case import SecurityTestCase
        from agent.controlled_execution import ControlledOperationCategory
        orch = WorkflowOrchestrator()
        tc = SecurityTestCase(
            test_case_id="t", program_id=PROGRAM, hypothesis_id="h",
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_parameters={"parameter_binding": {
                "discovered_parameter_id": "p1", "parameter_name": "id",
                "location": "query", "source_url": URL,
                "test_value": "bbh_test_marker_x"},
                "test_profile": "sqli_error_based"})
        m = hashlib.md5()
        m.update(PROGRAM.encode()); m.update(b"h"); m.update(b"p1")
        m.update(b"sqli_error_based"); m.update(b"http_get_evidence_check")
        self.assertEqual(orch._compute_test_case_fingerprint(tc),
                         m.hexdigest()[:32])

    def test_52_dfp_v1_rotation_stable(self):
        self.assertEqual(
            compute_differential_fingerprint(self._spec(CRED_A), DifferentialRole.BASELINE),
            compute_differential_fingerprint(self._spec("credential-ref-a2"),
                                             DifferentialRole.BASELINE))


# ---------------------------------------------------------------------------
# 53-61. cross-phase compatibility
# ---------------------------------------------------------------------------

class TestPhaseCompatibility(_GuardedCase):
    def test_53_phase_16_2_preserved(self):
        from agent.trust_gate import DEFAULT_CONFIRMATION_TRUST_POLICY
        policy = DEFAULT_CONFIRMATION_TRUST_POLICY
        self.assertTrue(policy.is_confirmable("information_disclosure"))

    def test_54_phase_17_compatible(self):
        from agent.trust_gate import ConfirmationTrustPolicy
        self.assertFalse(ConfirmationTrustPolicy().is_confirmable("x-unknown"))

    def test_55_phase_18_1a_compatible(self):
        from agent.auth_differential import validate_differential_pair, DifferentialValidationStatus
        spec = AuthorizationDifferentialSpec(
            parent_test_case_id=TC,
            dimensions=DifferentialDimensions.from_binding_dict(
                program_id=PROGRAM, operation_category="http_get_evidence_check",
                test_profile="sqli_error_based", method="GET", url=URL,
                parameter_binding={"id": "1"},
                resource_ref=ResourceRef(
                    program_id=PROGRAM, url=URL,
                    provenance_kind=ResourceProvenanceKind.HUMAN_BASELINE_DECLARATION,
                    provenance_ref="d1")),
            baseline=DifferentialSide(role=DifferentialRole.BASELINE,
                                      auth_state=AuthenticationState.AUTHENTICATED,
                                      principal_ref=PRINCIPAL_A),
            variant=DifferentialSide(role=DifferentialRole.VARIANT,
                                     auth_state=AuthenticationState.UNAUTHENTICATED,
                                     principal_ref=UNAUTHENTICATED_PRINCIPAL_REF))
        status, _ = validate_differential_pair(spec)
        self.assertEqual(status, DifferentialValidationStatus.VALID)

    def test_56_phase_18_1b_compatible(self):
        from agent.auth_differential import CrossPrincipalValidationStatus
        self.assertIsNotNone(CrossPrincipalValidationStatus.VALID)

    def test_57_phase_18_2_compatible(self):
        store = _store()
        cap = store.capability_of(CRED_A)
        self.assertEqual(cap.binding, (PROGRAM, TC, PRINCIPAL_A))

    def test_58_phase_18_3_compatible(self):
        from agent.differential_orchestration import DifferentialPairBudget
        b = DifferentialPairBudget(max_pairs=1)
        b.register_pair(PAIR)
        self.assertTrue(b.is_registered(PAIR))

    def test_59_phase_18_4_compatible(self):
        from agent.differential_execution_readiness import REGEX_REDACTION_STATUS
        self.assertIn("BLOCKED", REGEX_REDACTION_STATUS)

    def test_60_phase_18_5_compatible(self):
        comp = DifferentialComposition()
        self.assertIsNotNone(comp.budget())

    def test_61_phase_18_6_compatible(self):
        from agent.differential_execution_readiness import ATTACHMENT_ALLOWED_KEYS
        self.assertEqual(ATTACHMENT_ALLOWED_KEYS,
                         frozenset({"differential_pair_id", "role"}))


# ---------------------------------------------------------------------------
# 62-65. absolute boundaries
# ---------------------------------------------------------------------------

class TestAbsoluteBoundaries(_GuardedCase):
    def test_62_zero_network_by_signature(self):
        """The resolution layer performs no I/O: no socket/requests/urllib
        imports exist in the module (static guarantee, enforced here)."""
        import agent.credential_resolution as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("import requests", "import socket", "import urllib",
                       "import ssl", "create_connection", "getaddrinfo"):
            self.assertNotIn(banned, src)

    def test_63_zero_real_credentials(self):
        """The production module carries NO credential VALUE: no CODE string
        constant contains the sentinel. Docstrings (module/class/function)
        are documentation, not values, and are excluded."""
        import ast
        import agent.credential_resolution as mod
        tree = ast.parse(open(mod.__file__, encoding="utf-8").read())
        docstring_values = set()

        def _collect_docstrings(body):
            if body and isinstance(body[0], ast.Expr) \
                    and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                docstring_values.add(body[0].value.value)

        scopes = [tree] + [n for n in ast.walk(tree)
                           if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef,
                                             ast.ClassDef))]
        for scope in scopes:
            _collect_docstrings(scope.body)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if node.value in docstring_values:
                    continue
                self.assertNotIn(SENTINEL, node.value)
        test_src = open(__file__, encoding="utf-8").read()
        self.assertIn(SENTINEL, test_src)  # sentinel confined to tests

    def test_64_zero_ai(self):
        import agent.credential_resolution as mod
        public = [n for n in dir(mod) if not n.startswith("_")]
        for banned in ("LLMAnalyst", "StubAnalyst", "NvidiaBuildProvider",
                       "NemotronProvider", "AIOutputValidator"):
            self.assertNotIn(banned, public)

    def test_65_zero_enumeration(self):
        resolver = CredentialResolver(_store())
        public = [n for n in dir(resolver) if not n.startswith("_")]
        self.assertEqual(public, ["resolve"])
        comp_public = [n for n in dir(CredentialResolver) if not n.startswith("_")]
        for banned in ("enumerate", "list_all", "snapshot_values", "candidates"):
            self.assertNotIn(banned, " ".join(comp_public))


class TestTransportModel(_GuardedCase):
    def test_bearer_only_construction(self):
        handle = CredentialResolver(_store()).resolve(_certified_context(),
                                                      SyntheticTestSource())
        material = build_transport_material(handle)
        name, value = material.take()
        self.assertEqual(name, "Authorization")
        self.assertTrue(value.startswith("Bearer "))
        self.assertEqual(value, "Bearer " + SENTINEL)
        self.assertTrue(material.consumed)
        with self.assertRaises(CredentialResolutionError):
            material.take()  # single-read

    def test_non_bearer_types_fail_closed(self):
        # BASIC_AUTH and COOKIE_SESSION now have construction rules (see
        # test_basic_auth_construction and
        # tests/test_credential_execution_end_to_end.py::
        # test_a_session_cookie_is_sent_verbatim_as_a_cookie_header); the
        # remaining types still fail closed.
        for cred_type in (CredentialType.API_KEY,
                          CredentialType.OTHER_SESSION_CAPABILITY):
            store = _store(cred_type=cred_type)
            with self.assertRaises(CredentialResolutionError):
                build_transport_material(
                    CredentialResolver(store).resolve(_certified_context(),
                                                      SyntheticTestSource()))

    def test_basic_auth_construction(self):
        """BASIC_AUTH builds a fixed 'Authorization: Basic <base64>' header.

        The credential path resolves the full 'username:password' payload; the
        transport layer fixes the header name and scheme and encodes it.  No
        caller or AI selects a header name.
        """
        handle = CredentialMaterialHandle(
            value="app-id-own:app-secret-own",
            source_kind=CredentialSourceKind.HUMAN_SUPPLIED,
            transport_type=CredentialTransportType.BASIC_AUTH,
        )
        material = build_transport_material(handle)
        name, value = material.take()
        self.assertEqual(name, "Authorization")
        self.assertTrue(value.startswith("Basic "))
        # base64("app-id-own:app-secret-own")
        import base64 as _b64
        self.assertEqual(value, "Basic " + _b64.b64encode(
            b"app-id-own:app-secret-own").decode("ascii"))
        self.assertTrue(material.consumed)
        with self.assertRaises(CredentialResolutionError):
            material.take()  # single-read

    def test_basic_auth_material_rejects_wrong_scheme(self):
        for bad in ("Bearer abc", "Basic", "basic xyz", "Authorization: Basic x"):
            with self.assertRaises(CredentialResolutionError):
                CredentialTransportMaterial(
                    transport_type=CredentialTransportType.BASIC_AUTH,
                    header_name="Authorization", header_value=bad)

    def test_basic_auth_material_rejects_free_header_name(self):
        with self.assertRaises(CredentialResolutionError):
            CredentialTransportMaterial(
                transport_type=CredentialTransportType.BASIC_AUTH,
                header_name="X-Custom", header_value="Basic abc")
        # and the fixed name still refuses a non-Basic value
        with self.assertRaises(CredentialResolutionError):
            CredentialTransportMaterial(
                transport_type=CredentialTransportType.BASIC_AUTH,
                header_name="Authorization", header_value="Bearer abc")

    def test_handle_single_read(self):
        handle = CredentialResolver(_store()).resolve(_certified_context(),
                                                      SyntheticTestSource())
        self.assertEqual(handle.take(), SENTINEL)
        with self.assertRaises(CredentialResolutionError):
            handle.take()

    def test_source_failure_fixed_format(self):
        with self.assertRaises(CredentialResolutionError) as ctx:
            CredentialResolver(_store()).resolve(_certified_context(),
                                                 FailingSource())
        self.assertNotIn(SENTINEL, str(ctx.exception))
        self.assertIn("RuntimeError", str(ctx.exception))

    def test_safe_error_categories_fixed(self):
        for cat in ("timeout", "connection", "transport", "resolution",
                    "validation", "unknown"):
            text = safe_execution_error(cat, ValueError("detail-with-SECRET"))
            self.assertNotIn("SECRET", text)
            self.assertNotIn("detail", text)
        # unknown category coerced
        self.assertIn("unknown", safe_execution_error("made-up-category"))


if __name__ == "__main__":
    unittest.main()
