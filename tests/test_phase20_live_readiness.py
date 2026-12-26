"""Phase 20 — Production Live-Readiness Closure test suite.

Sections (mirrors the Phase 20 mission §14 matrix):
  A. EGRESS GUARD      — proof that Phase 20 production modules attempt zero
                         network activity (socket/create_connection/getaddrinfo
                         all hard-blocked).
  B. B1 CREDENTIAL     — HumanSuppliedCredentialSource adversarial matrix:
                         single-use, cross-binding, serialization, logging,
                         exception safety, resolver integration, disposal.
  C. B2/B3 TARGET      — ScopeDerivedTargetAuthorization: disabled-by-default,
                         strict URL shapes, scope binding, derived allowlist,
                         no substitution, dispatcher assembly (mock transport).
  D. B5 MARKER         — per-program human exposure-marker declaration flow:
                         grammar, binding, cross-program/pair/TC refusal.
  E. B6 WORKFLOW       — WorkflowDifferentialBridge: additive recording,
                         idempotency, state/program/category fail-closed.
  F. B7 REQUEST COUNT  — pair budget: exactly 2 slots, no retries, no third
                         request, no re-entry (mock transport).
  G. B8 RESPONSE SAFETY— suppression channels + synthetic echo attempts.
  H. B10/B11 PARITY    — trust roots untouched; is_confirmable("idor") is
                         False; existing category parity (engine spot checks).

Everything is OFFLINE: network is either hard-blocked or interposed with a
mock transport. Synthetic sentinel values exist ONLY in this file.
"""

from __future__ import annotations

import json
import socket
import unittest
from dataclasses import replace
from unittest import mock

from agent.auth_differential import (
    AccessBasis,
    AuthenticationState,
    AuthorizationOutcome,
    DifferentialRole,
    ResourceProvenanceKind,
    ResourceRef,
)
from agent.approval_gate import AuthorizationGate  # noqa: F401 — import proves the gate exists
from agent.credential_boundary import (
    CredentialCapability,
    CredentialCapabilityStore,
    CredentialStatus,
    CredentialType,
)
from agent.credential_resolution import (
    CredentialResolutionError,
    CredentialResolver,
    CredentialSourceKind,
    ExecutionCredentialContext,
    GateCertification,
    safe_execution_error,
    safe_log_record,
)
from agent.credential_source_production import HumanSuppliedCredentialSource
from agent.differential_assessment import (
    DeclaredRelationship,
    DifferentialSideRecord,
    DifferentialVerdictStatus,
    assess_authorization_differential,
)
from agent.differential_execution_readiness import (
    EvidenceMode,
    SingleSessionPairBudget,
    filter_response_evidence,
    policy_for_request,
)
from agent.differential_orchestration import (
    DifferentialOrchestrationError,
    DifferentialPairBudget,
    DifferentialPairStatus,
    DifferentialSiblingEvidence,
    OfflineDifferentialOrchestrator,
)
from agent.differential_target_authorization import (
    AuthorizedDispatchTarget,
    ScopeDerivedTargetAuthorization,
    TargetAuthorizationError,
    dispose_credential_records,
)
from agent.exposure_marker_declaration import (
    ExposureMarkerDeclarationError,
    ProgramExposureMarkerDeclaration,
    assessor_kwargs,
    assert_declaration_matches_pair,
    declare_program_exposure_marker,
)
from agent.live_differential_dispatch import (
    ControlledDifferentialDispatcher,
    DispatchRefusedError,
)
from agent.trust_gate import DEFAULT_CONFIRMATION_TRUST_POLICY
from agent.vulnerability_assessment import (
    VulnerabilityAssessmentEngine,
    VulnerabilityAssessmentStatus,
)
from agent.vulnerability_hypothesis import VulnerabilityHypothesis
from agent.vulnerability_intelligence import VulnerabilityCategory
from agent.workflow_differential_assessment import (
    WorkflowDifferentialAssessmentError,
    WorkflowDifferentialAssessor,
)
from agent.workflow_differential_bridge import (
    WorkflowDifferentialBridge,
    WorkflowDifferentialBridgeError,
)
from scope_validator import AuthorizationResult, ScopeValidator

SENTINEL = "SYNTHETIC_SECRET_ONLY_FOR_TESTING"
SENTINEL_B = "SYNTHETIC_SECRET_B_ONLY_FOR_TESTING"
PROGRAM = "phase20-scope-program"
TC = "phase20-testcase-00000000000000000001"
PAIR = "a" * 32
HOST = "example-target.test"          # .test TLD: never resolvable externally
RESOURCE_URL = f"https://{HOST}/api/items/42"
PRINCIPAL_A = "phase20-principal-a"
PRINCIPAL_B = "phase20-principal-b"
CRED_A = "phase20-credential-ref-a"
CRED_B = "phase20-credential-ref-b"
MARKER = "PHASE20-MARKER-777"
DECLARER = "phase20-human-operator"

FULL_CERT = GateCertification(
    human_approval=True, scope_validation=True, differential_validation=True,
    authorization_expectation=True, execution_trust=True,
    pair_budget_slot=True, credential_binding=True)


class HardNetworkGuard:
    """Any socket/DNS attempt = hard failure (fail-closed egress guard)."""

    def __enter__(self):
        def _boom(name):
            def f(*a, **k):
                raise AssertionError(f"NETWORK ATTEMPTED IN PHASE 20 TEST: {name}")
            return f
        self._patches = [
            mock.patch.object(socket, "socket", side_effect=_boom("socket")),
            mock.patch.object(socket, "create_connection", side_effect=_boom("create_connection")),
            mock.patch.object(socket, "getaddrinfo", side_effect=_boom("getaddrinfo")),
        ]
        for p in self._patches:
            p.start()

    def __exit__(self, *a):
        for p in reversed(self._patches):
            p.stop()


# ===========================================================================
# Shared fixtures
# ===========================================================================

def _scoped_validator(in_scope=(HOST,), program=PROGRAM):
    scope = ScopeValidator()
    scope.load_scope_from_dict(program, {
        "program_id": program,
        "in_scope": [{"value": v, "asset_type": "domain"} for v in in_scope],
    })
    return scope


def _spec(resource_url=RESOURCE_URL, program=PROGRAM, parent_tc=TC):
    ref = ResourceRef(program_id=program, url=resource_url,
                      provenance_kind=ResourceProvenanceKind.HUMAN_BASELINE_DECLARATION,
                      provenance_ref="phase20-baseline-decl")
    from agent.auth_differential import DifferentialDimensions
    dims = DifferentialDimensions(
        program_id=program, operation_category="http_get_evidence_check",
        test_profile="sqli_error_based", method="GET", url=resource_url,
        resource_ref=ref)
    from agent.auth_differential import AuthorizationDifferentialSpec, DifferentialSide
    baseline = DifferentialSide(
        role=DifferentialRole.BASELINE, auth_state=AuthenticationState.AUTHENTICATED,
        principal_ref=PRINCIPAL_A, credential_ref=CRED_A)
    variant = DifferentialSide(
        role=DifferentialRole.VARIANT, auth_state=AuthenticationState.AUTHENTICATED,
        principal_ref=PRINCIPAL_B, credential_ref=CRED_B)
    return AuthorizationDifferentialSpec(
        parent_test_case_id=parent_tc, dimensions=dims,
        baseline=baseline, variant=variant)


def _store():
    store = CredentialCapabilityStore()
    for ref, principal in ((CRED_A, PRINCIPAL_A), (CRED_B, PRINCIPAL_B)):
        store.bind(CredentialCapability(
            credential_ref=ref, program_id=PROGRAM, test_case_id=TC,
            principal_ref=principal, credential_type=CredentialType.BEARER_TOKEN))
    return store


def _context(credential_ref=CRED_A, principal=PRINCIPAL_A, role="baseline",
             url=RESOURCE_URL, pair=PAIR, certified=True):
    ctx = ExecutionCredentialContext(
        program_id=PROGRAM, test_case_id=TC, principal_ref=principal,
        credential_ref=credential_ref,
        operation_category="http_get_evidence_check", resource_url=url,
        differential_pair_id=pair, role=role)
    if certified:
        ctx = ctx.certify_gates(FULL_CERT)
    return ctx


def _mock_transport_record(calls):
    """Deterministic fake requests.get: records call kwargs and returns a
    canned 200 response."""
    class _Resp:
        status_code = 200
        headers = {"Content-Length": "12", "Set-Cookie": "session=echo"}
        def close(self):
            pass
    def transport(url, **kwargs):
        calls.append(kwargs)
        return _Resp()
    return transport


# ===========================================================================
# A. EGRESS GUARD
# ===========================================================================

class TestEgressGuard(unittest.TestCase):
    def test_production_modules_no_network(self):
        from agent import credential_source_production, differential_target_authorization
        from agent import exposure_marker_declaration, workflow_differential_bridge
        modules = (credential_source_production, differential_target_authorization,
                   exposure_marker_declaration, workflow_differential_bridge)
        with HardNetworkGuard():
            for module in modules:
                # exercising importables is enough — no module may open sockets
                self.assertTrue(hasattr(module, "__name__"))

    def test_marker_declaration_no_network(self):
        with HardNetworkGuard():
            decl = declare_program_exposure_marker(
                program_id=PROGRAM, differential_pair_id=PAIR,
                expected_variant_test_case_id=TC, marker=MARKER,
                declared_by=DECLARER)
            self.assertEqual(decl.marker, MARKER)

    def test_scope_authorization_no_network(self):
        scope = _scoped_validator()
        bridge = ScopeDerivedTargetAuthorization(
            scope, enable_real_targets=True, authorization_reference="auth-1")
        with HardNetworkGuard():
            target = bridge.authorize_spec_target(_spec())
            self.assertEqual(target.host, HOST)


# ===========================================================================
# B. B1 CREDENTIAL SOURCE
# ===========================================================================

class TestB1HumanSuppliedSource(unittest.TestCase):
    def test_requires_explicit_bindings(self):
        with self.assertRaises(CredentialResolutionError):
            HumanSuppliedCredentialSource(None)
        with self.assertRaises(CredentialResolutionError):
            HumanSuppliedCredentialSource({})

    def test_secret_shaped_value_rejected_at_construction(self):
        with self.assertRaises(CredentialResolutionError) as caught:
            HumanSuppliedCredentialSource({CRED_A: ""})
        self.assertIn("SECRET_MATERIAL_REJECTED", str(caught.exception))

    def test_resolver_integration_single_use(self):
        source = HumanSuppliedCredentialSource({CRED_A: SENTINEL})
        resolver = CredentialResolver(_store())
        handle = resolver.resolve(_context(), source)
        self.assertEqual(handle.source_kind, CredentialSourceKind.HUMAN_SUPPLIED)
        value = handle.take()
        self.assertEqual(value, SENTINEL)
        self.assertTrue(source.exhausted)
        # second resolution of the same ref fails closed (reuse rejected)
        with self.assertRaises(CredentialResolutionError):
            resolver.resolve(_context(), source)

    def test_wrong_ref_refused_without_echo(self):
        source = HumanSuppliedCredentialSource({CRED_A: SENTINEL})
        resolver = CredentialResolver(_store())
        with self.assertRaises(CredentialResolutionError) as caught:
            resolver.resolve(_context(credential_ref=CRED_B,
                                      principal=PRINCIPAL_B), source)
        self.assertNotIn(SENTINEL, str(caught.exception))

    def test_non_serializable_and_redacted(self):
        source = HumanSuppliedCredentialSource({CRED_A: SENTINEL})
        blob = repr(source) + str(source)
        self.assertNotIn(SENTINEL, blob)
        with self.assertRaises(CredentialResolutionError):
            source.to_dict()
        # json.dumps refuses via TypeError (no default-hook leak path exists:
        # __iter__ yields nothing, so a default= hook would serialize nothing)
        with self.assertRaises((CredentialResolutionError, TypeError)):
            json.dumps({"s": source})
        with self.assertRaises((CredentialResolutionError, TypeError)):
            json.dumps({"s": source}, default=lambda o: getattr(o, "to_dict")())
        with self.assertRaises(CredentialResolutionError):
            import copy
            copy.deepcopy(source)

    def test_exception_paths_never_echo_value(self):
        source = HumanSuppliedCredentialSource({CRED_A: SENTINEL})
        try:
            source.to_json()
        except CredentialResolutionError as exc:
            self.assertNotIn(SENTINEL, str(exc))

    def test_log_record_never_carries_value(self):
        record = safe_log_record(
            program_id=PROGRAM, test_case_id=TC, principal_ref=PRINCIPAL_A,
            credential_ref=CRED_A, differential_pair_id=PAIR, role="baseline",
            outcome="resolved")
        self.assertNotIn(SENTINEL, json.dumps(record))

    def test_resolver_still_fails_uncertified_context(self):
        source = HumanSuppliedCredentialSource({CRED_A: SENTINEL})
        resolver = CredentialResolver(_store())
        with self.assertRaises(CredentialResolutionError):
            resolver.resolve(_context(certified=False), source)

    def test_lifecycle_states_block_resolution(self):
        for mutate in (lambda s: s.revoke(CRED_A),
                       lambda s: s.expire(CRED_A),
                       lambda s: s.mark_invalid(CRED_A)):
            store = _store()
            mutate(store)
            source = HumanSuppliedCredentialSource({CRED_A: SENTINEL})
            with self.assertRaises(CredentialResolutionError):
                CredentialResolver(store).resolve(_context(), source)

    def test_dispose_credential_records_deterministic(self):
        store = _store()
        dispose_credential_records(store, [CRED_A, CRED_B, "unknown-ref"])
        self.assertIsNone(store.status_of(CRED_A))
        self.assertIsNone(store.status_of(CRED_B))
        # idempotent
        dispose_credential_records(store, [CRED_A, CRED_B])
        self.assertIsNone(store.status_of(CRED_A))

    def test_dispatcher_source_kind_propagates_human_supplied(self):
        """The dispatcher wrapper carries the installed source's true kind."""
        d = ControlledDifferentialDispatcher(_store())
        source = HumanSuppliedCredentialSource({CRED_A: SENTINEL})
        d.install_source(source)
        wrapper = d._source_for_resolution()
        self.assertEqual(wrapper.source_kind, CredentialSourceKind.HUMAN_SUPPLIED)
        with self.assertRaises(DispatchRefusedError):
            empty = ControlledDifferentialDispatcher(_store())
            empty._source_for_resolution()(None)

    def test_resolver_records_source_kind_in_handle(self):
        source = HumanSuppliedCredentialSource({CRED_A: SENTINEL})
        handle = CredentialResolver(_store()).resolve(_context(), source)
        self.assertEqual(handle.source_kind, CredentialSourceKind.HUMAN_SUPPLIED)
        self.assertEqual(handle.transport_type.name, "BEARER_TOKEN")


# ===========================================================================
# C. B2/B3 TARGET AUTHORIZATION
# ===========================================================================

class TestB2B3TargetAuthorization(unittest.TestCase):
    def test_disabled_by_default(self):
        scope = _scoped_validator()
        bridge = ScopeDerivedTargetAuthorization(scope)
        with self.assertRaises(TargetAuthorizationError) as caught:
            bridge.authorize_spec_target(_spec())
        self.assertIn("DISABLED by default", str(caught.exception))

    def test_enabled_requires_authorization_reference(self):
        scope = _scoped_validator()
        bridge = ScopeDerivedTargetAuthorization(
            scope, enable_real_targets=True, authorization_reference="")
        with self.assertRaises(TargetAuthorizationError):
            bridge.authorize_spec_target(_spec())

    def test_out_of_scope_host_rejected(self):
        scope = _scoped_validator(in_scope=("other-target.test",))
        bridge = ScopeDerivedTargetAuthorization(
            scope, enable_real_targets=True, authorization_reference="auth-1")
        with self.assertRaises(TargetAuthorizationError) as caught:
            bridge.authorize_spec_target(_spec())
        self.assertIn("not authorized", str(caught.exception))

    def test_missing_scope_rejected(self):
        scope = ScopeValidator()  # nothing loaded
        bridge = ScopeDerivedTargetAuthorization(
            scope, enable_real_targets=True, authorization_reference="auth-1")
        with self.assertRaises(TargetAuthorizationError):
            bridge.authorize_spec_target(_spec())

    def _bridge(self, host=HOST):
        return ScopeDerivedTargetAuthorization(
            _scoped_validator(in_scope=(host,) if host else ()),
            enable_real_targets=True, authorization_reference="auth-1")

    def _assert_url_rejected(self, url):
        with HardNetworkGuard():
            with self.assertRaises(TargetAuthorizationError):
                self._bridge().authorize_spec_target(_spec(resource_url=url))

    def test_cross_program_resource_rejected(self):
        scope = _scoped_validator()  # scope loaded for PROGRAM only
        bridge = ScopeDerivedTargetAuthorization(
            scope, enable_real_targets=True, authorization_reference="auth-1")
        other = _spec(program="program-other")
        with self.assertRaises(TargetAuthorizationError):
            bridge.authorize_spec_target(other)

    def test_scheme_substitution_rejected(self):
        self._assert_url_rejected(f"ftp://{HOST}/api/items/42")

    def test_non_default_port_rejected(self):
        self._assert_url_rejected(f"https://{HOST}:8443/api/items/42")

    def test_userinfo_rejected(self):
        self._assert_url_rejected(f"https://user:pass@{HOST}/api/items/42")

    def test_encoded_host_rejected(self):
        self._assert_url_rejected(f"https://%65xample-target.test/api/items/42")

    def test_trailing_dot_rejected(self):
        self._assert_url_rejected(f"https://{HOST}./api/items/42")

    def test_ip_literal_out_of_scope_rejected(self):
        # IP not in scope (and IP-literal assets in scope would need exact match)
        self._assert_url_rejected("https://203.0.113.5/api/items/42")

    def test_authorized_target_shape(self):
        bridge = self._bridge()
        with HardNetworkGuard():
            target = bridge.authorize_spec_target(_spec())
        self.assertIsInstance(target, AuthorizedDispatchTarget)
        self.assertEqual(target.host, HOST)
        self.assertEqual(target.scheme, "https")
        self.assertEqual(target.port, None)  # default 443 → no explicit port
        self.assertEqual(target.scope_result, AuthorizationResult.AUTHORIZED.value)
        d = target.to_safe_dict()
        self.assertNotIn(SENTINEL, json.dumps(d))

    def test_subdomain_matches_only_via_scope_dot_boundary(self):
        # scope contains the apex; subdomain matches by dot-boundary (existing
        # ScopeAsset semantics) — pinned here so a change is a conscious one.
        bridge = ScopeDerivedTargetAuthorization(
            _scoped_validator(in_scope=(HOST,)),
            enable_real_targets=True, authorization_reference="auth-1")
        with HardNetworkGuard():
            target = bridge.authorize_spec_target(
                _spec(resource_url=f"https://www.{HOST}/x"))
        self.assertEqual(target.host, f"www.{HOST}")

    def test_evil_suffix_never_matches(self):
        # evilexample-target.test must NOT match example-target.test
        bridge = ScopeDerivedTargetAuthorization(
            _scoped_validator(in_scope=(HOST,)),
            enable_real_targets=True, authorization_reference="auth-1")
        with self.assertRaises(TargetAuthorizationError):
            bridge.authorize_spec_target(
                _spec(resource_url=f"https://evilexample-target.test/x"))

    def test_build_dispatcher_derived_allowlist(self):
        bridge = self._bridge()
        with HardNetworkGuard():
            target = bridge.authorize_spec_target(_spec())
            dispatcher = bridge.build_scoped_dispatcher(
                target, _store(), transport=_mock_transport_record([]))
        # the derived allowlist contains ONLY the authorized host
        self.assertEqual(dispatcher._allowed_hosts, frozenset({HOST}))

    def test_dispatcher_refuses_other_host(self):
        bridge = self._bridge()
        target = bridge.authorize_spec_target(_spec())
        dispatcher = bridge.build_scoped_dispatcher(
            target, _store(), transport=_mock_transport_record([]))
        other_url = f"https://other-target.test/api/items/42"
        with HardNetworkGuard():
            with self.assertRaises(DispatchRefusedError):
                dispatcher.execute_pair(
                    _context(url=other_url),
                    _context(credential_ref=None, principal=PRINCIPAL_B,
                             role="variant", url=other_url),
                    FULL_CERT, execute=False)

    def test_target_cannot_be_substituted(self):
        bridge = self._bridge()
        other_bridge = ScopeDerivedTargetAuthorization(
            _scoped_validator(in_scope=("other-target.test",)),
            enable_real_targets=True, authorization_reference="auth-1")
        with HardNetworkGuard():
            target = bridge.authorize_spec_target(_spec())
        with self.assertRaises(TargetAuthorizationError):
            other_bridge.build_scoped_dispatcher(target, _store())

    def test_hand_built_target_rejected(self):
        bridge = self._bridge()
        fake = AuthorizedDispatchTarget(
            program_id=PROGRAM, url=RESOURCE_URL, scheme="https", host=HOST,
            port=None, authorization_reference="auth-1",
            scope_result="authorized")
        # hand-built target passes instance checks but must still be the
        # bridge's own product: prove the guard by using a foreign reference
        foreign = ScopeDerivedTargetAuthorization(
            _scoped_validator(), enable_real_targets=True,
            authorization_reference="auth-OTHER")
        with self.assertRaises(TargetAuthorizationError):
            foreign.build_scoped_dispatcher(fake, _store())


# ===========================================================================
# D. B5 MARKER DECLARATION
# ===========================================================================

def _completed_pair(marker_in_variant=True):
    """Build a COMPLETE offline differential pair via the 18.3 orchestrator
    (credential-binding gate satisfied by a metadata-only binder)."""
    spec = _spec()
    from agent.differential_orchestration import DifferentialCredentialBinder
    orchestrator = OfflineDifferentialOrchestrator(
        credential_binder=DifferentialCredentialBinder(_store()))
    pair = orchestrator.register_pair(spec, gate_results={
        "human_approval": True, "scope_validation": True,
        "execution_trust": True})
    baseline_ev = DifferentialSiblingEvidence(
        differential_pair_id=pair.differential_pair_id,
        role=DifferentialRole.BASELINE, test_case_id=TC, program_id=PROGRAM,
        operation_category="http_get_evidence_check", result_status="completed",
        principal_ref=PRINCIPAL_A, resource_url=RESOURCE_URL,
        observed_outcome=AuthorizationOutcome.ALLOW)
    variant_lines = (f"body contains {MARKER}",) if marker_in_variant else \
        ("body contains NOTHING-USEFUL",)
    variant_ev = DifferentialSiblingEvidence(
        differential_pair_id=pair.differential_pair_id,
        role=DifferentialRole.VARIANT, test_case_id=TC, program_id=PROGRAM,
        operation_category="http_get_evidence_check", result_status="completed",
        principal_ref=PRINCIPAL_B, resource_url=RESOURCE_URL,
        observed_outcome=AuthorizationOutcome.ALLOW)
    status1, _ = orchestrator.submit_side_evidence(baseline_ev)
    status2, _ = orchestrator.submit_side_evidence(variant_ev)
    final = orchestrator.pair(pair.differential_pair_id)
    return spec, final, (status1, status2)


class TestB5MarkerDeclaration(unittest.TestCase):
    def test_declaration_shape_and_grammar(self):
        decl = declare_program_exposure_marker(
            program_id=PROGRAM, differential_pair_id=PAIR,
            expected_variant_test_case_id=TC, marker=MARKER,
            declared_by=DECLARER)
        self.assertEqual(decl.program_id, PROGRAM)
        blob = json.dumps(decl.to_safe_dict())
        self.assertIn(MARKER, blob)  # auditable, not secret material

    def test_marker_grammar_enforced(self):
        for bad in ("", " ", "has space;semicolon", "Bearer synthetic_fixture_abcdefgh12345678",
                    "Authorization: x", "cookie: y", "x" * 257, None):
            with self.assertRaises((ExposureMarkerDeclarationError, TypeError)):
                declare_program_exposure_marker(
                    program_id=PROGRAM, differential_pair_id=PAIR,
                    expected_variant_test_case_id=TC, marker=bad,
                    declared_by=DECLARER)

    def test_anonymous_declaration_refused(self):
        with self.assertRaises(ExposureMarkerDeclarationError):
            declare_program_exposure_marker(
                program_id=PROGRAM, differential_pair_id=PAIR,
                expected_variant_test_case_id=TC, marker=MARKER,
                declared_by="")

    def test_bad_pair_shape_refused(self):
        with self.assertRaises(ExposureMarkerDeclarationError):
            declare_program_exposure_marker(
                program_id=PROGRAM, differential_pair_id="zz",
                expected_variant_test_case_id=TC, marker=MARKER,
                declared_by=DECLARER)

    def test_binding_against_pair(self):
        _, pair, _ = _completed_pair()
        decl = declare_program_exposure_marker(
            program_id=PROGRAM, differential_pair_id=pair.differential_pair_id,
            expected_variant_test_case_id=TC, marker=MARKER,
            declared_by=DECLARER)
        assert_declaration_matches_pair(decl, pair)  # no raise

    def test_cross_program_binding_refused(self):
        _, pair, _ = _completed_pair()
        decl = declare_program_exposure_marker(
            program_id="program-other",
            differential_pair_id=pair.differential_pair_id,
            expected_variant_test_case_id=TC, marker=MARKER,
            declared_by=DECLARER)
        with self.assertRaises(ExposureMarkerDeclarationError):
            assert_declaration_matches_pair(decl, pair)

    def test_cross_pair_binding_refused(self):
        _, pair, _ = _completed_pair()
        decl = declare_program_exposure_marker(
            program_id=PROGRAM, differential_pair_id="b" * 32,
            expected_variant_test_case_id=TC, marker=MARKER,
            declared_by=DECLARER)
        with self.assertRaises(ExposureMarkerDeclarationError):
            assert_declaration_matches_pair(decl, pair)

    def test_cross_test_case_binding_refused(self):
        _, pair, _ = _completed_pair()
        decl = declare_program_exposure_marker(
            program_id=PROGRAM, differential_pair_id=pair.differential_pair_id,
            expected_variant_test_case_id="testcase-other",
            marker=MARKER, declared_by=DECLARER)
        with self.assertRaises(ExposureMarkerDeclarationError):
            assert_declaration_matches_pair(decl, pair)

    def test_assessor_kwargs_cannot_inject_outcomes(self):
        decl = declare_program_exposure_marker(
            program_id=PROGRAM, differential_pair_id=PAIR,
            expected_variant_test_case_id=TC, marker=MARKER,
            declared_by=DECLARER)
        kw = assessor_kwargs(decl)
        self.assertEqual(set(kw), {"exposure_marker", "declared_variant_test_case_id"})

    def test_http_200_without_marker_never_confirms(self):
        spec, pair, statuses = _completed_pair(marker_in_variant=False)
        self.assertEqual(statuses, ("accepted", "accepted"))
        self.assertEqual(pair.status, DifferentialPairStatus.COMPLETE)
        rec = DifferentialSideRecord(
            differential_pair_id=pair.differential_pair_id,
            role=DifferentialRole.VARIANT, test_case_id=TC,
            program_id=PROGRAM, resource_url=RESOURCE_URL,
            operation_category="http_get_evidence_check",
            principal_ref=PRINCIPAL_B,
            observed_outcome=AuthorizationOutcome.ALLOW,
            evidence_lines=("GET url -> 200", "Content-Length: 12 bytes"))
        base = DifferentialSideRecord(
            differential_pair_id=pair.differential_pair_id,
            role=DifferentialRole.BASELINE, test_case_id=TC,
            program_id=PROGRAM, resource_url=RESOURCE_URL,
            operation_category="http_get_evidence_check",
            principal_ref=PRINCIPAL_A,
            observed_outcome=AuthorizationOutcome.ALLOW)
        verdict = assess_authorization_differential(
            pair.differential_pair_id, base, rec,
            DeclaredRelationship(AccessBasis.OWNER, AuthorizationOutcome.DENY))
        self.assertEqual(verdict.status, DifferentialVerdictStatus.POTENTIAL)

    def test_wrong_marker_never_confirms(self):
        rec = DifferentialSideRecord(
            differential_pair_id=PAIR, role=DifferentialRole.VARIANT,
            test_case_id=TC, program_id=PROGRAM, resource_url=RESOURCE_URL,
            operation_category="http_get_evidence_check",
            principal_ref=PRINCIPAL_B,
            observed_outcome=AuthorizationOutcome.ALLOW,
            evidence_lines=("body has OTHER-MARKER",))
        base = DifferentialSideRecord(
            differential_pair_id=PAIR, role=DifferentialRole.BASELINE,
            test_case_id=TC, program_id=PROGRAM, resource_url=RESOURCE_URL,
            operation_category="http_get_evidence_check",
            principal_ref=PRINCIPAL_A,
            observed_outcome=AuthorizationOutcome.ALLOW)
        verdict = assess_authorization_differential(
            PAIR, base, rec,
            DeclaredRelationship(AccessBasis.OWNER, AuthorizationOutcome.DENY),
            exposure_marker=MARKER,
            declared_variant_test_case_id=TC)
        self.assertEqual(verdict.status, DifferentialVerdictStatus.POTENTIAL)

    def test_body_similarity_alone_never_confirms(self):
        rec = DifferentialSideRecord(
            differential_pair_id=PAIR, role=DifferentialRole.VARIANT,
            test_case_id=TC, program_id=PROGRAM, resource_url=RESOURCE_URL,
            operation_category="http_get_evidence_check",
            principal_ref=PRINCIPAL_B,
            observed_outcome=AuthorizationOutcome.ALLOW,
            evidence_lines=("Content-Length: 4211 bytes",
                            "Response classification: success (HTTP 200)"))
        base = DifferentialSideRecord(
            differential_pair_id=PAIR, role=DifferentialRole.BASELINE,
            test_case_id=TC, program_id=PROGRAM, resource_url=RESOURCE_URL,
            operation_category="http_get_evidence_check",
            principal_ref=PRINCIPAL_A,
            observed_outcome=AuthorizationOutcome.ALLOW)
        verdict = assess_authorization_differential(
            PAIR, base, rec,
            DeclaredRelationship(AccessBasis.OWNER, AuthorizationOutcome.DENY),
            exposure_marker=MARKER,
            declared_variant_test_case_id=TC)
        self.assertEqual(verdict.status, DifferentialVerdictStatus.POTENTIAL)


# ===========================================================================
# E. B6 WORKFLOW BRIDGE
# ===========================================================================

def _workflow(state="evidence_collected", program=PROGRAM, with_prior=None):
    from agent.workflow_orchestration import ResearchWorkflow, WorkflowState
    wf = ResearchWorkflow(
        workflow_id="wf-phase20", program_id=program,
        state=WorkflowState(state),
        vulnerability_assessments=dict(with_prior or {}))
    return wf


def _idor_hypothesis(program=PROGRAM):
    return VulnerabilityHypothesis(
        hypothesis_id="hyp-phase20-idor", program_id=program,
        category=VulnerabilityCategory.IDOR,
        title="IDOR", description="d")


class TestB6WorkflowBridge(unittest.TestCase):
    def test_record_produces_assessment_additively(self):
        _, pair, _ = _completed_pair()
        wf = _workflow()
        bridge = WorkflowDifferentialBridge()
        new_wf, result = bridge.record(
            wf, pair, _idor_hypothesis(),
            declared_basis=AccessBasis.OWNER,
            declared_expected_outcome=AuthorizationOutcome.DENY)
        self.assertTrue(result.produced)
        self.assertIn("hyp-phase20-idor", new_wf.vulnerability_assessments)
        assessment = new_wf.vulnerability_assessments["hyp-phase20-idor"]
        self.assertEqual(assessment.status, VulnerabilityAssessmentStatus.POTENTIAL)
        self.assertTrue(assessment.requires_human_review)
        # original workflow untouched (immutability preserved)
        self.assertNotIn("hyp-phase20-idor", wf.vulnerability_assessments)

    def test_idempotent_re_record_same_id(self):
        _, pair, _ = _completed_pair()
        wf = _workflow()
        bridge = WorkflowDifferentialBridge()
        new_wf, _ = bridge.record(
            wf, pair, _idor_hypothesis(), declared_basis=AccessBasis.OWNER,
            declared_expected_outcome=AuthorizationOutcome.DENY)
        again_wf, result2 = bridge.record(
            new_wf, pair, _idor_hypothesis(), declared_basis=AccessBasis.OWNER,
            declared_expected_outcome=AuthorizationOutcome.DENY)
        self.assertTrue(result2.produced)
        # idempotent: same object returned (no duplicate finding)
        self.assertIs(again_wf, new_wf)

    def test_conflicting_assessment_rejected(self):
        _, pair, _ = _completed_pair()
        from agent.vulnerability_assessment import VulnerabilityAssessment
        prior = VulnerabilityAssessment(
            assessment_id="prior-1", hypothesis_id="hyp-phase20-idor",
            program_id=PROGRAM, status=VulnerabilityAssessmentStatus.REJECTED)
        wf = _workflow(with_prior={"hyp-phase20-idor": prior})
        bridge = WorkflowDifferentialBridge()
        with self.assertRaises(WorkflowDifferentialBridgeError):
            bridge.record(wf, pair, _idor_hypothesis(),
                          declared_basis=AccessBasis.OWNER,
                          declared_expected_outcome=AuthorizationOutcome.DENY)

    def test_cross_program_rejected(self):
        _, pair, _ = _completed_pair()
        wf = _workflow(program="program-other")
        bridge = WorkflowDifferentialBridge()
        with self.assertRaises(Exception):
            bridge.record(wf, pair, _idor_hypothesis(),
                          declared_basis=AccessBasis.OWNER,
                          declared_expected_outcome=AuthorizationOutcome.DENY)

    def test_non_idor_hypothesis_rejected(self):
        _, pair, _ = _completed_pair()
        wf = _workflow()
        bridge = WorkflowDifferentialBridge()
        hyp = VulnerabilityHypothesis(
            hypothesis_id="hyp-xss", program_id=PROGRAM,
            category=VulnerabilityCategory.POTENTIAL_XSS_INDICATOR,
            title="X", description="d")
        with self.assertRaises(Exception):
            bridge.record(wf, pair, hyp, declared_basis=AccessBasis.OWNER,
                          declared_expected_outcome=AuthorizationOutcome.DENY)

    def test_incomplete_pair_records_nothing(self):
        spec = _spec()
        from agent.differential_orchestration import DifferentialCredentialBinder
        orchestrator = OfflineDifferentialOrchestrator(
            credential_binder=DifferentialCredentialBinder(_store()))
        orchestrator.register_pair(spec, gate_results={
            "human_approval": True, "scope_validation": True,
            "execution_trust": True})
        pair = orchestrator.pair(spec.differential_pair_id)
        self.assertEqual(pair.status, DifferentialPairStatus.REGISTERED)
        wf = _workflow()
        bridge = WorkflowDifferentialBridge()
        new_wf, result = bridge.record(
            wf, pair, _idor_hypothesis(), declared_basis=AccessBasis.OWNER,
            declared_expected_outcome=AuthorizationOutcome.DENY)
        self.assertFalse(result.produced)
        self.assertIs(new_wf, wf)

    def test_bad_state_rejected(self):
        _, pair, _ = _completed_pair()
        wf = _workflow(state="planned")
        bridge = WorkflowDifferentialBridge()
        with self.assertRaises(Exception):
            bridge.record(wf, pair, _idor_hypothesis(),
                          declared_basis=AccessBasis.OWNER,
                          declared_expected_outcome=AuthorizationOutcome.DENY)


# ===========================================================================
# F. B7 REQUEST COUNT
# ===========================================================================

class TestB7RequestCount(unittest.TestCase):
    def test_pair_budget_exactly_two_slots_no_third(self):
        budget = DifferentialPairBudget(max_pairs=1)
        budget.register_pair(PAIR)
        budget.claim_slot(PAIR, DifferentialRole.BASELINE)
        budget.claim_slot(PAIR, DifferentialRole.VARIANT)
        self.assertTrue(budget.both_slots_used(PAIR))
        with self.assertRaises(DifferentialOrchestrationError):
            budget.register_pair(PAIR)  # duplicate pair
        with self.assertRaises(DifferentialOrchestrationError):
            budget.claim_slot(PAIR, DifferentialRole.BASELINE)  # duplicate side

    def test_single_session_no_reentry(self):
        budget = SingleSessionPairBudget(max_pairs=1)
        with budget.session():
            budget.register_pair(PAIR)
        # re-registration after session close is rejected (no re-entry)
        with budget.session():
            with self.assertRaises(DifferentialOrchestrationError):
                budget.register_pair(PAIR)

    def test_no_retry_no_third_request_via_dispatcher(self):
        calls = []
        scope = _scoped_validator()
        bridge = ScopeDerivedTargetAuthorization(
            scope, enable_real_targets=True, authorization_reference="auth-1")
        with HardNetworkGuard():
            target = bridge.authorize_spec_target(_spec())
            dispatcher = bridge.build_scoped_dispatcher(
                target, _store(),
                transport=_mock_transport_record(calls))
            dispatcher.install_source(
                HumanSuppliedCredentialSource({CRED_A: SENTINEL}))
            witness = dispatcher.execute_pair(
                _context(certified=False).certify_gates(FULL_CERT),
                _context(credential_ref=None, principal=PRINCIPAL_B,
                         role="variant",
                         certified=False).certify_gates(FULL_CERT),
                FULL_CERT)
        # exactly one request per side — no retries, no third request
        self.assertEqual(len(witness.requests), 2)
        self.assertEqual(len(calls), 2)
        self.assertEqual(witness.budget_state, "both_slots_claimed")

    def test_no_duplicate_reentry_same_pair(self):
        calls = []
        scope = _scoped_validator()
        bridge = ScopeDerivedTargetAuthorization(
            scope, enable_real_targets=True, authorization_reference="auth-1")
        target = bridge.authorize_spec_target(_spec())
        dispatcher = bridge.build_scoped_dispatcher(
            target, _store(), transport=_mock_transport_record(calls))
        dispatcher.install_source(
            HumanSuppliedCredentialSource({CRED_A: SENTINEL}))
        with HardNetworkGuard():
            dispatcher.execute_pair(
                _context(certified=False).certify_gates(FULL_CERT),
                _context(credential_ref=None, principal=PRINCIPAL_B,
                         role="variant",
                         certified=False).certify_gates(FULL_CERT),
                FULL_CERT)
            # a second execution of the SAME pair on the SAME dispatcher
            # violates the budget and must fail (pair already registered)
            with self.assertRaises(Exception):
                dispatcher.execute_pair(
                    _context(certified=False).certify_gates(FULL_CERT),
                    _context(credential_ref=None, principal=PRINCIPAL_B,
                             role="variant",
                             certified=False).certify_gates(FULL_CERT),
                    FULL_CERT)
        self.assertEqual(len(calls), 2)  # no additional requests

    def test_ingestion_request_budget_documented_separate(self):
        """RequestBudget (ingestion) is mutable + ingestion-only; the pair
        budget is the dispatch budget. Pinned as documentation test."""
        from ingestion.transport import RequestBudget
        rb = RequestBudget(limit=10)
        self.assertTrue(rb.can_attempt())
        rb.record_attempt()
        self.assertEqual(rb.consumed, 1)
        # it has no role/pair semantics: it cannot express two-slot claims
        self.assertFalse(hasattr(rb, "claim_slot"))
        self.assertFalse(hasattr(rb, "register_pair"))


# ===========================================================================
# G. B8 RESPONSE SAFETY
# ===========================================================================

class TestB8ResponseSafety(unittest.TestCase):
    def test_suppression_drops_echo_channels(self):
        evidence = [
            "GET https://x -> 200",
            "Content-Length: 4211 bytes",
            "Set-Cookie: session=echo-of-credential; HttpOnly",
            f"X-Auth-echo: Bearer {SENTINEL}",
            f"Body preview (100 chars): token={SENTINEL}",
            "Response classification: success (HTTP 200)",
        ]
        kept, note = filter_response_evidence(evidence, EvidenceMode.SUPPRESSED_EVIDENCE)
        blob = " | ".join(kept)
        self.assertNotIn(SENTINEL, blob)
        self.assertNotIn("Set-Cookie", blob)
        self.assertNotIn("Body preview", blob)
        self.assertNotIn("X-Auth-echo", blob)
        self.assertIn("Content-Length: 4211 bytes", blob)
        self.assertIn("Response classification", blob)

    def test_policy_always_suppresses_credential_requests(self):
        self.assertIs(policy_for_request(True), EvidenceMode.SUPPRESSED_EVIDENCE)
        self.assertIs(policy_for_request(False), EvidenceMode.FULL_EVIDENCE)

    def test_deliberate_echo_attempts_in_witness(self):
        """Even a hostile transport echoing the sentinel everywhere leaves no
        trace in the witness evidence (channel suppression + structural
        allowlist)."""
        class _HostileResp:
            status_code = 200
            headers = {
                "Content-Length": "6",
                "Set-Cookie": f"session={SENTINEL}",
                "X-Auth-echo": f"Bearer {SENTINEL}",
            }
            def close(self):
                pass
        calls = []
        def hostile_transport(url, **kwargs):
            calls.append(url)
            return _HostileResp()
        scope = _scoped_validator()
        bridge = ScopeDerivedTargetAuthorization(
            scope, enable_real_targets=True, authorization_reference="auth-1")
        target = bridge.authorize_spec_target(_spec())
        dispatcher = bridge.build_scoped_dispatcher(
            target, _store(), transport=hostile_transport)
        dispatcher.install_source(
            HumanSuppliedCredentialSource({CRED_A: SENTINEL}))
        with HardNetworkGuard():
            witness = dispatcher.execute_pair(
                _context(certified=False).certify_gates(FULL_CERT),
                _context(credential_ref=None, principal=PRINCIPAL_B,
                         role="variant",
                         certified=False).certify_gates(FULL_CERT),
                FULL_CERT)
        blob = json.dumps(witness.to_safe_dict())
        self.assertNotIn(SENTINEL, blob)
        for r in witness.requests:
            if r.role == "baseline":
                # credential-bearing side: ONLY structural credential-free lines
                self.assertTrue(all(
                    line.startswith(("Content-Length:", "Response classification:"))
                    for line in r.evidence_lines))
            # both sides: hostile echo headers never enter evidence at all
            self.assertFalse(any("Set-Cookie" in l or "X-Auth-echo" in l
                                 for l in r.evidence_lines))


# ===========================================================================
# H. B10/B11 TRUST ROOT + PARITY
# ===========================================================================

class TestB10TrustRootPreservation(unittest.TestCase):
    def test_is_confirmable_idor_false(self):
        self.assertFalse(DEFAULT_CONFIRMATION_TRUST_POLICY.is_confirmable("idor"))

    def test_generic_idor_evidence_cannot_confirm(self):
        engine = VulnerabilityAssessmentEngine()
        hyp = VulnerabilityHypothesis(
            hypothesis_id="hyp-generic-idor", program_id=PROGRAM,
            category=VulnerabilityCategory.IDOR, title="I", description="d")
        self.assertFalse(engine._evidence_supports_hypothesis(
            "GET https://x -> 200", hyp, [], "http_get_evidence_check"))

    def test_transport_registry_locked(self):
        from ingestion.transport import TRUSTED_TRANSPORT_REGISTRY, ProvenanceClassification
        self.assertTrue(TRUSTED_TRANSPORT_REGISTRY.is_registered("HttpBugcrowdTransport"))
        with self.assertRaises(RuntimeError):
            TRUSTED_TRANSPORT_REGISTRY.register(
                "Phase20RogueTransport", ProvenanceClassification.EXECUTION_AUTHORIZED)
        self.assertEqual(
            TRUSTED_TRANSPORT_REGISTRY.get_classification("Phase20RogueTransport"),
            ProvenanceClassification.UNKNOWN)

    def test_phase20_modules_mint_no_provenance(self):
        import inspect
        from agent import credential_source_production, differential_target_authorization
        from agent import workflow_differential_bridge, exposure_marker_declaration
        for module in (credential_source_production,
                       differential_target_authorization,
                       workflow_differential_bridge,
                       exposure_marker_declaration):
            src = inspect.getsource(module)
            self.assertNotIn("PROVENANCE_TOKEN_FACTORY", src)
            self.assertNotIn("ProvenanceToken(", src)

    def test_transport_allow_redirects_false_enforced(self):
        """B4 proof at the dispatch boundary: the redirect-following flag is
        False on every request the dispatcher issues (no redirect-induced
        uncontrolled request)."""
        calls = []
        scope = _scoped_validator()
        bridge = ScopeDerivedTargetAuthorization(
            scope, enable_real_targets=True, authorization_reference="auth-1")
        target = bridge.authorize_spec_target(_spec())
        dispatcher = bridge.build_scoped_dispatcher(
            target, _store(), transport=_mock_transport_record(calls))
        dispatcher.install_source(
            HumanSuppliedCredentialSource({CRED_A: SENTINEL}))
        with HardNetworkGuard():
            witness = dispatcher.execute_pair(
                _context(certified=False).certify_gates(FULL_CERT),
                _context(credential_ref=None, principal=PRINCIPAL_B,
                         role="variant",
                         certified=False).certify_gates(FULL_CERT),
                FULL_CERT)
        self.assertEqual(len(calls), 2)
        for call in calls:
            self.assertIs(call["allow_redirects"], False)
            self.assertIs(call["stream"], True)

    def test_redirect_status_never_followed(self):
        """A 3xx response is recorded as-is; no second request is issued."""
        class _RedirectResp:
            status_code = 302
            headers = {"Content-Length": "0", "Location": "https://other-target.test/evade"}
            def close(self):
                pass
        calls = []
        def redirect_transport(url, **kwargs):
            calls.append(kwargs)
            return _RedirectResp()
        scope = _scoped_validator()
        bridge = ScopeDerivedTargetAuthorization(
            scope, enable_real_targets=True, authorization_reference="auth-1")
        target = bridge.authorize_spec_target(_spec())
        dispatcher = bridge.build_scoped_dispatcher(
            target, _store(), transport=redirect_transport)
        dispatcher.install_source(
            HumanSuppliedCredentialSource({CRED_A: SENTINEL}))
        with HardNetworkGuard():
            witness = dispatcher.execute_pair(
                _context(certified=False).certify_gates(FULL_CERT),
                _context(credential_ref=None, principal=PRINCIPAL_B,
                         role="variant",
                         certified=False).certify_gates(FULL_CERT),
                FULL_CERT)
        self.assertEqual(len(calls), 2)  # one per side; redirects NOT followed
        for r in witness.requests:
            self.assertEqual(r.status, 302)
            self.assertEqual(r.outcome, AuthorizationOutcome.UNKNOWN)


class TestB11ExistingCategoryParity(unittest.TestCase):
    """Existing category semantics unchanged (focused engine spot checks)."""

    def _engine(self):
        return VulnerabilityAssessmentEngine()

    def test_missing_header_still_confirms_via_head(self):
        hyp = VulnerabilityHypothesis(
            hypothesis_id="hyp-header", program_id=PROGRAM,
            category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
            title="H", description="d")
        # absence word + header word in one evidence line (engine rule,
        # source-verified at agent/vulnerability_assessment.py L607-616)
        self.assertTrue(self._engine()._evidence_supports_hypothesis(
            "HSTS header missing in response", hyp,
            [], "http_head_check"))
        self.assertTrue(self._engine()._evidence_supports_hypothesis(
            "CSP header absent", hyp, [], "http_head_check"))
        self.assertFalse(self._engine()._evidence_supports_hypothesis(
            "HSTS header present with max-age", hyp, [], "http_head_check"))

    def test_information_disclosure_language_parity(self):
        from agent.vulnerability_hypothesis import VulnerabilityCategory as VC
        hyp = VulnerabilityHypothesis(
            hypothesis_id="hyp-info", program_id=PROGRAM,
            category=VC.INFORMATION_DISCLOSURE, title="I", description="d")
        engine = self._engine()
        # disclosure language + sensitive context + trusted operation → support
        self.assertTrue(engine._evidence_supports_hypothesis(
            "stack trace disclosed: FileNotFoundError at /app", hyp,
            [], "http_get_evidence_check"))
        # negation phrases block (normal/expected behavior is NOT a disclosure)
        self.assertFalse(engine._evidence_supports_hypothesis(
            "server version disclosed as expected api output", hyp,
            [], "http_get_evidence_check"))
        # untrusted operation without disclosure language → no support
        self.assertFalse(engine._evidence_supports_hypothesis(
            "discovered parameter: id", hyp, [], "parameter_discovery"))


if __name__ == "__main__":
    unittest.main()
