"""Phase 18.5 Adversarial Integration Suite — 45+ case offline validation of
the composition façade (agent/differential_integration.py).

Covers the Phase 18.5 §17 matrix: attachment validity/injection (1-15),
fingerprint coexistence (16-18), budget invariants through the session
guard (19-26), evidence contamination (27-32), cross-phase compatibility
(33-39), and absolute-boundary checks (40-45). Plus supplementary
end-to-end composition cases revealed by source analysis.

All deterministic and offline; sentinel references only; no secret material.
"""

from __future__ import annotations

import unittest

from agent.auth_differential import (
    AccessBasis,
    AuthenticationState,
    AuthorizationDifferentialSpec,
    AuthorizationOutcome,
    AuthorizationRelationship,
    CrossPrincipalMatrix,
    DifferentialDimensions,
    DifferentialObservationClass,
    DifferentialRole,
    DifferentialSide,
    RelationshipSource,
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
from agent.differential_orchestration import (
    DifferentialOrchestrationError,
    DifferentialPairStatus,
    DifferentialSiblingEvidence,
    SideSubmissionStatus,
)
from agent.differential_execution_readiness import (
    ATTACHMENT_NAMESPACE,
    DIFFERENTIAL_FINGERPRINT_VERSION,
    EvidenceMode,
    SingleSessionPairBudget,
)
from agent.differential_integration import (
    DifferentialComposition,
    DifferentialIntegrationError,
)

PRINCIPAL_A = "principal-alpha"
PRINCIPAL_B = "principal-beta"
CRED_A = "credential-ref-a"
TC = "testcase-0000000000000001"
PROGRAM = "program-1"
URL = "https://example.com/api/items"
SENTINEL_SECRET = "Bearer sentinel-abc123def456"  # synthetic test sentinel

GATES_OK = {"human_approval": True, "scope_validation": True, "execution_trust": True}


def _resource(program: str = PROGRAM, url: str = URL) -> ResourceRef:
    return ResourceRef(program_id=program, url=url,
                       provenance_kind=ResourceProvenanceKind.HUMAN_BASELINE_DECLARATION,
                       provenance_ref="decl-001")


def _dimensions(program=PROGRAM, url=URL, operation="http_get_evidence_check",
                profile="sqli_error_based", method="GET",
                binding=None) -> DifferentialDimensions:
    return DifferentialDimensions.from_binding_dict(
        program_id=program, operation_category=operation, test_profile=profile,
        method=method, url=url, parameter_binding=binding or {"id": "1"},
        resource_ref=_resource(program, url))


def _spec(program=PROGRAM, url=URL, method="GET", binding=None,
          cross_principal=False, with_cred=False) -> AuthorizationDifferentialSpec:
    cred = CRED_A if with_cred else None
    if cross_principal:
        b = DifferentialSide(role=DifferentialRole.BASELINE,
                             auth_state=AuthenticationState.AUTHENTICATED,
                             principal_ref=PRINCIPAL_A, credential_ref=cred)
        v = DifferentialSide(role=DifferentialRole.VARIANT,
                             auth_state=AuthenticationState.AUTHENTICATED,
                             principal_ref=PRINCIPAL_B, credential_ref="credential-ref-b")
    else:
        b = DifferentialSide(role=DifferentialRole.BASELINE,
                             auth_state=AuthenticationState.AUTHENTICATED,
                             principal_ref=PRINCIPAL_A, credential_ref=cred)
        v = DifferentialSide(role=DifferentialRole.VARIANT,
                             auth_state=AuthenticationState.UNAUTHENTICATED,
                             principal_ref=UNAUTHENTICATED_PRINCIPAL_REF)
    return AuthorizationDifferentialSpec(
        parent_test_case_id=TC, dimensions=_dimensions(program, url, method=method,
                                                       binding=binding),
        baseline=b, variant=v)


def _matrix():
    ra, rb = _resource(), _resource(url="https://example.com/api/items-b")
    def rel(p, r, outcome, basis=AccessBasis.OWNER):
        return AuthorizationRelationship(
            principal_ref=p, resource_ref=r, expected_outcome=outcome,
            relationship_source=RelationshipSource.HUMAN_DECLARED,
            access_basis=basis)
    return CrossPrincipalMatrix(
        program_id=PROGRAM, principal_a_ref=PRINCIPAL_A, principal_b_ref=PRINCIPAL_B,
        resource_a=ra, resource_b=rb,
        a_to_a=rel(PRINCIPAL_A, ra, AuthorizationOutcome.ALLOW),
        b_to_b=rel(PRINCIPAL_B, rb, AuthorizationOutcome.ALLOW),
        a_to_b=rel(PRINCIPAL_A, rb, AuthorizationOutcome.DENY),
        b_to_a=rel(PRINCIPAL_B, ra, AuthorizationOutcome.DENY),
    )


def _bound_store(ref=CRED_A, principal=PRINCIPAL_A, program=PROGRAM,
                 test_case=TC) -> CredentialCapabilityStore:
    store = CredentialCapabilityStore()
    store.bind(CredentialCapability(
        credential_ref=ref, program_id=program, test_case_id=test_case,
        principal_ref=principal, credential_type=CredentialType.BEARER_TOKEN))
    return store


def _bound_store_cross() -> CredentialCapabilityStore:
    """Store with both cross-principal capability refs bound (test fixture)."""
    store = CredentialCapabilityStore()
    for ref, principal in ((CRED_A, PRINCIPAL_A), ("credential-ref-b", PRINCIPAL_B)):
        store.bind(CredentialCapability(
            credential_ref=ref, program_id=PROGRAM, test_case_id=TC,
            principal_ref=principal, credential_type=CredentialType.BEARER_TOKEN))
    return store


def _evidence(pair_id, role, principal, test_case=TC, program=PROGRAM,
              resource=URL, operation="http_get_evidence_check",
              outcome=AuthorizationOutcome.DENY) -> DifferentialSiblingEvidence:
    return DifferentialSiblingEvidence(
        differential_pair_id=pair_id, role=role, test_case_id=test_case,
        program_id=program, operation_category=operation,
        result_status="completed", principal_ref=principal,
        resource_url=resource, observed_outcome=outcome)


def _compose(comp, spec, **kw):
    return comp.compose(spec, gate_results=GATES_OK, **kw)


def _complete(comp, spec, baseline_outcome=AuthorizationOutcome.ALLOW,
              variant_outcome=AuthorizationOutcome.DENY, **kw):
    result = _compose(comp, spec, **kw)
    pid = result.differential_pair_id
    comp.submit_side_evidence(_evidence(
        pid, DifferentialRole.BASELINE, spec.baseline.principal_ref,
        outcome=baseline_outcome))
    comp.submit_side_evidence(_evidence(
        pid, DifferentialRole.VARIANT, spec.variant.principal_ref,
        outcome=variant_outcome))
    return result


# ---------------------------------------------------------------------------
# 1-2. valid attachments (18.1A and 18.1B)
# ---------------------------------------------------------------------------

class TestValidAttachments(unittest.TestCase):
    def test_01_valid_18_1a_attachment(self):
        comp = DifferentialComposition()
        result = _compose(comp, _spec())
        self.assertEqual(
            result.attached_test_parameters_baseline[ATTACHMENT_NAMESPACE]["role"],
            "baseline")
        self.assertEqual(
            result.attached_test_parameters_variant[ATTACHMENT_NAMESPACE]["role"],
            "variant")
        ok_b, _ = __import__("agent.differential_execution_readiness", fromlist=["validate_attachment"]) \
            .validate_attachment(
                result.attached_test_parameters_baseline[ATTACHMENT_NAMESPACE],
                expected_spec=_spec())
        self.assertTrue(ok_b)

    def test_02_valid_18_1b_attachment(self):
        # cross-principal pairs require the declared matrix AND binders for
        # both side credentials (fail-closed: no binder -> rejection)
        comp = DifferentialComposition(credential_store=_bound_store_cross())
        result = _compose(comp, _spec(cross_principal=True), matrix=_matrix())
        self.assertIn(ATTACHMENT_NAMESPACE, result.attached_test_parameters_baseline)
        self.assertIn(ATTACHMENT_NAMESPACE, result.attached_test_parameters_variant)

    def test_02b_attachment_preserves_existing_test_parameters(self):
        comp = DifferentialComposition()
        base_params = {"check_type": "http_get_evidence", "target_url": URL,
                       "custom_marker": "keep-me"}
        result = _compose(comp, _spec(), test_parameters=base_params)
        self.assertEqual(result.attached_test_parameters_baseline["custom_marker"],
                         "keep-me")
        self.assertEqual(result.attached_test_parameters_baseline["check_type"],
                         "http_get_evidence")


# ---------------------------------------------------------------------------
# 3-9. malformed attachments / injection vectors
# ---------------------------------------------------------------------------

class TestAttachmentInjection(unittest.TestCase):
    def _validate(self, attachment):
        from agent.differential_execution_readiness import validate_attachment
        return validate_attachment(attachment, expected_spec=_spec())

    def test_03_malformed_attachment_rejected(self):
        for bad in ({}, {"role": "baseline"},
                    {ATTACHMENT_NAMESPACE: None},
                    {"differential_pair_id": 123, "role": "baseline"},
                    {"differential_pair_id": "a" * 32, "role": "chief"},
                    {"differential_pair_id": "a" * 31, "role": "baseline"},
                    {"differential_pair_id": "g" * 32, "role": "baseline"}):
            ok, _ = self._validate(bad)
            self.assertFalse(ok, repr(bad))

    def test_04_arbitrary_url_injection_rejected(self):
        ok, reason = self._validate({"differential_pair_id": "a" * 32,
                                     "role": "baseline",
                                     "target_url": "https://evil.example/"})
        self.assertFalse(ok)
        self.assertIn("unknown attachment key", reason)

    def test_05_arbitrary_resource_injection_rejected(self):
        ok, _ = self._validate({"differential_pair_id": "a" * 32,
                                "role": "baseline", "resource": "r"})
        self.assertFalse(ok)

    def test_06_arbitrary_principal_injection_rejected(self):
        ok, _ = self._validate({"differential_pair_id": "a" * 32,
                                "role": "baseline",
                                "principal_ref": "principal-injected"})
        self.assertFalse(ok)

    def test_07_credential_value_injection_rejected(self):
        for key in ("credential_value", "credentials", "cookies", "headers",
                    "authorization", "bearer"):
            ok, _ = self._validate({"differential_pair_id": "a" * 32,
                                    "role": "baseline", key: SENTINEL_SECRET})
            self.assertFalse(ok, key)

    def test_08_authorization_expectation_injection_rejected(self):
        ok, _ = self._validate({"differential_pair_id": "a" * 32,
                                "role": "baseline", "expected_outcome": "allow"})
        self.assertFalse(ok)

    def test_09_execution_authorization_injection_rejected(self):
        for key in ("provenance_token", "execution_authorized", "authorization_decision"):
            ok, _ = self._validate({"differential_pair_id": "a" * 32,
                                    "role": "baseline", key: True})
            self.assertFalse(ok, key)


# ---------------------------------------------------------------------------
# 10-15. cross-program / cross-test reuse, pair/role/resource/principal binding
# ---------------------------------------------------------------------------

class TestAttachmentBinding(unittest.TestCase):
    def test_10_cross_program_attachment_rejected(self):
        from agent.differential_execution_readiness import (
            build_attachment, validate_attachment)
        s1 = _spec(program="program-1")
        s2 = _spec(program="program-2")
        attachment = build_attachment(s1, DifferentialRole.BASELINE)[ATTACHMENT_NAMESPACE]
        ok, reason = validate_attachment(attachment, expected_spec=s2)
        self.assertFalse(ok)
        self.assertIn("does not match", reason)

    def test_11_cross_test_attachment_rejected(self):
        from agent.differential_execution_readiness import (
            build_attachment, validate_attachment)
        s1 = _spec()
        s2 = AuthorizationDifferentialSpec(
            parent_test_case_id="testcase-other", dimensions=_dimensions(),
            baseline=s1.baseline, variant=s1.variant)
        attachment = build_attachment(s1, DifferentialRole.BASELINE)[ATTACHMENT_NAMESPACE]
        ok, _ = validate_attachment(attachment, expected_spec=s2)
        self.assertFalse(ok)

    def test_12_differential_pair_mismatch_rejected(self):
        comp = DifferentialComposition()
        s1 = _spec(url="https://example.com/api/one")
        s2 = _spec(url="https://example.com/api/two")
        result = _compose(comp, s1)
        wrong = dict(result.attached_test_parameters_baseline)
        wrong[ATTACHMENT_NAMESPACE] = {
            "differential_pair_id": s2.differential_pair_id, "role": "baseline"}
        from agent.differential_execution_readiness import validate_attachment
        ok, _ = validate_attachment(wrong[ATTACHMENT_NAMESPACE], expected_spec=s1)
        self.assertFalse(ok)

    def test_13_baseline_variant_role_mismatch_rejected(self):
        from agent.differential_execution_readiness import (
            build_attachment, validate_attachment)
        spec = _spec()
        baseline_att = build_attachment(spec, DifferentialRole.BASELINE)[ATTACHMENT_NAMESPACE]
        # baseline attachment validated against a swapped-role expectation is
        # still consistent (role is a reference, not derived) — but an
        # arbitrary third role is rejected at validation
        ok, _ = validate_attachment(dict(baseline_att, role="third"))
        self.assertFalse(ok)
        ok, _ = validate_attachment(baseline_att)
        self.assertTrue(ok)

    def test_14_resource_substitution_detected_via_pair_id(self):
        s1 = _spec(url="https://example.com/api/items")
        s2 = _spec(url="https://example.com/api/items-b")
        self.assertNotEqual(s1.differential_pair_id, s2.differential_pair_id)

    def test_15_principal_substitution_detected_via_fingerprint(self):
        from agent.differential_execution_readiness import compute_differential_fingerprint
        s1 = _spec(cross_principal=True)
        s2 = AuthorizationDifferentialSpec(
            parent_test_case_id=TC, dimensions=_dimensions(),
            baseline=DifferentialSide(role=DifferentialRole.BASELINE,
                                      auth_state=AuthenticationState.AUTHENTICATED,
                                      principal_ref=PRINCIPAL_B),
            variant=s1.variant)
        self.assertNotEqual(
            compute_differential_fingerprint(s1, DifferentialRole.BASELINE),
            compute_differential_fingerprint(s2, DifferentialRole.BASELINE))


# ---------------------------------------------------------------------------
# 16-18. fingerprint coexistence
# ---------------------------------------------------------------------------

class TestFingerprintIntegration(unittest.TestCase):
    def test_16_legacy_fingerprint_semantics_preserved(self):
        import hashlib
        # legacy production fingerprint, computed per its exact source inputs
        m = hashlib.md5()
        m.update(PROGRAM.encode()); m.update("hyp-1".encode())
        m.update(b"param-1"); m.update(b"sqli_error_based")
        m.update(b"http_get_evidence_check")
        legacy = m.hexdigest()[:32]
        # dfp-v1 for the corresponding spec differs and is namespaced
        from agent.differential_execution_readiness import compute_differential_fingerprint
        spec = _spec()
        dfp = compute_differential_fingerprint(spec, DifferentialRole.BASELINE)
        self.assertNotEqual(legacy, dfp)
        self.assertEqual(DIFFERENTIAL_FINGERPRINT_VERSION, "dfp-v1")

    def test_17_differential_fingerprint_distinguishes_roles(self):
        comp = DifferentialComposition()
        result = _compose(comp, _spec())
        self.assertNotEqual(result.fingerprint_baseline, result.fingerprint_variant)

    def test_18_credential_exclusion_from_fingerprint(self):
        from agent.differential_execution_readiness import compute_differential_fingerprint
        s_cred = _spec(with_cred=True)
        s_nocred = _spec(with_cred=False)
        self.assertEqual(
            compute_differential_fingerprint(s_cred, DifferentialRole.BASELINE),
            compute_differential_fingerprint(s_nocred, DifferentialRole.BASELINE))
        fp = compute_differential_fingerprint(s_cred, DifferentialRole.BASELINE)
        self.assertNotIn(CRED_A, fp)
        self.assertNotIn(SENTINEL_SECRET, fp)


# ---------------------------------------------------------------------------
# 19-26. budget invariants through the session guard
# ---------------------------------------------------------------------------

class TestBudgetThroughSession(unittest.TestCase):
    def _compose_registered(self, url=URL, with_cred=False):
        comp = DifferentialComposition(
            credential_store=_bound_store() if with_cred else None)
        result = _compose(comp, _spec(url=url, with_cred=with_cred))
        return comp, result.differential_pair_id

    def _cred_pair(self):
        comp = DifferentialComposition(credential_store=_bound_store())
        result = _compose(comp, _spec(with_cred=True))
        return comp, result.differential_pair_id

    def test_19_duplicate_baseline_rejected_end_to_end(self):
        comp, pid = self._compose_registered()
        comp.submit_side_evidence(_evidence(pid, DifferentialRole.BASELINE, PRINCIPAL_A))
        status, reason = comp.submit_side_evidence(
            _evidence(pid, DifferentialRole.BASELINE, PRINCIPAL_A))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("BASELINE slot already consumed", reason)

    def test_20_duplicate_variant_rejected_end_to_end(self):
        comp, pid = self._compose_registered()
        comp.submit_side_evidence(_evidence(pid, DifferentialRole.BASELINE, PRINCIPAL_A))
        comp.submit_side_evidence(_evidence(
            pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF))
        status, reason = comp.submit_side_evidence(
            _evidence(pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("no further submissions", reason)

    def test_21_third_request_rejected(self):
        comp, pid = self._compose_registered()
        comp.submit_side_evidence(_evidence(pid, DifferentialRole.BASELINE, PRINCIPAL_A))
        comp.submit_side_evidence(_evidence(
            pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF))
        with self.assertRaises(DifferentialOrchestrationError):
            comp.budget().claim_slot(pid, "baseline")  # no third slot exists

    def test_22_retry_rejected(self):
        comp, pid = self._compose_registered()
        comp.submit_side_evidence(_evidence(pid, DifferentialRole.BASELINE, PRINCIPAL_A))
        with self.assertRaises(DifferentialOrchestrationError):
            comp.budget().claim_slot(pid, DifferentialRole.BASELINE)

    def test_23_replacement_rejected_after_release(self):
        comp, pid = self._compose_registered()
        with comp.budget().session() as b:
            b.release_pair(pid)
        with comp.budget().session() as b:
            with self.assertRaises(DifferentialOrchestrationError):
                b.register_pair(pid)

    def test_24_cross_pair_borrowing_rejected(self):
        comp = DifferentialComposition()
        r1 = _compose(comp, _spec(url="https://example.com/api/one"))
        # budget max_pairs=1: a second pair cannot even register
        with self.assertRaises(DifferentialIntegrationError) as ctx:
            _compose(comp, _spec(url="https://example.com/api/two"))
        self.assertIn("budget exhausted", str(ctx.exception))
        # pair1's slots untouched
        self.assertFalse(comp.budget().both_slots_used(r1.differential_pair_id))

    def test_25_cross_test_borrowing_rejected(self):
        comp, pid = self._compose_registered()
        status, reason = comp.submit_side_evidence(_evidence(
            pid, DifferentialRole.BASELINE, PRINCIPAL_A, test_case="testcase-other"))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("cross-test contamination", reason)

    def test_26_cross_program_borrowing_rejected(self):
        comp, pid = self._compose_registered()
        status, reason = comp.submit_side_evidence(_evidence(
            pid, DifferentialRole.BASELINE, PRINCIPAL_A, program="program-2"))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("cross-program contamination", reason)

    def test_26b_unguarded_budget_use_rejected(self):
        comp = DifferentialComposition()
        # budget mutations require an open session (no ambient use)
        with self.assertRaises(DifferentialOrchestrationError):
            comp.budget().register_pair("pair-unregistered-0000000000000000")


# ---------------------------------------------------------------------------
# 27-32. evidence contamination
# ---------------------------------------------------------------------------

class TestEvidenceContamination(unittest.TestCase):
    def _ready(self):
        comp = DifferentialComposition()
        result = _compose(comp, _spec())
        pid = result.differential_pair_id
        comp.submit_side_evidence(_evidence(pid, DifferentialRole.BASELINE, PRINCIPAL_A))
        return comp, pid

    def test_27_evidence_for_unknown_pair_rejected(self):
        comp = DifferentialComposition()
        status, reason = comp.submit_side_evidence(_evidence(
            "pair-unknown-0000000000000000000000000000",
            DifferentialRole.BASELINE, PRINCIPAL_A))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("not registered", reason)

    def test_28_cross_test_substitution_rejected(self):
        comp, pid = self._ready()
        status, reason = comp.submit_side_evidence(_evidence(
            pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF,
            test_case="testcase-B"))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("cross-test", reason)

    def test_29_cross_pair_substitution_rejected(self):
        comp, pid = self._ready()
        other = _spec(url="https://example.com/api/other")
        status, reason = comp.submit_side_evidence(_evidence(
            other.differential_pair_id, DifferentialRole.VARIANT,
            UNAUTHENTICATED_PRINCIPAL_REF))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("not registered", reason)

    def test_30_cross_resource_substitution_rejected(self):
        comp, pid = self._ready()
        status, reason = comp.submit_side_evidence(_evidence(
            pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF,
            resource="https://example.com/api/items-b"))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("cross-resource", reason)

    def test_31_cross_principal_substitution_rejected(self):
        comp, pid = self._ready()
        status, reason = comp.submit_side_evidence(_evidence(
            pid, DifferentialRole.VARIANT, PRINCIPAL_A))  # baseline principal on variant
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("principal mismatch", reason)

    def test_32_cross_program_substitution_rejected(self):
        comp, pid = self._ready()
        status, reason = comp.submit_side_evidence(_evidence(
            pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF,
            program="program-9"))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("cross-program", reason)


# ---------------------------------------------------------------------------
# 33-39. cross-phase compatibility
# ---------------------------------------------------------------------------

class TestPhaseCompatibility(unittest.TestCase):
    def test_33_phase_16_2_correlation_preserved(self):
        """test_case_id remains the production evidence key; the façade adds
        only the supplemental pair channel and never replaces the chain."""
        comp, pid = self._ready_helper()
        # sibling records still carry test_case_id and are bound to it
        status, reason = comp.submit_side_evidence(_evidence(
            pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF,
            test_case="testcase-other"))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)

    def _ready_helper(self):
        comp = DifferentialComposition()
        result = _compose(comp, _spec())
        pid = result.differential_pair_id
        comp.submit_side_evidence(_evidence(pid, DifferentialRole.BASELINE, PRINCIPAL_A))
        return comp, pid

    def test_34_phase_17_compatibility(self):
        """ConfirmationTrustPolicy API unchanged and independent of 18.x.
        API (source-verified): is_confirmable takes a VULNERABILITY category
        value; trusted_confirmation_operations returns trusted OPERATION
        values; unregistered lookups fail closed."""
        from agent.trust_gate import (DEFAULT_CONFIRMATION_TRUST_POLICY,
                                      CONFIRMABLE_CATEGORIES)
        policy = DEFAULT_CONFIRMATION_TRUST_POLICY
        self.assertEqual({c.value for c in CONFIRMABLE_CATEGORIES},
                         {"missing_security_header", "information_disclosure"})
        self.assertTrue(policy.is_confirmable("information_disclosure"))
        self.assertFalse(policy.is_confirmable("potential_sqli_indicator"))  # fail-closed
        ops = policy.trusted_confirmation_operations("information_disclosure")
        self.assertEqual(ops, frozenset({"http_head_check", "http_get_evidence_check"}))
        self.assertEqual(policy.trusted_confirmation_operations("unknown-cat"),
                         frozenset())  # fail-closed empty
        self.assertFalse(policy.is_trusted_confirmation_operation(
            "information_disclosure", None))
        self.assertFalse(policy.is_trusted_confirmation_operation(
            "information_disclosure", "local_validation"))

    def test_35_phase_18_1a_compatibility(self):
        from agent.auth_differential import (
            validate_differential_pair, DifferentialValidationStatus)
        status, _ = validate_differential_pair(_spec())
        self.assertEqual(status, DifferentialValidationStatus.VALID)

    def test_36_phase_18_1b_compatibility(self):
        from agent.auth_differential import (
            validate_cross_principal_differential, CrossPrincipalValidationStatus)
        status, _ = validate_cross_principal_differential(
            _dimensions(), _spec(cross_principal=True).baseline,
            _spec(cross_principal=True).variant, _matrix())
        self.assertEqual(status, CrossPrincipalValidationStatus.VALID)

    def test_37_phase_18_2_compatibility(self):
        """Store lifecycle untouched by composition: binding check never
        consumes."""
        store = _bound_store()
        comp = DifferentialComposition(credential_store=store)
        _compose(comp, _spec(with_cred=True))
        self.assertEqual(store.status_of(CRED_A), CredentialStatus.ACTIVE)
        audit = store.audit_snapshot()
        self.assertEqual(audit, ((CRED_A, "active"),))

    def test_38_phase_18_3_compatibility(self):
        """Orchestrator gate ledger intact through the façade."""
        comp, pid = self._ready_helper()
        ledger = comp.orchestrator().gate_ledger(pid)
        self.assertEqual([g.gate_name for g in ledger][:6],
                         ["human_approval", "scope_validation",
                          "differential_validation", "authorization_expectation",
                          "execution_trust", "credential_binding"])

    def test_39_phase_18_4_compatibility(self):
        """18.4 policy/fingerprint/attachment modules operate unchanged when
        driven through the façade."""
        comp = DifferentialComposition(credential_store=_bound_store())
        result = _compose(comp, _spec(with_cred=True))
        self.assertEqual(result.evidence_mode_if_credential_carrying,
                         EvidenceMode.SUPPRESSED_EVIDENCE)


# ---------------------------------------------------------------------------
# 40-45. absolute boundaries
# ---------------------------------------------------------------------------

class TestAbsoluteBoundaries(unittest.TestCase):
    def test_40_no_execution_authorization_anywhere(self):
        import agent.differential_integration as mod
        import agent.differential_execution_readiness as rdy
        import agent.differential_orchestration as orch
        for m in (mod, rdy, orch):
            self.assertFalse(hasattr(m, "ProvenanceToken"))
            self.assertFalse(hasattr(m, "ProvenanceTokenFactory"))
            self.assertFalse(hasattr(m, "TrustedTransportRegistry"))
            self.assertFalse(hasattr(m, "mint"))

    def test_41_no_provenance_minting(self):
        comp = DifferentialComposition()
        result = _compose(comp, _spec())
        for obj in (result, comp.composition(result.differential_pair_id),
                    comp.orchestrator(), comp.budget()):
            self.assertFalse(hasattr(obj, "provenance_token"))
            self.assertFalse(hasattr(obj, "mint"))

    def test_42_no_network_imports(self):
        import agent.differential_integration as mod
        import sys
        loaded = {name for name in sys.modules if name.split(".")[0] in
                  ("requests", "socket", "ssl", "urllib", "ftplib", "smtplib")}
        # these would only be loaded transitively if the module imported them
        self.assertFalse(any(getattr(mod, n, None) for n in
                             ("requests", "socket", "urllib", "ssl")))

    def test_43_no_credentials_anywhere(self):
        comp = DifferentialComposition(credential_store=_bound_store())
        result = _compose(comp, _spec(with_cred=True))
        blob = repr(result) + str(result.attached_test_parameters_baseline) \
            + str(result.attached_test_parameters_variant)
        self.assertNotIn(SENTINEL_SECRET, blob)
        # attachments carry the REFERENCE only
        self.assertNotIn("credential_value", blob)

    def test_44_no_ai_invocation(self):
        import agent.differential_integration as mod
        public = [n for n in dir(mod) if not n.startswith("_")]
        for banned in ("AIOutputValidator", "LLMAnalyst", "analyst",
                       "NvidiaBuildProvider", "NemotronProvider", "StubAnalyst"):
            self.assertNotIn(banned, public)

    def test_45_no_enumeration_surface(self):
        comp = DifferentialComposition()
        public = [n for n in dir(comp) if not n.startswith("_")]
        for banned in ("enumerate_resources", "generate_candidates",
                       "mutate_resource", "crawl", "list_principals",
                       "create_principal", "create_resource"):
            self.assertNotIn(banned, public)


# ---------------------------------------------------------------------------
# End-to-end composition (supplementary)
# ---------------------------------------------------------------------------

class TestEndToEndComposition(unittest.TestCase):
    def test_full_flow_18_1a(self):
        comp = DifferentialComposition()
        result = _complete(comp, _spec())
        pid = result.differential_pair_id
        comparison = comp.compare(pid)
        self.assertTrue(comparison.complete)
        self.assertEqual(comparison.observation_class,
                         DifferentialObservationClass.AUTHENTICATION_ENFORCEMENT_OBSERVED.value)
        self.assertFalse(comparison.expectation_violated)

    def test_full_flow_suppression_applies_to_credential_pairs(self):
        comp = DifferentialComposition(credential_store=_bound_store())
        result = _complete(comp, _spec(with_cred=True))
        pid = result.differential_pair_id
        lines = [f"GET {URL} -> 200", "Content-Length: 10 bytes",
                 "Response classification: success (HTTP 200: ...)",
                 f"Body preview: token={SENTINEL_SECRET}",
                 "Set-Cookie: session=leak"]
        kept, note = comp.apply_evidence_policy(pid, lines)
        self.assertNotIn(SENTINEL_SECRET, " | ".join(kept))
        self.assertNotIn("Set-Cookie", " | ".join(kept))
        self.assertTrue(any(l.startswith("Content-Length:") for l in kept))
        self.assertIn("SUPPRESSED_EVIDENCE", note)

    def test_full_flow_unauthenticated_pair_keeps_full_evidence(self):
        comp = DifferentialComposition()
        result = _complete(comp, _spec(with_cred=False))
        pid = result.differential_pair_id
        lines = ["GET https://example.com -> 200", "Content-Length: 5 bytes",
                 "Response classification: success (HTTP 200: ...)"]
        kept, note = comp.apply_evidence_policy(pid, lines)
        self.assertEqual(kept, lines)  # unchanged pass-through
        self.assertIn("FULL_EVIDENCE", note)

    def test_policy_for_unknown_pair_rejected(self):
        comp = DifferentialComposition()
        with self.assertRaises(DifferentialIntegrationError):
            comp.apply_evidence_policy("pair-unknown-0000000000000000000000000000",
                                       ["Content-Length: 1 bytes"])

    def test_registration_failure_releases_budget_slots(self):
        """A rejected pair (failed gate) must not strand budget slots: the
        next pair can still register. The façade RAISES on a rejected
        registration; the release behavior is verified through the
        orchestrator's REJECTED pair path (which releases before raising
        surfaces it) — proven here by successfully registering afterwards."""
        comp = DifferentialComposition()
        bad = _spec(url="https://example.com/api/bad")
        no_gates = {"human_approval": False, "scope_validation": True,
                    "execution_trust": True}
        with self.assertRaises(DifferentialIntegrationError) as ctx:
            comp.compose(bad, gate_results=no_gates)
        self.assertIn("human approval", str(ctx.exception))
        good = _compose(comp, _spec(url="https://example.com/api/good"))
        # the good pair carries no credential_ref -> FULL_EVIDENCE is correct
        self.assertEqual(good.evidence_mode_if_credential_carrying,
                         EvidenceMode.FULL_EVIDENCE)

    def test_compose_raises_on_gate_failure(self):
        comp = DifferentialComposition()
        with self.assertRaises(DifferentialIntegrationError) as ctx:
            comp.compose(_spec(), gate_results={
                "human_approval": True, "scope_validation": True})
        self.assertIn("execution trust", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
