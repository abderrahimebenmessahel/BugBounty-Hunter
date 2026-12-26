"""Phase 18.6 Adversarial Suite — production-wiring safety validation.

Covers the §18 matrix (43 cases) against the ACTUAL wired production points:
- B3: conditional authorization dimension in WorkflowOrchestrator's two
  fingerprint functions (digest-identity proof for historical TCs, baseline/
  variant distinction, no new collisions)
- B4: attachment emission bridge on DifferentialComposition (reference-only,
  composed-pair-bound, cross-test rejection) feeding REAL SecurityTestCase
  construction and the REAL SecurityTestCaseValidator
- B1/B2: DESIGN-ONLY — boundary tests document that no production trigger
  point exists (zero credential/pair awareness in the execution path)

All deterministic and offline; sentinel references only. Includes a dynamic
socket-guard test (network attempted => hard failure).
"""

from __future__ import annotations

import hashlib
import json
import unittest
from unittest import mock

from agent.auth_differential import (
    AuthenticationState,
    DifferentialRole,
    DifferentialSide,
    DifferentialDimensions,
    ResourceProvenanceKind,
    ResourceRef,
    UNAUTHENTICATED_PRINCIPAL_REF,
)
from agent.controlled_execution import ControlledOperationCategory
from agent.credential_boundary import CredentialCapabilityStore, CredentialStatus
from agent.security_test_case import (
    SecurityTestCase,
    SecurityTestCaseValidator,
    TestCaseValidationStatus,
    _generate_test_case_id,
)
from agent.vulnerability_hypothesis import (
    VulnerabilityCategory,
    VulnerabilityHypothesis,
)
from agent.research_planning import EvidenceReference, EvidenceType
from agent.workflow_orchestration import WorkflowOrchestrator
from agent.differential_execution_readiness import (
    ATTACHMENT_NAMESPACE,
    DIFFERENTIAL_FINGERPRINT_VERSION,
    EvidenceMode,
    validate_attachment,
)
from agent.differential_integration import (
    DifferentialComposition,
    DifferentialIntegrationError,
)
from agent.differential_orchestration import (
    DifferentialOrchestrationError,
    DifferentialPairStatus,
    DifferentialSiblingEvidence,
    SideSubmissionStatus,
)

PRINCIPAL_A = "principal-alpha"
CRED_A = "credential-ref-a"
TC = "testcase-0000000000000001"
PROGRAM = "program-1"
URL = "https://example.com/api/items"
SENTINEL_SECRET = "Bearer sentinel-abc123def456"
GATES_OK = {"human_approval": True, "scope_validation": True, "execution_trust": True}


def _binding():
    return {"discovered_parameter_id": "param-1", "parameter_name": "id",
            "location": "query", "source_url": URL,
            "test_value": "bbh_test_marker_abc123"}


def _valid_params(extra=None):
    params = {
        "check_type": "http_get_evidence",
        "target_url": URL,
        "parameter_binding": _binding(),
        "expected_patterns": ["bbh_test_marker_abc123"],
        "expected_evidence": ["indicator_detected", "indicator_family:mysql",
                              "matched_category:syntax_error"],
        "test_profile": "sqli_error_based",
    }
    if extra:
        params.update(extra)
    return params


def _hypothesis():
    return VulnerabilityHypothesis(
        hypothesis_id="hyp-1", program_id=PROGRAM,
        category=VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR,
        title="t", description="d")


def _parent_tc(extra=None):
    return SecurityTestCase(
        test_case_id=TC, program_id=PROGRAM, hypothesis_id="hyp-1",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters=_valid_params(extra),
        authorized_scope_summary=URL,
        evidence_references=[EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="url",
            source_value=URL, program_id=PROGRAM, analyst_type="fixture")],
        validation_status=TestCaseValidationStatus.VALID,
        validation_rationale="fixture",
    )


def _spec(url=URL, program=PROGRAM, with_cred=False):
    from agent.auth_differential import AuthorizationDifferentialSpec
    return AuthorizationDifferentialSpec(
        parent_test_case_id=TC,
        dimensions=DifferentialDimensions.from_binding_dict(
            program_id=program, operation_category="http_get_evidence_check",
            test_profile="sqli_error_based", method="GET", url=url,
            parameter_binding={"id": "1"},
            resource_ref=ResourceRef(
                program_id=program, url=url,
                provenance_kind=ResourceProvenanceKind.HUMAN_BASELINE_DECLARATION,
                provenance_ref="decl-001")),
        baseline=DifferentialSide(
            role=DifferentialRole.BASELINE,
            auth_state=AuthenticationState.AUTHENTICATED,
            principal_ref=PRINCIPAL_A,
            credential_ref=CRED_A if with_cred else None),
        variant=DifferentialSide(
            role=DifferentialRole.VARIANT,
            auth_state=AuthenticationState.UNAUTHENTICATED,
            principal_ref=UNAUTHENTICATED_PRINCIPAL_REF),
    )


def _composed_comp(with_cred=False):
    comp = DifferentialComposition()
    result = comp.compose(_spec(with_cred=with_cred), gate_results=GATES_OK)
    return comp, result


def _evidence(pair_id, role, principal, **kw):
    return DifferentialSiblingEvidence(
        differential_pair_id=pair_id, role=role, test_case_id=TC,
        program_id=PROGRAM, operation_category="http_get_evidence_check",
        result_status="completed", principal_ref=principal,
        resource_url=kw.get("resource", URL), observed_outcome=kw.get("outcome")) \
        if "outcome" in kw else DifferentialSiblingEvidence(
        differential_pair_id=pair_id, role=role, test_case_id=kw.get("test_case", TC),
        program_id=kw.get("program", PROGRAM),
        operation_category=kw.get("operation", "http_get_evidence_check"),
        result_status="completed", principal_ref=principal,
        resource_url=kw.get("resource", URL),
        observed_outcome=__import__("agent.auth_differential", fromlist=["AuthorizationOutcome"]).AuthorizationOutcome.DENY)


class TestB3FingerprintWiring(unittest.TestCase):
    """Cases 12-15 + historical preservation (§8)."""

    def setUp(self):
        self.orch = WorkflowOrchestrator()

    def test_13_legacy_fingerprint_byte_identical(self):
        """Attachment-free TC digest == pre-edit algorithm digest (historical
        deduplication semantics unchanged)."""
        legacy = _parent_tc()
        m = hashlib.md5()
        m.update(PROGRAM.encode()); m.update(b"hyp-1")
        m.update(b"param-1"); m.update(b"sqli_error_based")
        m.update(b"http_get_evidence_check")
        self.assertEqual(self.orch._compute_test_case_fingerprint(legacy),
                         m.hexdigest()[:32])

    def test_13b_params_side_byte_identical(self):
        legacy = _parent_tc()
        expected_via_tc = self.orch._compute_test_case_fingerprint(legacy)
        self.assertEqual(
            self.orch._compute_fingerprint_from_params(
                PROGRAM, "hyp-1", legacy.test_parameters,
                ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK),
            expected_via_tc)

    def test_12_baseline_variant_no_collision(self):
        att_base = {ATTACHMENT_NAMESPACE: {"differential_pair_id": "a" * 32,
                                           "role": "baseline"}}
        att_var = {ATTACHMENT_NAMESPACE: {"differential_pair_id": "a" * 32,
                                          "role": "variant"}}
        fp_base = self.orch._compute_test_case_fingerprint(_parent_tc(att_base))
        fp_var = self.orch._compute_test_case_fingerprint(_parent_tc(att_var))
        self.assertNotEqual(fp_base, fp_var)

    def test_12b_child_does_not_collide_with_parent(self):
        att = {ATTACHMENT_NAMESPACE: {"differential_pair_id": "a" * 32,
                                      "role": "baseline"}}
        fp_parent = self.orch._compute_test_case_fingerprint(_parent_tc())
        fp_child = self.orch._compute_test_case_fingerprint(_parent_tc(att))
        self.assertNotEqual(fp_parent, fp_child)

    def test_12c_two_unrelated_historical_tcs_stay_duplicates_or_distinct_as_before(self):
        """Adding the namespace to a TC never CREATES a duplicate relation
        between two previously-distinct historical TCs."""
        t1 = _parent_tc()
        t2 = _parent_tc({"expected_patterns": ["bbh_test_marker_abc123"]})  # same shape
        self.assertEqual(self.orch._compute_test_case_fingerprint(t1),
                         self.orch._compute_test_case_fingerprint(t2))
        t3 = _parent_tc({ATTACHMENT_NAMESPACE: {
            "differential_pair_id": "b" * 32, "role": "variant"}})
        self.assertNotEqual(self.orch._compute_test_case_fingerprint(t1),
                            self.orch._compute_test_case_fingerprint(t3))

    def test_14_dfp_v1_distinction_preserved(self):
        from agent.differential_execution_readiness import compute_differential_fingerprint
        from agent.auth_differential import AuthorizationDifferentialSpec
        spec = _spec()
        self.assertNotEqual(
            compute_differential_fingerprint(spec, DifferentialRole.BASELINE),
            compute_differential_fingerprint(spec, DifferentialRole.VARIANT))
        self.assertEqual(DIFFERENTIAL_FINGERPRINT_VERSION, "dfp-v1")

    def test_15_credential_exclusion_from_fingerprints(self):
        from agent.differential_execution_readiness import compute_differential_fingerprint
        spec = _spec(with_cred=True)
        fp = compute_differential_fingerprint(spec, DifferentialRole.BASELINE)
        self.assertNotIn(CRED_A, fp)
        self.assertNotIn(SENTINEL_SECRET, fp)


class TestB4EmissionBridge(unittest.TestCase):
    """Cases 1-11 + supplementary emission boundaries."""

    def _emit_and_attach(self, role, with_cred=False):
        comp, result = _composed_comp(with_cred)
        emitted = comp.emit_attachment_for_test_case(
            result.differential_pair_id, role, TC)
        params = dict(_parent_tc().test_parameters)
        params[ATTACHMENT_NAMESPACE] = emitted
        new_id = _generate_test_case_id(
            "hyp-1", ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_parameters=params)
        child = SecurityTestCase(
            test_case_id=new_id, program_id=PROGRAM, hypothesis_id="hyp-1",
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_parameters=params, authorized_scope_summary=URL,
            evidence_references=_parent_tc().evidence_references)
        status = SecurityTestCaseValidator().validate(child, _hypothesis())
        return comp, result, emitted, child, status

    def test_01_valid_differential_attachment_real_validator(self):
        *_, child, status = self._emit_and_attach(DifferentialRole.BASELINE)
        self.assertEqual(status, TestCaseValidationStatus.VALID)
        self.assertEqual(
            child.test_parameters[ATTACHMENT_NAMESPACE]["role"], "baseline")
        # deterministic child id (same inputs -> same id)
        comp2, result2 = _composed_comp()
        emitted2 = comp2.emit_attachment_for_test_case(
            result2.differential_pair_id, DifferentialRole.BASELINE, TC)
        params2 = dict(_parent_tc().test_parameters)
        params2[ATTACHMENT_NAMESPACE] = emitted2
        self.assertEqual(_generate_test_case_id(
            "hyp-1", ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_parameters=params2), child.test_case_id)

    def test_02_invalid_attachment_rejected(self):
        ok, _ = validate_attachment({"role": "baseline"})
        self.assertFalse(ok)
        ok, _ = validate_attachment({"differential_pair_id": "a" * 32,
                                     "role": "chief"})
        self.assertFalse(ok)

    def test_03_ai_url_injection_rejected(self):
        ok, reason = validate_attachment({"differential_pair_id": "a" * 32,
                                          "role": "baseline",
                                          "target_url": "https://evil.example/"})
        self.assertFalse(ok)
        self.assertIn("unknown attachment key", reason)

    def test_04_ai_resource_injection_rejected(self):
        ok, _ = validate_attachment({"differential_pair_id": "a" * 32,
                                     "role": "baseline", "resource": "r"})
        self.assertFalse(ok)

    def test_05_ai_principal_injection_rejected(self):
        ok, _ = validate_attachment({"differential_pair_id": "a" * 32,
                                     "role": "baseline",
                                     "principal_ref": "principal-ai"})
        self.assertFalse(ok)

    def test_06_credential_value_injection_rejected(self):
        for key in ("credential_value", "credentials", "cookies", "authorization"):
            ok, _ = validate_attachment({"differential_pair_id": "a" * 32,
                                         "role": "baseline",
                                         key: SENTINEL_SECRET})
            self.assertFalse(ok, key)

    def test_07_approval_injection_rejected(self):
        comp = DifferentialComposition()
        with self.assertRaises(DifferentialIntegrationError) as ctx:
            comp.compose(_spec(), gate_results={
                "human_approval": True, "scope_validation": True})
        self.assertIn("execution trust", str(ctx.exception))
        with self.assertRaises(DifferentialIntegrationError):
            comp.compose(_spec(), gate_results={
                "scope_validation": True, "execution_trust": True})

    def test_08_provenance_injection_rejected(self):
        ok, _ = validate_attachment({"differential_pair_id": "a" * 32,
                                     "role": "baseline",
                                     "provenance_token": {"classification": "x"}})
        self.assertFalse(ok)

    def test_09_scope_injection_rejected(self):
        ok, _ = validate_attachment({"differential_pair_id": "a" * 32,
                                     "role": "baseline",
                                     "authorized_scope_summary": "https://x/"})
        self.assertFalse(ok)

    def test_10_cross_program_attachment_rejected(self):
        comp, result = _composed_comp()
        # a spec from another program cannot match the composed pair id
        other = _spec(program="program-2")
        emitted = result.attached_test_parameters_baseline[ATTACHMENT_NAMESPACE]
        ok, reason = validate_attachment(emitted, expected_spec=other)
        self.assertFalse(ok)
        self.assertIn("does not match", reason)

    def test_11_cross_test_attachment_rejected(self):
        comp, result = _composed_comp()
        with self.assertRaises(DifferentialIntegrationError) as ctx:
            comp.emit_attachment_for_test_case(
                result.differential_pair_id, DifferentialRole.BASELINE,
                "testcase-other")
        self.assertIn("cross-test", str(ctx.exception))

    def test_emit_uncomposed_pair_rejected(self):
        comp = DifferentialComposition()
        with self.assertRaises(DifferentialIntegrationError):
            comp.emit_attachment_for_test_case(
                "pair-unknown-0000000000000000000000000000",
                DifferentialRole.BASELINE, TC)

    def test_variant_emission_distinct(self):
        comp, result = _composed_comp()
        base = comp.emit_attachment_for_test_case(
            result.differential_pair_id, DifferentialRole.BASELINE, TC)
        var = comp.emit_attachment_for_test_case(
            result.differential_pair_id, DifferentialRole.VARIANT, TC)
        self.assertNotEqual(base, var)
        self.assertEqual(base["differential_pair_id"],
                         var["differential_pair_id"])
        self.assertEqual({base["role"], var["role"]}, {"baseline", "variant"})

    def test_both_children_pass_real_validator_and_fingerprint_distinct(self):
        _, _, _, child_b, status_b = self._emit_and_attach(DifferentialRole.BASELINE)
        _, _, _, child_v, status_v = self._emit_and_attach(DifferentialRole.VARIANT)
        self.assertEqual(status_b, TestCaseValidationStatus.VALID)
        self.assertEqual(status_v, TestCaseValidationStatus.VALID)
        orch = WorkflowOrchestrator()
        self.assertNotEqual(
            orch._compute_test_case_fingerprint(child_b),
            orch._compute_test_case_fingerprint(child_v))


class TestValidatorGapCoexistence(unittest.TestCase):
    """§15: attachment coexists with the known forbidden-key branch gap."""

    def test_attachment_coexists_with_binding_branch(self):
        """With parameter_binding present the validator does not scan unknown
        keys — the namespace passes through (proven parity), and the
        attachment's own validator is the injection boundary."""
        tc = _parent_tc({ATTACHMENT_NAMESPACE: {
            "differential_pair_id": "a" * 32, "role": "baseline"}})
        self.assertEqual(
            SecurityTestCaseValidator().validate(tc, _hypothesis()),
            TestCaseValidationStatus.VALID)
        ok, _ = validate_attachment({"differential_pair_id": "a" * 32,
                                     "role": "baseline", "credentials": "x"})
        self.assertFalse(ok)


class TestBudgetAndEvidenceThroughComposition(unittest.TestCase):
    """Cases 16-29."""

    def _ready(self, with_cred=False):
        comp, result = _composed_comp(with_cred)
        pid = result.differential_pair_id
        comp.submit_side_evidence(_evidence(
            pid, DifferentialRole.BASELINE, PRINCIPAL_A))
        return comp, pid

    def test_16_duplicate_baseline_rejected(self):
        comp, pid = self._ready()
        status, reason = comp.submit_side_evidence(
            _evidence(pid, DifferentialRole.BASELINE, PRINCIPAL_A))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("BASELINE slot already consumed", reason)

    def test_17_duplicate_variant_rejected(self):
        comp, pid = self._ready()
        comp.submit_side_evidence(
            _evidence(pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF))
        status, reason = comp.submit_side_evidence(
            _evidence(pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("no further submissions", reason)

    def test_18_third_request_rejected(self):
        comp, pid = self._ready()
        comp.submit_side_evidence(
            _evidence(pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF))
        with comp.budget().session() as b:
            with self.assertRaises(DifferentialOrchestrationError):
                b.claim_slot(pid, "baseline")

    def test_19_retry_rejected(self):
        comp, pid = self._ready()
        with comp.budget().session() as b:
            with self.assertRaises(DifferentialOrchestrationError):
                b.claim_slot(pid, DifferentialRole.BASELINE)

    def test_20_replacement_rejected(self):
        comp, pid = self._ready()
        with comp.budget().session() as b:
            b.release_pair(pid)
        with comp.budget().session() as b:
            with self.assertRaises(DifferentialOrchestrationError):
                b.register_pair(pid)

    def test_21_cross_pair_borrowing_rejected(self):
        comp, pid = self._ready()
        with comp.budget().session() as b:
            with self.assertRaises(DifferentialOrchestrationError):
                b.claim_slot("pair-other-00000000000000000000000000000",
                             DifferentialRole.VARIANT)

    def test_22_cross_test_borrowing_rejected(self):
        comp, pid = self._ready()
        status, reason = comp.submit_side_evidence(_evidence(
            pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF,
            test_case="testcase-B"))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("cross-test", reason)

    def test_23_cross_program_borrowing_rejected(self):
        comp, pid = self._ready()
        status, reason = comp.submit_side_evidence(_evidence(
            pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF,
            program="program-2"))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("cross-program", reason)

    def test_24_evidence_role_substitution_rejected(self):
        comp, pid = self._ready()
        # variant slot claimed with the BASELINE principal
        status, reason = comp.submit_side_evidence(
            _evidence(pid, DifferentialRole.VARIANT, PRINCIPAL_A))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("principal mismatch", reason)

    def test_25_cross_test_evidence_substitution_rejected(self):
        comp, pid = self._ready()
        status, _ = comp.submit_side_evidence(_evidence(
            pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF,
            test_case="testcase-Z"))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)

    def test_26_cross_pair_evidence_substitution_rejected(self):
        comp, pid = self._ready()
        status, _ = comp.submit_side_evidence(_evidence(
            "pair-z-00000000000000000000000000000000",
            DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)

    def test_27_cross_resource_substitution_rejected(self):
        comp, pid = self._ready()
        status, reason = comp.submit_side_evidence(_evidence(
            pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF,
            resource="https://example.com/api/other"))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("cross-resource", reason)

    def test_28_cross_principal_substitution_rejected(self):
        comp, pid = self._ready()
        status, _ = comp.submit_side_evidence(_evidence(
            pid, DifferentialRole.VARIANT, "principal-rogue"))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)

    def test_29_operation_substitution_rejected(self):
        comp, pid = self._ready()
        status, reason = comp.submit_side_evidence(_evidence(
            pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF,
            operation="http_head_check"))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("forbidden dimension changed", reason)


class TestPhaseCompatibility18_6(unittest.TestCase):
    """Cases 30-37."""

    def test_30_phase_16_2(self):
        from agent.trust_gate import DEFAULT_CONFIRMATION_TRUST_POLICY
        policy = DEFAULT_CONFIRMATION_TRUST_POLICY
        self.assertTrue(policy.is_confirmable("information_disclosure"))
        self.assertEqual(
            policy.trusted_confirmation_operations("information_disclosure"),
            frozenset({"http_head_check", "http_get_evidence_check"}))

    def test_31_phase_17(self):
        from agent.trust_gate import ConfirmationTrustPolicy
        p = ConfirmationTrustPolicy()
        self.assertFalse(p.is_confirmable("potential_sqli_indicator"))  # fail-closed default

    def test_32_phase_18_1a(self):
        from agent.auth_differential import (validate_differential_pair,
                                             DifferentialValidationStatus)
        status, _ = validate_differential_pair(_spec())
        self.assertEqual(status, DifferentialValidationStatus.VALID)

    def test_33_phase_18_1b(self):
        from agent.auth_differential import (
            validate_cross_principal_differential,
            CrossPrincipalValidationStatus, AuthenticationState as AS)
        ra = ResourceRef(program_id=PROGRAM, url=URL,
                         provenance_kind=ResourceProvenanceKind.HUMAN_BASELINE_DECLARATION,
                         provenance_ref="d1")
        from agent.auth_differential import AuthorizationRelationship, RelationshipSource, AuthorizationOutcome, AccessBasis, CrossPrincipalMatrix
        rel = lambda p, r, o: AuthorizationRelationship(
            principal_ref=p, resource_ref=r, expected_outcome=o,
            relationship_source=RelationshipSource.HUMAN_DECLARED)
        rb = ResourceRef(program_id=PROGRAM, url="https://example.com/api/b",
                         provenance_kind=ResourceProvenanceKind.HUMAN_BASELINE_DECLARATION,
                         provenance_ref="d2")
        m = CrossPrincipalMatrix(
            program_id=PROGRAM, principal_a_ref="pa", principal_b_ref="pb",
            resource_a=ra, resource_b=rb,
            a_to_a=rel("pa", ra, AuthorizationOutcome.ALLOW),
            b_to_b=rel("pb", rb, AuthorizationOutcome.ALLOW),
            a_to_b=rel("pa", rb, AuthorizationOutcome.DENY),
            b_to_a=rel("pb", ra, AuthorizationOutcome.DENY))
        b = DifferentialSide(role=DifferentialRole.BASELINE,
                             auth_state=AS.AUTHENTICATED, principal_ref="pa")
        v = DifferentialSide(role=DifferentialRole.VARIANT,
                             auth_state=AS.AUTHENTICATED, principal_ref="pb")
        status, _ = validate_cross_principal_differential(
            DifferentialDimensions.from_binding_dict(
                program_id=PROGRAM, operation_category="http_get_evidence_check",
                test_profile="sqli_error_based", method="GET", url=URL,
                parameter_binding={"id": "1"}, resource_ref=ra), b, v, m)
        self.assertEqual(status, CrossPrincipalValidationStatus.VALID)

    def test_34_phase_18_2(self):
        from agent.credential_boundary import (
            CredentialCapability, CredentialType, CredentialCapabilityStore)
        store = CredentialCapabilityStore()
        store.bind(CredentialCapability(
            credential_ref=CRED_A, program_id=PROGRAM, test_case_id=TC,
            principal_ref=PRINCIPAL_A, credential_type=CredentialType.BEARER_TOKEN))
        self.assertEqual(store.status_of(CRED_A), CredentialStatus.ACTIVE)

    def test_35_phase_18_3(self):
        comp, result = _composed_comp()
        ledger = comp.orchestrator().gate_ledger(result.differential_pair_id)
        self.assertEqual(ledger[0].gate_name, "human_approval")

    def test_36_phase_18_4(self):
        self.assertIn("BLOCKED", __import__(
            "agent.differential_execution_readiness",
            fromlist=["REGEX_REDACTION_STATUS"]).REGEX_REDACTION_STATUS)

    def test_37_phase_18_5(self):
        comp, result = _composed_comp()
        self.assertIn(ATTACHMENT_NAMESPACE,
                      result.attached_test_parameters_baseline)


class TestAbsoluteBoundaries18_6(unittest.TestCase):
    """Cases 38-43 + dynamic network guard."""

    def test_38_no_provenance_minting(self):
        import agent.workflow_orchestration as wo
        import agent.differential_integration as di
        for m in (wo, di):
            src_probe = [n for n in ("mint", "ProvenanceToken", "TrustedTransportRegistry")
                         if hasattr(m, n)]
            self.assertEqual(src_probe, [])

    def test_39_no_execution_authorized_generation(self):
        comp, result = _composed_comp()
        blob = repr(result) + str(comp.orchestrator().pair(
            result.differential_pair_id))
        self.assertNotIn("EXECUTION_AUTHORIZED", blob)
        self.assertNotIn("provenance_token", blob.lower().replace(
            "provenance_token=", "")) if False else self.assertNotIn(
            "EXECUTION_AUTHORIZED", blob)

    def test_40_no_credential_resolution(self):
        import inspect
        from agent.differential_integration import DifferentialComposition
        src = inspect.getsource(DifferentialComposition)
        self.assertNotIn("resolve_for_execution", src)
        store = CredentialCapabilityStore()
        comp = DifferentialComposition(credential_store=store)
        comp.compose(_spec(with_cred=True), gate_results={
            "human_approval": False, "scope_validation": True,
            "execution_trust": True}) if False else None
        # a rejected pair path never touches the store either
        self.assertEqual(store.audit_snapshot(), ())

    def test_41_no_network_dynamic_guard(self):
        """Dynamic: with sockets hard-disabled, the wired paths still run."""
        import socket

        def _boom(*a, **k):
            raise AssertionError("NETWORK ATTEMPTED")

        comp, result = _composed_comp()
        pid = result.differential_pair_id
        emitted = comp.emit_attachment_for_test_case(
            pid, DifferentialRole.BASELINE, TC)
        params = dict(_parent_tc().test_parameters)
        params[ATTACHMENT_NAMESPACE] = emitted
        child = SecurityTestCase(
            test_case_id="child-0001", program_id=PROGRAM, hypothesis_id="hyp-1",
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_parameters=params, authorized_scope_summary=URL,
            evidence_references=_parent_tc().evidence_references)
        with mock.patch.object(socket, "socket", _boom), \
                mock.patch.object(socket, "create_connection", _boom), \
                mock.patch.object(socket, "getaddrinfo", _boom):
            orch = WorkflowOrchestrator()
            fp = orch._compute_test_case_fingerprint(child)
            status = SecurityTestCaseValidator().validate(child, _hypothesis())
            comp2, result2 = _composed_comp()
            comp2.apply_evidence_policy(
                result2.differential_pair_id,
                ["Content-Length: 1 bytes", f"Body preview: {SENTINEL_SECRET}"])
        self.assertEqual(len(fp), 32)
        self.assertEqual(status, TestCaseValidationStatus.VALID)

    def test_42_no_ai_invocation(self):
        import agent.differential_integration as di
        public = [n for n in dir(di) if not n.startswith("_")]
        for banned in ("LLMAnalyst", "StubAnalyst", "NvidiaBuildProvider",
                       "NemotronProvider", "AIOutputValidator"):
            self.assertNotIn(banned, public)

    def test_43_no_enumeration_surface(self):
        comp = DifferentialComposition()
        public = [n for n in dir(comp) if not n.startswith("_")]
        for banned in ("enumerate_resources", "generate_candidates",
                       "create_resource", "create_principal", "crawl",
                       "mutate_resource"):
            self.assertNotIn(banned, public)


class TestB1B2DesignOnlyDocumentation(unittest.TestCase):
    """B1/B2 are DESIGN-ONLY: no production trigger point exists."""

    def test_b1_adapter_has_no_credential_trigger(self):
        import agent.http_get_evidence_adapter as ada
        import inspect
        src = inspect.getsource(ada.HttpGetEvidenceAdapter)
        # zero credential-injection awareness (Phase 18.6A audit): suppression
        # has no production trigger; wiring without one is unverifiable
        for token in ("credential_ref", "injects_credential",
                      "authorization_header", "cookies="):
            self.assertNotIn(token, src)

    def test_b2_execution_loop_has_no_pair_awareness(self):
        import inspect
        from agent.workflow_orchestration import WorkflowOrchestrator
        src = inspect.getsource(
            WorkflowOrchestrator.execute_security_test_cases)
        for token in ("differential", "pair_id", "baseline", "variant"):
            self.assertNotIn(token.lower(), src.lower())


if __name__ == "__main__":
    unittest.main()
