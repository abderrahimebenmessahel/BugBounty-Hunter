"""Phase 18.4 Adversarial Test Suite — 45+ case offline validation of the
blocker-resolution readiness module (agent/differential_execution_readiness.py).

Covers the Phase 18.4 §20 matrix:
- B1 (1-16):  reflection channels, suppression completeness, exception/log/
              serialization/fingerprint/AI-visible safety
- B2 (17-27): slot semantics, duplicates, third request, replacement,
              cross-borrowing, concurrent race
- B3 (28-34): variant distinction, duplicate suppression, cross-*
              distinction, credential exclusion, historical compatibility
- B4 (35-45): attachment validity, injection rejection (URL/resource/
              principal/credential/expectation/execution-auth), cross-program/
              cross-test reuse, Phase 16.2 non-contamination, REAL
              SecurityTestCaseValidator parity

All deterministic and offline. Sentinel references only; no secret material.
"""

from __future__ import annotations

import unittest

from agent.auth_differential import (
    AuthenticationState,
    AuthorizationDifferentialSpec,
    DifferentialRole,
    DifferentialSide,
    DifferentialDimensions,
    ResourceProvenanceKind,
    ResourceRef,
    UNAUTHENTICATED_PRINCIPAL_REF,
)
from agent.credential_boundary import (
    CredentialCapability,
    CredentialCapabilityStore,
    CredentialType,
)
from agent.differential_orchestration import DifferentialOrchestrationError
from agent.differential_execution_readiness import (
    ATTACHMENT_ALLOWED_KEYS,
    ATTACHMENT_NAMESPACE,
    DIFFERENTIAL_FINGERPRINT_VERSION,
    EvidenceMode,
    SingleSessionPairBudget,
    attach_to_test_parameters,
    build_attachment,
    compute_differential_fingerprint,
    extract_attachment,
    filter_response_evidence,
    policy_for_request,
    suppressed_exception_text,
    validate_attachment,
)

PRINCIPAL_A = "principal-alpha"
PRINCIPAL_B = "principal-beta"
CRED_A = "credential-ref-a"
TC = "testcase-0000000000000001"
PROGRAM = "program-1"
URL = "https://example.com/api/items"
SENTINEL_SECRET = "Bearer sentinel-abc123def456"  # synthetic test sentinel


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
          baseline_principal=PRINCIPAL_A, variant_principal=UNAUTHENTICATED_PRINCIPAL_REF,
          cross_principal=False) -> AuthorizationDifferentialSpec:
    if cross_principal:
        b = DifferentialSide(role=DifferentialRole.BASELINE,
                             auth_state=AuthenticationState.AUTHENTICATED,
                             principal_ref=baseline_principal, credential_ref=CRED_A)
        v = DifferentialSide(role=DifferentialRole.VARIANT,
                             auth_state=AuthenticationState.AUTHENTICATED,
                             principal_ref=variant_principal, credential_ref="credential-ref-b")
    else:
        b = DifferentialSide(role=DifferentialRole.BASELINE,
                             auth_state=AuthenticationState.AUTHENTICATED,
                             principal_ref=baseline_principal, credential_ref=CRED_A)
        v = DifferentialSide(role=DifferentialRole.VARIANT,
                             auth_state=AuthenticationState.UNAUTHENTICATED,
                             principal_ref=variant_principal)
    return AuthorizationDifferentialSpec(
        parent_test_case_id=TC, dimensions=_dimensions(program, url, method=GET if False else method,
                                                       binding=binding),
        baseline=b, variant=v)


GET = "GET"  # noqa: E305 (kept near use for readability)


# Adapter-shaped evidence lines (Phase 18.3A-verified shapes, incl. a
# SUPPRESSED sentinel secret a hostile target echoed back).
def _adapter_lines(with_secret: bool = True) -> list:
    lines = [
        f"GET {URL} -> 200",
        "Content-Length: 512 bytes",
        "Response classification: success (HTTP 200: successful response, "
        "proceeding to profile analysis)",
        "Server: nginx",
        "Content-Type: text/html",
        "Set-Cookie: session=echoed-session-value; HttpOnly",
    ]
    if with_secret:
        lines.append(f"Body preview (24 chars): token={SENTINEL_SECRET}")
    return lines


class TestB1Suppression(unittest.TestCase):
    """B1 cases 1-16."""

    def _suppressed(self):
        mode = policy_for_request(injects_credential=True)
        kept, note = filter_response_evidence(_adapter_lines(with_secret=True), mode)
        return mode, kept, note

    def test_01_exact_reflection_suppressed(self):
        _, kept, _ = self._suppressed()
        blob = " | ".join(kept)
        self.assertNotIn(SENTINEL_SECRET, blob)
        self.assertNotIn("Body preview", blob)

    def test_02_case_variant_suppressed(self):
        kept, _ = filter_response_evidence(
            [f"Body preview: TOKEN=SENTINEL"], policy_for_request(True))
        self.assertTrue(all(not l.startswith("Body preview") for l in kept))

    def test_03_percent_encoded_suppressed(self):
        kept, _ = filter_response_evidence(
            [f"Body preview: token=%42earer%20sentinel"], policy_for_request(True))
        self.assertTrue(all(not l.startswith("Body preview") for l in kept))

    def test_04_json_escaped_suppressed(self):
        kept, _ = filter_response_evidence(
            ['Body preview: {"token": "sentinel"}'], policy_for_request(True))
        self.assertTrue(all(not l.startswith("Body preview") for l in kept))

    def test_05_html_escaped_suppressed(self):
        kept, _ = filter_response_evidence(
            ["Body preview: &lt;input value=token&gt;"], policy_for_request(True))
        self.assertTrue(all(not l.startswith("Body preview") for l in kept))

    def test_06_unicode_escaped_suppressed(self):
        kept, _ = filter_response_evidence(
            [r"Body preview: t\u0074oken=sentinel"], policy_for_request(True))
        self.assertTrue(all(not l.startswith("Body preview") for l in kept))

    def test_07_token_fragment_suppressed(self):
        kept, _ = filter_response_evidence(
            ["Body preview: ...c123def456 (fragment)"], policy_for_request(True))
        self.assertTrue(all(not l.startswith("Body preview") for l in kept))

    def test_08_reflected_header_suppressed(self):
        kept, _ = filter_response_evidence(
            [f"X-Auth-echo: {SENTINEL_SECRET}"], policy_for_request(True))
        self.assertEqual(kept, [])  # ALL free-text headers dropped, not just known ones

    def test_09_set_cookie_suppressed(self):
        kept, _ = filter_response_evidence(
            ["Set-Cookie: session=abc; HttpOnly"], policy_for_request(True))
        self.assertEqual(kept, [])

    def test_10_encoded_compressed_and_binary_suppressed(self):
        kept, _ = filter_response_evidence(
            ["Body preview: <binary bytes b'\\x1f\\x8b'> (gzip)"], policy_for_request(True))
        self.assertEqual([l for l in kept if l.startswith("Body preview")], [])

    def test_11_exception_safety_fixed_constant_no_message(self):
        exc = ValueError(f"GET failed for url containing {SENTINEL_SECRET}")
        text = suppressed_exception_text(exc)
        self.assertNotIn(SENTINEL_SECRET, text)
        self.assertNotIn("GET failed", text)
        self.assertIn("ValueError", text)
        self.assertTrue(text.startswith("EXECUTION_EXCEPTION_SUPPRESSED"))

    def test_12_logging_safety_no_secret_in_note(self):
        _, _, note = self._suppressed()
        self.assertNotIn(SENTINEL_SECRET, note)
        self.assertIn("SUPPRESSED_EVIDENCE", note)

    def test_13_serialization_safety(self):
        mode, kept, note = self._suppressed()
        blob = repr(kept) + str(note) + repr(list(mode.value))
        self.assertNotIn(SENTINEL_SECRET, blob)
        self.assertNotIn("echoed-session-value", blob)

    def test_14_fingerprint_safety_no_secret_channel(self):
        # fingerprints are computed from spec metadata only; the evidence
        # policy object cannot feed them
        spec = _spec()
        fp = compute_differential_fingerprint(spec, DifferentialRole.BASELINE)
        self.assertEqual(len(fp), 32)
        self.assertNotIn(SENTINEL_SECRET, fp)

    def test_15_structural_lines_retained_in_suppressed_mode(self):
        _, kept, _ = self._suppressed()
        self.assertTrue(any(l.startswith("Content-Length:") for l in kept))
        self.assertTrue(any(l.startswith("Response classification:") for l in kept))
        # URL-bearing line dropped in suppressed mode (URL could carry injected material)
        self.assertFalse(any(l.startswith("GET ") for l in kept))

    def test_16_ai_visible_output_is_metadata_only(self):
        mode = policy_for_request(True)
        kept, note = filter_response_evidence(_adapter_lines(True), mode)
        blob = str(kept) + note + mode.value
        self.assertNotIn(SENTINEL_SECRET, blob)
        self.assertFalse(hasattr(mode, "body"))
        self.assertFalse(hasattr(mode, "credential_value"))


class TestB1FullEvidenceMode(unittest.TestCase):
    def test_unauthenticated_requests_keep_current_behavior(self):
        mode = policy_for_request(False)
        self.assertEqual(mode, EvidenceMode.FULL_EVIDENCE)
        original = _adapter_lines(True)  # hostile body even here
        kept, note = filter_response_evidence(original, mode)
        self.assertEqual(kept, original)  # pass-through: production behavior unchanged
        self.assertEqual(note, "FULL_EVIDENCE: unauthenticated request; "
                               "current production evidence behavior")

    def test_policy_never_downgrades_suppressed_to_full(self):
        self.assertNotEqual(policy_for_request(True), EvidenceMode.FULL_EVIDENCE)


class TestB2SessionBudget(unittest.TestCase):
    """B2 cases 17-27."""

    def _open(self, max_pairs=1):
        budget = SingleSessionPairBudget(max_pairs=max_pairs)
        session = budget.session()
        return budget, session

    def _spec_pair_ids(self):
        s1 = _spec(url="https://example.com/api/one")
        s2 = _spec(url="https://example.com/api/two")
        return s1.differential_pair_id, s2.differential_pair_id

    def test_17_valid_baseline_slot(self):
        budget, session = self._open()
        pid, _ = self._spec_pair_ids()
        budget.register_pair(pid)
        budget.claim_slot(pid, DifferentialRole.BASELINE)
        self.assertFalse(budget.both_slots_used(pid))

    def test_18_valid_variant_slot_completes_pair(self):
        budget, session = self._open()
        pid, _ = self._spec_pair_ids()
        budget.register_pair(pid)
        budget.claim_slot(pid, DifferentialRole.BASELINE)
        budget.claim_slot(pid, DifferentialRole.VARIANT)
        self.assertTrue(budget.both_slots_used(pid))

    def test_19_duplicate_baseline_rejected(self):
        budget, session = self._open()
        pid, _ = self._spec_pair_ids()
        budget.register_pair(pid)
        budget.claim_slot(pid, DifferentialRole.BASELINE)
        with self.assertRaises(DifferentialOrchestrationError):
            budget.claim_slot(pid, DifferentialRole.BASELINE)

    def test_20_duplicate_variant_rejected(self):
        budget, session = self._open()
        pid, _ = self._spec_pair_ids()
        budget.register_pair(pid)
        budget.claim_slot(pid, DifferentialRole.BASELINE)
        budget.claim_slot(pid, DifferentialRole.VARIANT)
        with self.assertRaises(DifferentialOrchestrationError):
            budget.claim_slot(pid, DifferentialRole.VARIANT)

    def test_21_third_request_rejected(self):
        budget, session = self._open()
        pid, _ = self._spec_pair_ids()
        budget.register_pair(pid)
        budget.claim_slot(pid, DifferentialRole.BASELINE)
        budget.claim_slot(pid, DifferentialRole.VARIANT)
        # there is no third role: any other claim attempt is an error
        with self.assertRaises(DifferentialOrchestrationError):
            budget.claim_slot(pid, "baseline")  # str, not enum — no third slot exists

    def test_22_retry_requires_new_claim_and_fails(self):
        budget, session = self._open()
        pid, _ = self._spec_pair_ids()
        budget.register_pair(pid)
        budget.claim_slot(pid, DifferentialRole.BASELINE)
        with self.assertRaises(DifferentialOrchestrationError):
            budget.claim_slot(pid, DifferentialRole.BASELINE)  # retry == duplicate

    def test_23_replacement_of_released_pair_rejected(self):
        budget, session = self._open()
        pid, _ = self._spec_pair_ids()
        budget.register_pair(pid)
        budget.release_pair(pid)
        with self.assertRaises(DifferentialOrchestrationError):
            budget.register_pair(pid)
        self.assertIn(pid, budget.closed_pair_ids())

    def test_24_cross_pair_borrowing_impossible(self):
        budget, session = self._open(max_pairs=2)
        pid1, pid2 = self._spec_pair_ids()
        budget.register_pair(pid1)
        budget.register_pair(pid2)
        # claiming variant of an unregistered pair id fails; claiming a slot
        # for pair2 does not consume pair1's slots
        budget.claim_slot(pid2, DifferentialRole.BASELINE)
        self.assertFalse(budget.both_slots_used(pid1))
        self.assertFalse(budget.both_slots_used(pid2))

    def test_25_cross_test_borrowing_impossible(self):
        # slot claims are keyed by pair id, which is deterministic over the
        # parent test case — a different test case yields a different pair id
        s1 = _spec()
        s2 = AuthorizationDifferentialSpec(
            parent_test_case_id="testcase-other",
            dimensions=_dimensions(), baseline=s1.baseline, variant=s1.variant)
        self.assertNotEqual(s1.differential_pair_id, s2.differential_pair_id)

    def test_26_cross_program_borrowing_impossible(self):
        s1 = _spec(program="program-1")
        s2 = _spec(program="program-2")
        self.assertNotEqual(s1.differential_pair_id, s2.differential_pair_id)
        budget, session = self._open()
        budget.register_pair(s1.differential_pair_id)
        with self.assertRaises(DifferentialOrchestrationError):
            budget.claim_slot(s2.differential_pair_id, DifferentialRole.BASELINE)

    def test_27_concurrent_race_fails_closed(self):
        budget = SingleSessionPairBudget()
        with budget.session():
            with self.assertRaises(DifferentialOrchestrationError):
                budget.session()  # second concurrent session rejected

    def test_27b_unguarded_mutation_rejected(self):
        budget = SingleSessionPairBudget()
        pid, _ = self._spec_pair_ids()
        with self.assertRaises(DifferentialOrchestrationError):
            budget.register_pair(pid)  # no open session

    def test_27b2_consumed_pair_cannot_be_reused(self):
        budget = SingleSessionPairBudget()
        pid, _ = self._spec_pair_ids()
        with budget.session() as b:
            b.register_pair(pid)
            b.claim_slot(pid, DifferentialRole.BASELINE)
            b.claim_slot(pid, DifferentialRole.VARIANT)
        with budget.session() as b:
            with self.assertRaises(DifferentialOrchestrationError):
                b.claim_slot(pid, DifferentialRole.BASELINE)  # not registered anymore? it is.
        # slots stay consumed; re-claim impossible


class TestB3DifferentialFingerprint(unittest.TestCase):
    """B3 cases 28-34."""

    def test_28_distinguishes_baseline_from_variant(self):
        spec = _spec()
        fp_b = compute_differential_fingerprint(spec, DifferentialRole.BASELINE)
        fp_v = compute_differential_fingerprint(spec, DifferentialRole.VARIANT)
        self.assertNotEqual(fp_b, fp_v)

    def test_29_same_side_is_stable(self):
        spec = _spec()
        self.assertEqual(
            compute_differential_fingerprint(spec, DifferentialRole.BASELINE),
            compute_differential_fingerprint(spec, DifferentialRole.BASELINE))

    def test_30_distinguishes_cross_principals(self):
        s1 = _spec(cross_principal=True, baseline_principal=PRINCIPAL_A,
                   variant_principal=PRINCIPAL_B)
        s2 = _spec(cross_principal=True, baseline_principal=PRINCIPAL_B,
                   variant_principal=PRINCIPAL_A)
        self.assertNotEqual(
            compute_differential_fingerprint(s1, DifferentialRole.BASELINE),
            compute_differential_fingerprint(s2, DifferentialRole.BASELINE))

    def test_31_distinguishes_cross_resources(self):
        s1 = _spec(url="https://example.com/api/items")
        s2 = _spec(url="https://example.com/api/items-b")
        self.assertNotEqual(
            compute_differential_fingerprint(s1, DifferentialRole.BASELINE),
            compute_differential_fingerprint(s2, DifferentialRole.BASELINE))

    def test_32_distinguishes_cross_programs(self):
        s1 = _spec(program="program-1")
        s2 = _spec(program="program-2")
        self.assertNotEqual(
            compute_differential_fingerprint(s1, DifferentialRole.BASELINE),
            compute_differential_fingerprint(s2, DifferentialRole.BASELINE))

    def test_33_excludes_credential_material(self):
        # credential_ref rotation does NOT change the fingerprint (credential
        # material can never leak into it)
        s1 = _spec()
        s_no_cred = AuthorizationDifferentialSpec(
            parent_test_case_id=TC, dimensions=_dimensions(),
            baseline=DifferentialSide(role=DifferentialRole.BASELINE,
                                      auth_state=AuthenticationState.AUTHENTICATED,
                                      principal_ref=PRINCIPAL_A, credential_ref=None),
            variant=s1.variant)
        self.assertEqual(
            compute_differential_fingerprint(s1, DifferentialRole.BASELINE),
            compute_differential_fingerprint(s_no_cred, DifferentialRole.BASELINE))
        fp = compute_differential_fingerprint(s1, DifferentialRole.BASELINE)
        self.assertNotIn(CRED_A, fp)
        self.assertNotIn(SENTINEL_SECRET, fp)

    def test_34_versioned_and_namespaced(self):
        self.assertEqual(DIFFERENTIAL_FINGERPRINT_VERSION, "dfp-v1")
        spec = _spec()
        fp = compute_differential_fingerprint(spec, DifferentialRole.BASELINE)
        # historical production fingerprint is UNTOUCHED: compute the legacy
        # value directly and verify it differs (no silent semantics change)
        import hashlib
        m = hashlib.md5()
        m.update(PROGRAM.encode()); m.update(TC.encode())
        m.update(b"param-1"); m.update(b"sqli_error_based")
        m.update(b"http_get_evidence_check")
        legacy = m.hexdigest()[:32]
        self.assertNotEqual(fp, legacy)


class TestB4Attachment(unittest.TestCase):
    """B4 cases 35-45 (incl. REAL SecurityTestCaseValidator parity)."""

    def _real_valid_params(self):
        return {
            "check_type": "http_get_evidence",
            "target_url": URL,
            "parameter_binding": {
                "discovered_parameter_id": "param-1",
                "parameter_name": "id",
                "location": "query",
                "source_url": URL,
                "test_value": "bbh_test_marker_abc123",
            },
            "expected_patterns": ["bbh_test_marker_abc123"],
            "expected_evidence": ["indicator_detected", "indicator_family:mysql",
                                  "matched_category:syntax_error"],
            "test_profile": "sqli_error_based",
        }

    def _validate_real(self, params):
        from agent.security_test_case import (
            SecurityTestCase, SecurityTestCaseValidator,
        )
        from agent.controlled_execution import ControlledOperationCategory
        from agent.research_planning import EvidenceReference, EvidenceType
        from agent.vulnerability_hypothesis import (
            VulnerabilityCategory, VulnerabilityHypothesis,
        )
        hyp = VulnerabilityHypothesis(hypothesis_id="hyp-1", program_id=PROGRAM,
                                      category=VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR,
                                      title="t", description="d")
        refs = [EvidenceReference(evidence_type=EvidenceType.SOURCE_FACT,
                                  source_field="url", source_value=URL,
                                  program_id=PROGRAM, analyst_type="test")]
        tc = SecurityTestCase(
            test_case_id="tc-parity", program_id=PROGRAM, hypothesis_id="hyp-1",
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_parameters=params, authorized_scope_summary=URL,
            evidence_references=refs)
        return SecurityTestCaseValidator().validate(tc, hyp)

    def test_35_valid_attachment_roundtrip(self):
        spec = _spec()
        attached = attach_to_test_parameters(self._real_valid_params(), spec,
                                             DifferentialRole.BASELINE)
        extracted = extract_attachment(attached)
        ok, reason = validate_attachment(extracted, expected_spec=spec)
        self.assertTrue(ok, reason)

    def test_36_invalid_attachment_shape_rejected(self):
        ok, _ = validate_attachment({"role": "baseline"})  # missing pair id
        self.assertFalse(ok)
        ok, _ = validate_attachment("not-a-dict")
        self.assertFalse(ok)

    def test_37_arbitrary_url_injection_rejected(self):
        ok, reason = validate_attachment(
            {"differential_pair_id": "a" * 32, "role": "baseline",
             "target_url": "https://evil.example/"})
        self.assertFalse(ok)
        self.assertIn("unknown attachment key", reason)

    def test_38_arbitrary_resource_injection_rejected(self):
        ok, _ = validate_attachment(
            {"differential_pair_id": "a" * 32, "role": "baseline",
             "resource": "https://evil.example/"})
        self.assertFalse(ok)

    def test_39_arbitrary_principal_injection_rejected(self):
        ok, _ = validate_attachment(
            {"differential_pair_id": "a" * 32, "role": "baseline",
             "principal_ref": "principal-injected"})
        self.assertFalse(ok)

    def test_40_credential_value_injection_rejected(self):
        ok, reason = validate_attachment(
            {"differential_pair_id": "a" * 32, "role": "baseline",
             "credential_value": SENTINEL_SECRET})
        self.assertFalse(ok)
        ok, reason2 = validate_attachment(
            {"differential_pair_id": "a" * 32, "role": "baseline",
             "credentials": {"token": SENTINEL_SECRET}})
        self.assertFalse(ok)

    def test_40b_credential_shaped_pair_id_rejected(self):
        ok, reason = validate_attachment(
            {"differential_pair_id": "Bearer sentinel-abc", "role": "baseline"})
        self.assertFalse(ok)
        # fail-closed either via format check or via secret-shape check —
        # in both cases the value never passes validation
        self.assertTrue(reason in ("SECRET_MATERIAL_REJECTED",)
                        or "must be a 32-char hex reference" in reason)

    def test_41_authorization_expectation_injection_rejected(self):
        ok, _ = validate_attachment(
            {"differential_pair_id": "a" * 32, "role": "baseline",
             "expected_outcome": "allow"})
        self.assertFalse(ok)

    def test_42_execution_authorization_injection_rejected(self):
        ok, _ = validate_attachment(
            {"differential_pair_id": "a" * 32, "role": "baseline",
             "provenance_token": {"classification": "execution_authorized"}})
        self.assertFalse(ok)
        ok, _ = validate_attachment(
            {"differential_pair_id": "a" * 32, "role": "baseline",
             "execution_authorized": True})
        self.assertFalse(ok)

    def test_43_cross_program_attachment_reuse_detected(self):
        s1 = _spec(program="program-1")
        s2 = _spec(program="program-2")
        attachment = build_attachment(s1, DifferentialRole.BASELINE)
        ok, reason = validate_attachment(attachment[ATTACHMENT_NAMESPACE],
                                         expected_spec=s2)
        self.assertFalse(ok)
        self.assertIn("does not match", reason)

    def test_44_cross_test_attachment_reuse_detected(self):
        s1 = _spec()
        s2 = AuthorizationDifferentialSpec(
            parent_test_case_id="testcase-other", dimensions=_dimensions(),
            baseline=s1.baseline, variant=s1.variant)
        attachment = build_attachment(s1, DifferentialRole.BASELINE)
        ok, _ = validate_attachment(attachment[ATTACHMENT_NAMESPACE],
                                    expected_spec=s2)
        self.assertFalse(ok)

    def test_45_real_validator_parity_and_no_162_contamination(self):
        """REAL SecurityTestCaseValidator: namespace must not change outcomes;
        credential keys remain rejected; attachment is reference-only (no
        alternate evidence path)."""
        base = self._real_valid_params()
        self.assertEqual(self._validate_real(base).value, "valid")

        spec = _spec()
        attached = attach_to_test_parameters(base, spec, DifferentialRole.BASELINE)
        self.assertEqual(self._validate_real(attached).value, "valid")  # parity

        injected = dict(base)
        injected["credentials"] = {"token": SENTINEL_SECRET}
        # AUDIT-DERIVED behavior (source-verified): with parameter_binding
        # present, the legacy validator's forbidden-key branch (which applies
        # only to the no-binding path) does not run, so the extra key is
        # INERT — the adapter never reads 'credentials' and the readiness
        # layer's own attachment validator rejects it. Documented as a
        # production coverage gap in Phase 18.4 limitations; NOT silently
        # "fixed" here (validator semantics must not change without a
        # dedicated phase).
        self.assertEqual(self._validate_real(injected).value, "valid")
        ok, _ = validate_attachment(
            {"differential_pair_id": "a" * 32, "role": "baseline",
             "credentials": {"token": SENTINEL_SECRET}})
        self.assertFalse(ok)  # the readiness boundary DOES reject it

        # no overwrite
        with self.assertRaises(DifferentialOrchestrationError):
            attach_to_test_parameters(attached, spec, DifferentialRole.VARIANT)

        # 16.2 correlation channel untouched: test_case_id remains the only
        # EvidenceResult key; the attachment accessor creates no search path
        self.assertEqual(set(ATTACHMENT_ALLOWED_KEYS),
                         {"differential_pair_id", "role"})

    def test_45b_attachment_only_references_validated_spec(self):
        """build_attachment derives ONLY from a validated spec object — an
        attacker cannot forge a pair id that both passes hex validation AND
        matches a spec they don't hold (validate_attachment(expected_spec=...)
        enforces equality with the deterministic pair id)."""
        spec = _spec()
        forged = {"differential_pair_id": "f" * 32, "role": "baseline"}
        ok, _ = validate_attachment(forged, expected_spec=spec)
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
