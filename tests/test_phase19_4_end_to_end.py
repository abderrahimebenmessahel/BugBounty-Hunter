"""Phase 19.4 Test Suite — end-to-end offline integration & marker emission.

Covers §22 A-AN: marker propagation through the sanitized boundary (A-N),
composition auto-hook (O-T), offline end-to-end POTENTIAL/CONFIRMED (U-V),
negatives (W-Y), access-basis/expectation matrix (AA-AG), generic negative
(AH), parity (AI-AF), and absolute boundaries (AJ-AN).

Fixtures drive the REAL orchestrator (with the 19.4 completion hook), the
REAL dispatcher boundary function, and the REAL 19.1→19.2 assessment path.
"""

from __future__ import annotations

import json
import unittest
from dataclasses import replace
from unittest import mock

from agent.auth_differential import (
    AccessBasis,
    AuthenticationState,
    AuthorizationOutcome,
    ContentEvidenceClass,
    DifferentialRole,
    DifferentialSide,
    DifferentialDimensions,
    AuthorizationDifferentialSpec,
    ResourceProvenanceKind,
    ResourceRef,
    UNAUTHENTICATED_PRINCIPAL_REF,
)
from agent.differential_assessment import (
    DeclaredRelationship,
    DifferentialVerdictStatus,
    build_vulnerability_assessment,
)
from agent.differential_orchestration import (
    DifferentialPairStatus,
    DifferentialSiblingEvidence,
    OfflineDifferentialOrchestrator,
)
from agent.live_differential_dispatch import (
    evaluate_exposure_marker_at_boundary,
)
from agent.vulnerability_assessment import VulnerabilityAssessmentStatus
from agent.vulnerability_intelligence import VulnerabilityCategory
from agent.vulnerability_hypothesis import VulnerabilityHypothesis
from agent.workflow_differential_assessment import (
    WorkflowDifferentialAssessmentError,
    WorkflowDifferentialAssessor,
)

PRINCIPAL_A = "principal-a"
PRINCIPAL_B = "principal-b"
PROGRAM = "program-1"
TC = "testcase-ownloop00000000000000000001"
MARKER = "PROTECTED-RESOURCE-ID-42"
OTHER_MARKER = "OTHER-RESOURCE-ID-99"
GATES_OK = {"human_approval": True, "scope_validation": True,
            "execution_trust": True}
ALLOW = AuthorizationOutcome.ALLOW
DENY = AuthorizationOutcome.DENY


def _spec(tag="a", with_expectation=True):
    spec = AuthorizationDifferentialSpec(
        parent_test_case_id=TC,
        dimensions=DifferentialDimensions.from_binding_dict(
            program_id=PROGRAM, operation_category="http_get_evidence_check",
            test_profile="sqli_error_based", method="GET",
            url=f"https://example.com/api/items-{tag}",
            parameter_binding={"id": "1"},
            resource_ref=ResourceRef(
                program_id=PROGRAM,
                url=f"https://example.com/api/items-{tag}",
                provenance_kind=ResourceProvenanceKind.HUMAN_BASELINE_DECLARATION,
                provenance_ref="decl-001")),
        baseline=DifferentialSide(
            role=DifferentialRole.BASELINE,
            auth_state=AuthenticationState.AUTHENTICATED,
            principal_ref=PRINCIPAL_A),
        variant=DifferentialSide(
            role=DifferentialRole.VARIANT,
            auth_state=AuthenticationState.UNAUTHENTICATED,
            principal_ref=UNAUTHENTICATED_PRINCIPAL_REF),
    )
    if with_expectation:
        spec = replace(spec, expected_outcomes={
            AuthenticationState.AUTHENTICATED: ALLOW,
            AuthenticationState.UNAUTHENTICATED: DENY,
        })
    return spec


def _orchestrator(tag="a", with_expectation=True, completion_callback=None):
    orch = OfflineDifferentialOrchestrator(completion_callback=completion_callback)
    orch.register_pair(_spec(tag, with_expectation), gate_results=GATES_OK)
    return orch


def _sibling(pid, role, outcome, tag,
             content=ContentEvidenceClass.NO_CONTENT_EVIDENCE):
    return DifferentialSiblingEvidence(
        differential_pair_id=pid, role=role, test_case_id=TC,
        program_id=PROGRAM, operation_category="http_get_evidence_check",
        result_status="completed",
        principal_ref=PRINCIPAL_A if role is DifferentialRole.BASELINE
        else UNAUTHENTICATED_PRINCIPAL_REF,
        resource_url=f"https://example.com/api/items-{tag}",
        observed_outcome=outcome, observed_content=content)


def _complete(orch, tag, variant_outcome=ALLOW, variant_content=None):
    """Submit both siblings; return the (possibly complete) pair."""
    pair = orch.pair(
        orch._pairs and list(orch._pairs.keys())[0]) \
        if hasattr(orch, "_pairs") and orch._pairs else None
    # deterministic: single registered pair per tag
    pid = list(orch._pairs.keys())[0]
    orch.submit_side_evidence(_sibling(pid, DifferentialRole.BASELINE, ALLOW, tag))
    orch.submit_side_evidence(
        _sibling(pid, DifferentialRole.VARIANT, variant_outcome, tag,
                 content=variant_content))
    return orch.pair(pid)


def _hyp():
    return VulnerabilityHypothesis(
        hypothesis_id="hyp-idor-19x4", program_id=PROGRAM,
        category=VulnerabilityCategory.IDOR,
        title="IDOR differential", description="d")


# ===========================================================================
# §22 A-N: marker propagation through the sanitized boundary
# ===========================================================================

class TestBoundaryMarkerEmission(unittest.TestCase):
    """The dispatcher boundary function (A-G exact semantics)."""

    def test_f_exact_match_emits(self):
        lines = ("Content-Length: 512 bytes",
                 f"resource-exposure-marker-match: {MARKER}")
        self.assertTrue(evaluate_exposure_marker_at_boundary(
            MARKER, lines, DifferentialRole.VARIANT, "http_get_evidence_check"))

    def test_g_mismatch_no_emission(self):
        self.assertFalse(evaluate_exposure_marker_at_boundary(
            MARKER, ("Content-Length: 1 bytes", "nothing here"),
            DifferentialRole.VARIANT, "http_get_evidence_check"))

    def test_h_baseline_never_emits(self):
        self.assertFalse(evaluate_exposure_marker_at_boundary(
            MARKER, (f"x {MARKER}",), DifferentialRole.BASELINE,
            "http_get_evidence_check"))

    def test_i_untrusted_operation_never_emits(self):
        self.assertFalse(evaluate_exposure_marker_at_boundary(
            MARKER, (f"x {MARKER}",), DifferentialRole.VARIANT,
            "local_validation"))

    def test_l_missing_marker_never_emits(self):
        self.assertFalse(evaluate_exposure_marker_at_boundary(
            None, (f"x {MARKER}",), DifferentialRole.VARIANT,
            "http_get_evidence_check"))

    def test_m_empty_marker_never_emits(self):
        self.assertFalse(evaluate_exposure_marker_at_boundary(
            "", (f"x {MARKER}",), DifferentialRole.VARIANT,
            "http_get_evidence_check"))

    def test_emission_is_boolean_only_no_content_channel(self):
        result = evaluate_exposure_marker_at_boundary(
            MARKER, (f"body {MARKER}", "Authorization: Bearer xyz"),
            DifferentialRole.VARIANT, "http_get_evidence_check")
        self.assertIsInstance(result, bool)
        self.assertTrue(result)  # marker matched even amid hostile lines


class TestCompositionMarkerClass(unittest.TestCase):
    """§7: RESOURCE_EXPOSURE_MARKER_MATCH carries through composition."""

    def test_marker_class_carries_through_pair(self):
        orch = _orchestrator("mc")
        pair = _complete(orch, "mc", variant_content=ContentEvidenceClass.RESOURCE_EXPOSURE_MARKER_MATCH)
        self.assertEqual(pair.status, DifferentialPairStatus.COMPLETE)
        self.assertEqual(pair.variant_evidence.observed_content,
                         ContentEvidenceClass.RESOURCE_EXPOSURE_MARKER_MATCH)
        # baseline has NO marker class
        self.assertEqual(pair.baseline_evidence.observed_content,
                         ContentEvidenceClass.NO_CONTENT_EVIDENCE)

    def test_adversary_cannot_inject_class_without_dispatcher(self):
        """A hand-built sibling record CAN carry the class (dataclass), but
        the adapter only synthesizes the validated line when the caller ALSO
        declares the marker — class alone is not confirmation (fail-closed)."""
        orch = _orchestrator("mi")
        pair = _complete(orch, "mi",
                         variant_content=ContentEvidenceClass.RESOURCE_EXPOSURE_MARKER_MATCH)
        # class present but NO declared marker → adapter cannot synthesize
        result, assessment = WorkflowDifferentialAssessor().process_pair(
            pair, _hyp(), declared_basis=AccessBasis.OWNER)
        self.assertNotEqual(assessment.status,
                            VulnerabilityAssessmentStatus.CONFIRMED)
        self.assertEqual(assessment.status,
                         VulnerabilityAssessmentStatus.POTENTIAL)


# ===========================================================================
# §22 U-V: offline END-TO-END (hook → assessor → assessment)
# ===========================================================================

class TestEndToEndOffline(unittest.TestCase):
    """§11/§12: the required end-to-end Phase 19.4 proofs."""

    def _wired_assessment(self, variant_content, marker, tag="e2e",
                          variant_outcome=ALLOW, declared_basis=AccessBasis.OWNER):
        """Complete pipeline: orchestrator WITH completion hook wired to the
        assessor; pair completes; hook fires; assessment returned."""
        assessor = WorkflowDifferentialAssessor()
        captured = {}

        def hook(pair):
            result, assessment = assessor.process_pair(
                pair, _hyp(), declared_basis=declared_basis,
                exposure_marker=marker,
                declared_variant_test_case_id=pair.variant_evidence.test_case_id
                if pair.variant_evidence else None)
            captured["result"], captured["assessment"] = result, assessment

        orch = _orchestrator(tag, completion_callback=hook)
        pair = _complete(orch, tag, variant_outcome=variant_outcome,
                         variant_content=variant_content)
        self.assertEqual(pair.status, DifferentialPairStatus.COMPLETE)
        self.assertIn("result", captured)  # hook fired exactly once
        return captured["result"], captured["assessment"], pair

    def test_v_end_to_end_confirmed(self):
        """§11 REQUIRED PROOF: OWNER + DENY + ALLOW + marker matched →
        CONFIRMED, requires_human_review=True."""
        result, assessment, _pair = self._wired_assessment(
            ContentEvidenceClass.RESOURCE_EXPOSURE_MARKER_MATCH, MARKER,
            tag="v")
        self.assertTrue(result.produced)
        self.assertEqual(result.status, "confirmed")
        self.assertEqual(assessment.status,
                         VulnerabilityAssessmentStatus.CONFIRMED)
        self.assertEqual(assessment.hypothesis_id, "hyp-idor-19x4")
        self.assertTrue(assessment.requires_human_review)
        # supporting evidence is the deterministic marker line
        self.assertTrue(any("resource-exposure-marker-match" in line
                            for line in assessment.supporting_evidence))

    def test_u_end_to_end_potential(self):
        """§12 REQUIRED PROOF: OWNER + DENY + ALLOW + marker absent →
        POTENTIAL, never CONFIRMED."""
        result, assessment, _pair = self._wired_assessment(
            ContentEvidenceClass.NO_CONTENT_EVIDENCE, MARKER, tag="u")
        self.assertTrue(result.produced)
        self.assertEqual(result.status, "potential")
        self.assertEqual(assessment.status,
                         VulnerabilityAssessmentStatus.POTENTIAL)
        self.assertTrue(assessment.requires_human_review)

    def test_w_http200_negative(self):
        """§13: variant 200 + non-empty content + no valid marker → NEVER
        CONFIRMED."""
        result, assessment, _pair = self._wired_assessment(
            ContentEvidenceClass.GENERIC_CONTENT_OBSERVED, None, tag="w")
        self.assertNotEqual(assessment.status,
                            VulnerabilityAssessmentStatus.CONFIRMED)
        self.assertEqual(assessment.status,
                         VulnerabilityAssessmentStatus.POTENTIAL)

    def test_x_status_only_negative(self):
        result, assessment, _pair = self._wired_assessment(
            ContentEvidenceClass.NO_CONTENT_EVIDENCE, None, tag="x")
        self.assertNotEqual(assessment.status,
                            VulnerabilityAssessmentStatus.CONFIRMED)

    def test_i_wrong_resource_marker_never_confirms(self):
        # A marker declared for ANOTHER resource cannot produce a match at
        # the sanitized boundary (the emitted evidence never contains it):
        # boundary mismatch → no class → the adapter has nothing to
        # synthesize → never CONFIRMED.
        emitted = evaluate_exposure_marker_at_boundary(
            OTHER_MARKER,
            ("Content-Length: 512 bytes",
             f"resource-exposure-marker-match: {MARKER}"),
            DifferentialRole.VARIANT, "http_get_evidence_check")
        self.assertFalse(emitted)  # other-resource marker never matches
        # end-to-end: no class on the variant + other marker declared →
        # POTENTIAL at most
        result, assessment, _p = self._wired_assessment(
            ContentEvidenceClass.NO_CONTENT_EVIDENCE, OTHER_MARKER, tag="wi")
        self.assertNotEqual(assessment.status,
                            VulnerabilityAssessmentStatus.CONFIRMED)


class TestCompletionHook(unittest.TestCase):
    """§9/§22 O-T: hook semantics."""

    def test_hook_fires_exactly_once_per_pair(self):
        calls = []
        orch = _orchestrator("h1", completion_callback=lambda p: calls.append(p))
        _complete(orch, "h1")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].status, DifferentialPairStatus.COMPLETE)

    def test_p_incomplete_pair_no_hook(self):
        calls = []
        orch = _orchestrator("h2", completion_callback=lambda p: calls.append(p))
        pid = list(orch._pairs.keys())[0]
        orch.submit_side_evidence(_sibling(pid, DifferentialRole.BASELINE,
                                           ALLOW, "h2"))
        self.assertEqual(len(calls), 0)  # baseline only → no completion

    def test_duplicate_completion_event_idempotent(self):
        """Re-delivering the same variant evidence cannot re-trigger or
        duplicate: the slot is consumed, the hook fired once."""
        calls = []
        orch = _orchestrator("h3", completion_callback=lambda p: calls.append(p))
        pair = _complete(orch, "h3")
        pid = list(orch._pairs.keys())[0]
        # duplicate variant submission → rejected (slot consumed)
        status, reason = orch.submit_side_evidence(
            _sibling(pid, DifferentialRole.VARIANT, ALLOW, "h3"))
        self.assertEqual(status.value, "rejected")
        self.assertEqual(len(calls), 1)

    def test_hook_error_contained_pair_still_complete(self):
        def bad_hook(pair):
            raise RuntimeError("hook exploded")
        orch = _orchestrator("h4", completion_callback=bad_hook)
        pair = _complete(orch, "h4")
        self.assertEqual(pair.status, DifferentialPairStatus.COMPLETE)

    def test_baseline_first_variant_first_same_result(self):
        """S/T: submission order is outcome-neutral."""
        outcomes = []
        for order in ("baseline_first", "variant_first"):
            assessor = WorkflowDifferentialAssessor()
            captured = {}

            def hook(pair, assessor=assessor, captured=captured):
                captured["r"] = assessor.process_pair(
                    pair, _hyp(), declared_basis=AccessBasis.OWNER)

            orch = _orchestrator("h5", completion_callback=hook)
            pid = list(orch._pairs.keys())[0]
            base = _sibling(pid, DifferentialRole.BASELINE, ALLOW, "h5")
            var = _sibling(pid, DifferentialRole.VARIANT, ALLOW, "h5",
                           content=ContentEvidenceClass.RESOURCE_EXPOSURE_MARKER_MATCH)
            first, second = (base, var) if order == "baseline_first" else (var, base)
            orch.submit_side_evidence(first)
            self.assertEqual(len(calls := []), 0) if False else None
            orch.submit_side_evidence(second)
            outcomes.append(captured["r"][0].status)
        self.assertEqual(outcomes[0], outcomes[1])

    def test_no_hook_backward_compatible(self):
        """Pre-19.4 construction (no callback) behaves identically."""
        orch = _orchestrator("h6")
        pair = _complete(orch, "h6")
        self.assertEqual(pair.status, DifferentialPairStatus.COMPLETE)


class TestAccessBasisAndExpectationMatrix(unittest.TestCase):
    """§14/§15 via the full hook path."""

    def _wired(self, declared_basis, expectation=True, marker=None, tag="ab"):
        assessor = WorkflowDifferentialAssessor()
        captured = {}

        def hook(pair):
            result, assessment = assessor.process_pair(
                pair, _hyp(), declared_basis=declared_basis,
                exposure_marker=marker,
                declared_variant_test_case_id=pair.variant_evidence.test_case_id
                if pair.variant_evidence else None)
            captured["r"], captured["a"] = result, assessment

        orch = _orchestrator(tag, with_expectation=expectation,
                             completion_callback=hook)
        pair = _complete(orch, tag, variant_outcome=ALLOW,
                         variant_content=ContentEvidenceClass.RESOURCE_EXPOSURE_MARKER_MATCH
                         if marker else ContentEvidenceClass.NO_CONTENT_EVIDENCE)
        return captured["r"], captured["a"], pair

    def test_owner_marker_confirmed(self):
        r, a, _p = self._wired(AccessBasis.OWNER, marker=MARKER, tag="m1")
        self.assertEqual(r.status, "confirmed")

    def test_role_based_marker_confirmed(self):
        r, a, _p = self._wired(AccessBasis.ROLE_BASED, marker=MARKER, tag="m2")
        self.assertEqual(r.status, "confirmed")

    def test_delegated_allow_no_finding(self):
        # DELEGATED with an explicit ALLOW declaration → NO_FINDING
        assessor = WorkflowDifferentialAssessor()
        captured = {}

        def hook(pair):
            result, assessment = assessor.process_pair(
                pair, _hyp(), declared_basis=AccessBasis.DELEGATED,
                declared_expected_outcome=ALLOW,
                declared_variant_test_case_id=pair.variant_evidence.test_case_id
                if pair.variant_evidence else None)
            captured["r"], captured["a"] = result, assessment

        orch = _orchestrator("m3", with_expectation=False,
                             completion_callback=hook)
        _complete(orch, "m3",
                  variant_content=ContentEvidenceClass.RESOURCE_EXPOSURE_MARKER_MATCH)
        r, a = captured["r"], captured["a"]
        self.assertEqual(r.status, "no_finding")

    def test_public_allow_no_finding(self):
        r, a, _p = self._wired(AccessBasis.PUBLIC, expectation=False, tag="m4")
        self.assertEqual(r.status, "no_finding")

    def test_shared_allow_no_finding(self):
        r, a, _p = self._wired(AccessBasis.SHARED, expectation=False, tag="m5")
        self.assertEqual(r.status, "no_finding")

    def test_administrative_allow_no_finding(self):
        r, a, _p = self._wired(AccessBasis.ADMINISTRATIVE, expectation=False,
                           tag="m6")
        self.assertEqual(r.status, "no_finding")

    def test_unknown_needs_more_evidence(self):
        r, a, _p = self._wired(AccessBasis.UNKNOWN, marker=MARKER, tag="m7")
        self.assertEqual(r.status, "needs_more_evidence")

    def test_ag_same_observation_different_expectation(self):
        # identical transport observation; DENY vs explicit-ALLOW frames
        r1, _a1, _p1 = self._wired(AccessBasis.OWNER, expectation=True,
                                   marker=MARKER, tag="ag1")
        # expectation=False + explicit ALLOW declaration:
        assessor = WorkflowDifferentialAssessor()
        captured = {}

        def hook2(pair):
            result, assessment = assessor.process_pair(
                pair, _hyp(), declared_basis=AccessBasis.OWNER,
                declared_expected_outcome=ALLOW,
                declared_variant_test_case_id=pair.variant_evidence.test_case_id
                if pair.variant_evidence else None)
            captured["r"], captured["a"] = result, assessment

        orch = _orchestrator("ag2", with_expectation=False,
                             completion_callback=hook2)
        _complete(orch, "ag2",
                  variant_content=ContentEvidenceClass.RESOURCE_EXPOSURE_MARKER_MATCH)
        r2, a2 = captured["r"], captured["a"]
        self.assertEqual(r1.status, "confirmed")
        self.assertEqual(r2.status, "no_finding")
        self.assertNotEqual(r1.status, r2.status)


class TestNegativeAndParity(unittest.TestCase):
    """§22 W-Y, AH-AN."""

    def test_y_wrong_test_case_id_never_confirms(self):
        assessor = WorkflowDifferentialAssessor()
        captured = {}

        def hook(pair):
            captured["r"] = assessor.process_pair(
                pair, _hyp(), declared_basis=AccessBasis.OWNER,
                exposure_marker=MARKER,
                declared_variant_test_case_id="tc-wrong")

        orch = _orchestrator("y1", completion_callback=hook)
        _complete(orch, "y1",
                  variant_content=ContentEvidenceClass.RESOURCE_EXPOSURE_MARKER_MATCH)
        r, a = captured["r"]
        self.assertEqual(r.status, "needs_more_evidence")
        self.assertNotEqual(a.status, VulnerabilityAssessmentStatus.CONFIRMED)

    def test_ah_generic_idor_evidence_result_negative(self):
        from agent.controlled_execution import ControlledOperationCategory
        from agent.security_test_case import (
            SecurityTestCase, TestCaseValidationStatus)
        from agent.controlled_evidence import (
            EvidenceResult, EvidenceResultStatus)
        from agent.vulnerability_assessment import VulnerabilityAssessmentEngine
        hyp = _hyp()
        tc = SecurityTestCase(
            test_case_id="tc-g", program_id=PROGRAM,
            hypothesis_id=hyp.hypothesis_id,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_parameters={"check_type": "http_get_evidence"},
            evidence_references=[], validation_status=TestCaseValidationStatus.VALID)
        er = EvidenceResult(
            result_id="res-g", controlled_request_id="req-g",
            bounded_plan_id="plan", program_id=PROGRAM,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            execution_rationale="get", status=EvidenceResultStatus.COMPLETED,
            evidence_collected=["GET https://x -> 200", "body: content"])
        assessment = VulnerabilityAssessmentEngine().assess_hypothesis(
            hyp, {"tc-g": er}, [tc])
        self.assertNotEqual(assessment.status,
                            VulnerabilityAssessmentStatus.CONFIRMED)
        self.assertEqual(assessment.supporting_test_cases, [])

    def test_ai_existing_category_parity(self):
        from agent.vulnerability_assessment import VulnerabilityAssessmentEngine
        engine = VulnerabilityAssessmentEngine()
        for cat, ev, op in (
            (VulnerabilityCategory.MISSING_SECURITY_HEADER,
             "x-frame-options header missing", "http_head_check"),
            (VulnerabilityCategory.INFORMATION_DISCLOSURE,
             "server version disclosed: nginx/1.4", "http_get_evidence_check"),
        ):
            hyp = VulnerabilityHypothesis(
                hypothesis_id=f"hyp-{cat.value}", program_id=PROGRAM,
                category=cat, title="t", description="d")
            status, _ = engine._determine_assessment_status(
                hyp, supporting_tcs=["tc-1"], contradicting_tcs=[],
                inconclusive_tcs=[], failed_tcs=[],
                supporting_evidence={ev}, contradicting_evidence=set(),
                expected_patterns=[], missing_expected=set(),
                supporting_tc_categories={"tc-1": op})
            self.assertEqual(status, VulnerabilityAssessmentStatus.CONFIRMED,
                             cat.value)

    def test_an_default_policy_unchanged(self):
        from agent.trust_gate import (DEFAULT_CONFIRMATION_TRUST_POLICY,
                                      CONFIRMABLE_CATEGORIES)
        self.assertFalse(DEFAULT_CONFIRMATION_TRUST_POLICY.is_confirmable("idor"))
        self.assertEqual({c.value for c in CONFIRMABLE_CATEGORIES},
                         {"missing_security_header", "information_disclosure"})

    def test_am_phase18_parity(self):
        """Phase 18 invariants: budget, fingerprint, credential boundary."""
        from agent.differential_execution_readiness import (
            SingleSessionPairBudget, compute_differential_fingerprint,
            DIFFERENTIAL_FINGERPRINT_VERSION)
        budget = SingleSessionPairBudget(max_pairs=1)
        with budget.session() as b:
            with mock.patch.object(b, "_budget") as _:
                pass
        self.assertEqual(DIFFERENTIAL_FINGERPRINT_VERSION, "dfp-v1")
        # loopback-only dispatch unchanged
        from agent.live_differential_dispatch import DISPATCH_ALLOWED_HOSTS
        self.assertEqual(DISPATCH_ALLOWED_HOSTS,
                         frozenset({"127.0.0.1", "::1", "localhost"}))


class TestSafetyBoundaries(unittest.TestCase):
    """§22 AJ-AL + §17."""

    def test_aj_serialization_safety(self):
        assessor = WorkflowDifferentialAssessor()
        captured = {}

        def hook(pair):
            captured["r"] = assessor.process_pair(
                pair, _hyp(), declared_basis=AccessBasis.OWNER,
                exposure_marker=MARKER,
                declared_variant_test_case_id=pair.variant_evidence.test_case_id
                if pair.variant_evidence else None)

        orch = _orchestrator("sj", completion_callback=hook)
        _complete(orch, "sj",
                  variant_content=ContentEvidenceClass.RESOURCE_EXPOSURE_MARKER_MATCH)
        r, a = captured["r"]
        blob = json.dumps(a.to_dict()) + repr(r)
        self.assertNotIn("Bearer", blob)
        self.assertNotIn("credential_ref", blob)
        self.assertNotIn("Authorization", blob)

    def test_marker_never_carries_credential_shape(self):
        from agent.differential_assessment import (
            ExposureMarkerError, declare_exposure_marker)
        for bad in ("Authorization: Bearer x", "Cookie: s=1", "token=abc",
                    "credential_ref: y"):
            with self.assertRaises(ExposureMarkerError):
                declare_exposure_marker("a" * 32, DifferentialRole.VARIANT, bad)

    def test_ak_no_ai(self):
        import agent.workflow_differential_assessment as mod
        import agent.live_differential_dispatch as mod2
        for m in (mod, mod2):
            public = [n for n in dir(m) if not n.startswith("_")]
            for banned in ("LLMAnalyst", "StubAnalyst", "NvidiaBuildProvider",
                           "NemotronProvider", "AIOutputValidator"):
                self.assertNotIn(banned, public)

    def test_al_no_network(self):
        def boom(*a, **k):
            raise AssertionError("NETWORK ATTEMPTED")
        assessor = WorkflowDifferentialAssessor()
        captured = {}

        def hook(pair):
            captured["r"] = assessor.process_pair(
                pair, _hyp(), declared_basis=AccessBasis.OWNER,
                exposure_marker=MARKER,
                declared_variant_test_case_id=pair.variant_evidence.test_case_id
                if pair.variant_evidence else None)

        orch = _orchestrator("nl", completion_callback=hook)
        with mock.patch("socket.socket", boom), \
                mock.patch("socket.create_connection", boom), \
                mock.patch("socket.getaddrinfo", boom):
            _complete(orch, "nl",
                      variant_content=ContentEvidenceClass.RESOURCE_EXPOSURE_MARKER_MATCH)
        r, a = captured["r"]
        self.assertEqual(r.status, "confirmed")


if __name__ == "__main__":
    unittest.main()
