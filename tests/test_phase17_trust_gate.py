"""Phase 17: Generalized Confirmation Trust Policy — Isolation & Parity Tests.

Verifies the ConfirmationTrustPolicy extraction (agent/trust_gate.py):

- A. Existing policy parity (default policy == Phase 16 production behavior)
- B. Fake category isolation (injected test policy affects nothing else)
- C. Unregistered category fail-closed
- D. Empty policy fail-closed
- E. Missing operation category fail-closed
- F. Malformed operation category fail-closed
- G. Cross-test borrowing still impossible (Phase 16.2 central scenario)
- H. Trusted supporting test case still CONFIRMS
- I. Mixed trusted/untrusted support
- J. Production policy isolation (constructing test policies never mutates default)

No network requests. No AI calls. No execution.
"""

import pytest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from agent.trust_gate import (
    ConfirmationTrustPolicy,
    DEFAULT_CONFIRMATION_TRUST_POLICY,
    CONFIRMABLE_CATEGORIES,
    TRUSTED_CONFIRMATION_OPERATION_CATEGORIES,
    _TRUSTED_CONFIRMATION_CATEGORY_VALUES,
)
from agent.vulnerability_assessment import (
    VulnerabilityAssessmentEngine,
    VulnerabilityAssessmentStatus,
)
from agent.vulnerability_hypothesis import VulnerabilityCategory
from agent.controlled_execution import ControlledOperationCategory
from agent.controlled_evidence import EvidenceResultStatus
from tests.test_v62_vulnerability_assessment import (
    make_vulnerability_hypothesis, make_security_test_case, make_evidence_result,
)

WEAK = ControlledOperationCategory.PARAMETER_DISCOVERY
TRUSTED = ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK
SUPPORTING_TEXT = [
    "Stack trace disclosed in error response: java.lang.NullPointerException "
    "at com.example.Controller.method(Controller.java:42)",
]
NON_SUPPORTING_TEXT = ["User list rendered successfully with 5 items"]


def assess(hypothesis_category, operation_category, evidence_collected,
           second_operation_category=None, second_evidence=None,
           trust_policy=None, hypothesis_id="hyp-p17"):
    engine = VulnerabilityAssessmentEngine(trust_policy=trust_policy)
    hypothesis = make_vulnerability_hypothesis(
        hypothesis_id=hypothesis_id, category=hypothesis_category)
    tc = make_security_test_case(
        hypothesis_id=hypothesis.hypothesis_id, operation_category=operation_category)
    er = make_evidence_result(
        test_case_id=tc.test_case_id,
        operation_category=operation_category,
        status=EvidenceResultStatus.COMPLETED,
        evidence_collected=evidence_collected)
    tcs, results = [tc], {tc.test_case_id: er}
    if second_operation_category is not None:
        from dataclasses import replace
        tc2 = replace(make_security_test_case(
            hypothesis_id=hypothesis.hypothesis_id,
            operation_category=second_operation_category),
            test_case_id=f"{tc.test_case_id}-b")
        er2 = make_evidence_result(
            test_case_id=tc2.test_case_id,
            operation_category=second_operation_category,
            status=EvidenceResultStatus.COMPLETED,
            evidence_collected=second_evidence or [])
        tcs.append(tc2)
        results[tc2.test_case_id] = er2
    return engine.assess_hypothesis(
        hypothesis=hypothesis,
        test_case_evidence_results=results,
        workflow_security_test_cases=tcs,
    )


def decide(trust_policy, category, supporting_evidence, tc_categories):
    """Direct decision-path call (production _determine_assessment_status).

    ``category`` is a VulnerabilityCategory member; for unregistered-category
    scenarios pass a real enum member that the policy does NOT list (e.g.
    VulnerabilityCategory.SQL_INJECTION) so the exact requested category is
    exercised.
    """
    engine = VulnerabilityAssessmentEngine(trust_policy=trust_policy)
    hypothesis = make_vulnerability_hypothesis(
        hypothesis_id="hyp-p17-decide", category=category)
    return engine._determine_assessment_status(
        hypothesis=hypothesis,
        supporting_tcs=list(tc_categories.keys()) or ["tc-1"],
        contradicting_tcs=[],
        inconclusive_tcs=[],
        failed_tcs=[],
        supporting_evidence=supporting_evidence,
        contradicting_evidence=set(),
        expected_patterns=[],
        missing_expected=set(),
        supporting_tc_categories=tc_categories,
    )


class TestPolicyDefaultsAndParity:
    """A. Existing policy parity — default policy == Phase 16 constants."""

    def test_default_policy_matches_production_constants(self):
        assert DEFAULT_CONFIRMATION_TRUST_POLICY.confirmable_categories == frozenset(
            c.value for c in CONFIRMABLE_CATEGORIES)
        assert DEFAULT_CONFIRMATION_TRUST_POLICY.trusted_confirmation_operations(
            "information_disclosure") == _TRUSTED_CONFIRMATION_CATEGORY_VALUES
        assert DEFAULT_CONFIRMATION_TRUST_POLICY.trusted_confirmation_operations(
            "missing_security_header") == _TRUSTED_CONFIRMATION_CATEGORY_VALUES
        # No extra categories gained trust
        assert DEFAULT_CONFIRMATION_TRUST_POLICY.confirmable_categories == frozenset(
            {"missing_security_header", "information_disclosure"})
        print("A: default policy == Phase 16 production configuration exactly")

    @pytest.mark.parametrize("category,op,evidence,expected", [
        (VulnerabilityCategory.MISSING_SECURITY_HEADER,
         ControlledOperationCategory.HTTP_HEAD_CHECK,
         ["X-Frame-Options header missing from response"],
         VulnerabilityAssessmentStatus.CONFIRMED),
        (VulnerabilityCategory.INFORMATION_DISCLOSURE, TRUSTED, SUPPORTING_TEXT,
         VulnerabilityAssessmentStatus.CONFIRMED),
        (VulnerabilityCategory.INFORMATION_DISCLOSURE, WEAK, SUPPORTING_TEXT,
         VulnerabilityAssessmentStatus.POTENTIAL),
    ])
    def test_parity_end_to_end(self, category, op, evidence, expected):
        a = assess(category, op, evidence, trust_policy=None)  # default policy
        assert a.status == expected
        print(f"A: {category.value}/{op.value} -> {a.status.value}")


class TestFakeCategoryIsolation:
    """B. Fake category in an ISOLATED test policy affects nothing else."""

    def test_fake_category_isolated(self):
        fake_policy = ConfirmationTrustPolicy(
            confirmable_categories=frozenset({
                "missing_security_header", "information_disclosure", "fake_phase17_category"}),
            trusted_operations_by_category={
                "missing_security_header": _TRUSTED_CONFIRMATION_CATEGORY_VALUES,
                "information_disclosure": _TRUSTED_CONFIRMATION_CATEGORY_VALUES,
                "fake_phase17_category": frozenset({"http_head_check"}),
            })
        # Fake category becomes confirmable ONLY within the injected policy
        assert fake_policy.is_confirmable("fake_phase17_category")
        # But production categories keep their exact original semantics under
        # the injected policy: same trusted ops, nothing added or removed
        assert fake_policy.trusted_confirmation_operations(
            "information_disclosure") == _TRUSTED_CONFIRMATION_CATEGORY_VALUES
        a = assess(VulnerabilityCategory.INFORMATION_DISCLOSURE, TRUSTED,
                   SUPPORTING_TEXT, trust_policy=fake_policy)
        assert a.status == VulnerabilityAssessmentStatus.CONFIRMED
        a2 = assess(VulnerabilityCategory.INFORMATION_DISCLOSURE, WEAK,
                    SUPPORTING_TEXT, trust_policy=fake_policy)
        assert a2.status == VulnerabilityAssessmentStatus.POTENTIAL
        print("B: fake category isolated; production categories unchanged under injected policy")

    def test_fake_category_not_in_default_policy(self):
        assert "fake_phase17_category" not in DEFAULT_CONFIRMATION_TRUST_POLICY.confirmable_categories
        assert DEFAULT_CONFIRMATION_TRUST_POLICY.trusted_confirmation_operations(
            "fake_phase17_category") == frozenset()
        print("B: default production policy has no knowledge of the fake category")


class TestUnregisteredCategory:
    """C. Unregistered category: no exception, no trust, no CONFIRMED."""

    def test_unregistered_category_fails_closed_in_policy(self):
        p = DEFAULT_CONFIRMATION_TRUST_POLICY
        assert p.is_confirmable("sql_injection") is False
        assert p.trusted_confirmation_operations("sql_injection") == frozenset()
        assert p.is_trusted_confirmation_operation("sql_injection", "http_head_check") is False
        print("C: unregistered category has zero trust (no exception)")

    def test_unregistered_category_not_confirmed_with_trusted_operation_elsewhere(self):
        # Direct decision path: the policy lists information_disclosure as
        # confirmable WITH trusted operations, but SQL_INJECTION (a real enum
        # member the default policy does not confirmable-list) has NO entry —
        # a trusted operation belonging to another category must not leak into it.
        leak_policy = ConfirmationTrustPolicy(
            confirmable_categories=frozenset({
                "information_disclosure", "potential_sqli_indicator"}),
            trusted_operations_by_category={
                "information_disclosure": _TRUSTED_CONFIRMATION_CATEGORY_VALUES,
                # deliberately NO entry for potential_sqli_indicator
            })
        status, _ = decide(
            leak_policy, VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR,
            set(SUPPORTING_TEXT), {"tc-1": "http_head_check"})
        assert status == VulnerabilityAssessmentStatus.POTENTIAL
        # And under the DEFAULT production policy the same category is neither
        # confirmable nor trusted
        status2, _ = decide(
            DEFAULT_CONFIRMATION_TRUST_POLICY,
            VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR,
            set(SUPPORTING_TEXT), {"tc-1": "http_head_check"})
        assert status2 == VulnerabilityAssessmentStatus.POTENTIAL
        print("C: trusted operation for another category does NOT leak (fail-closed)")


class TestEmptyPolicy:
    """D. Empty policy fail-closed."""

    def test_empty_policy_confirms_nothing(self):
        empty = ConfirmationTrustPolicy(
            confirmable_categories=frozenset(),
            trusted_operations_by_category={})
        a = assess(VulnerabilityCategory.INFORMATION_DISCLOSURE, TRUSTED,
                   SUPPORTING_TEXT, trust_policy=empty)
        assert a.status == VulnerabilityAssessmentStatus.POTENTIAL
        status, _ = decide(empty, VulnerabilityCategory.INFORMATION_DISCLOSURE,
                           set(SUPPORTING_TEXT), {"tc-1": "http_get_evidence_check"})
        assert status == VulnerabilityAssessmentStatus.POTENTIAL
        print("D: empty policy -> nothing confirmable, fail-closed")


class TestMissingAndMalformedOperation:
    """E/F. Missing and malformed operation categories fail closed."""

    @pytest.mark.parametrize("bad_op", [None, "", "unknown_operation", "HTTP_HEAD"])
    def test_malformed_operations_fail_closed_with_policy(self, bad_op):
        status, _ = decide(DEFAULT_CONFIRMATION_TRUST_POLICY,
                           VulnerabilityCategory.INFORMATION_DISCLOSURE,
                           set(SUPPORTING_TEXT), {"tc-1": bad_op})
        assert status == VulnerabilityAssessmentStatus.POTENTIAL
        print(f"E/F: operation {bad_op!r} -> {status.value} (fail-closed)")

    def test_missing_provenance_map_fails_closed(self):
        engine = VulnerabilityAssessmentEngine()  # default policy
        hypothesis = make_vulnerability_hypothesis(
            hypothesis_id="hyp-p17-missing", category=VulnerabilityCategory.INFORMATION_DISCLOSURE)
        status, _ = engine._determine_assessment_status(
            hypothesis=hypothesis,
            supporting_tcs=["tc-1"],
            contradicting_tcs=[], inconclusive_tcs=[], failed_tcs=[],
            supporting_evidence=set(SUPPORTING_TEXT),
            contradicting_evidence=set(), expected_patterns=[], missing_expected=set(),
            supporting_tc_categories=None,
        )
        assert status == VulnerabilityAssessmentStatus.POTENTIAL
        print("E: missing provenance map -> POTENTIAL (fail-closed)")


class TestCrossTestBorrowing:
    """G. Phase 16.2 central adversarial scenario under the policy extraction."""

    def test_weak_support_cannot_borrow_trusted_authority(self):
        a = assess(VulnerabilityCategory.INFORMATION_DISCLOSURE, WEAK,
                   SUPPORTING_TEXT,
                   second_operation_category=TRUSTED,
                   second_evidence=NON_SUPPORTING_TEXT)
        assert a.status == VulnerabilityAssessmentStatus.POTENTIAL
        assert len(a.supporting_test_cases) == 1  # only the weak TC
        print("G: weak evidence + separate trusted-but-non-supporting TC -> POTENTIAL")


class TestTrustedAndMixedSupport:
    """H/I. Trusted support confirms; mixed support confirms via trusted TC only."""

    def test_trusted_supporting_tc_confirms(self):
        a = assess(VulnerabilityCategory.INFORMATION_DISCLOSURE, TRUSTED,
                   SUPPORTING_TEXT)
        assert a.status == VulnerabilityAssessmentStatus.CONFIRMED
        print("H: trusted supporting TC -> CONFIRMED (unchanged)")

    def test_mixed_support_confirms_via_trusted(self):
        a = assess(VulnerabilityCategory.INFORMATION_DISCLOSURE, TRUSTED,
                   SUPPORTING_TEXT,
                   second_operation_category=WEAK,
                   second_evidence=NON_SUPPORTING_TEXT)
        assert a.status == VulnerabilityAssessmentStatus.CONFIRMED
        print("I: mixed trusted/untrusted -> CONFIRMED via the trusted TC's own evidence")


class TestProductionPolicyIsolation:
    """J. Constructing test policies never mutates the default production policy."""

    def test_default_policy_unchanged_after_test_policies(self):
        before_confirmable = DEFAULT_CONFIRMATION_TRUST_POLICY.confirmable_categories
        before_ops = DEFAULT_CONFIRMATION_TRUST_POLICY.trusted_confirmation_operations(
            "information_disclosure")
        # construct a wild test policy
        ConfirmationTrustPolicy(
            confirmable_categories=frozenset({"fake_phase17_category"}),
            trusted_operations_by_category={"fake_phase17_category": frozenset({"http_head_check"})})
        # and even attempt mutation of the returned mapping (must be read-only)
        mapping = DEFAULT_CONFIRMATION_TRUST_POLICY.trusted_operations_by_category
        try:
            mapping["hacked"] = frozenset({"http_head_check"})  # type: ignore[index]
            mutated = True
        except TypeError:
            mutated = False
        assert mutated is False, "Policy mapping is mutable!"
        assert DEFAULT_CONFIRMATION_TRUST_POLICY.confirmable_categories == before_confirmable
        assert DEFAULT_CONFIRMATION_TRUST_POLICY.trusted_confirmation_operations(
            "information_disclosure") == before_ops
        assert "fake_phase17_category" not in DEFAULT_CONFIRMATION_TRUST_POLICY.confirmable_categories
        print("J: default production policy immutable; test policy construction isolated")

    def test_production_registry_untouched(self):
        """Phase 17 must not have made the transport trust registry mutable."""
        from ingestion.transport import TRUSTED_TRANSPORT_REGISTRY
        import pytest as _pytest
        with _pytest.raises(RuntimeError):
            TRUSTED_TRANSPORT_REGISTRY.register("FakePhase17Transport", None)
        print("J: production TrustedTransportRegistry still locked (RuntimeError on register)")


class TestPolicyDeterminism:
    """Determinism of assessments under both default and injected policies."""

    def test_assessment_deterministic_with_policy(self):
        a1 = assess(VulnerabilityCategory.INFORMATION_DISCLOSURE, TRUSTED, SUPPORTING_TEXT)
        a2 = assess(VulnerabilityCategory.INFORMATION_DISCLOSURE, TRUSTED, SUPPORTING_TEXT)
        assert (a1.status, a1.rationale, a1.assessment_id) == (a2.status, a2.rationale, a2.assessment_id)
        print("Determinism: identical inputs -> identical status/rationale/id (default policy)")


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short", "-s"])
