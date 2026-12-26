"""Phase 16.2: Assessment Evidence-to-Test-Correlation Audit — Permanent Regression.

Audit question: can trusted operation provenance from one test case authorize
CONFIRMED for supporting_evidence that originated from a DIFFERENT test case?

Source-level answer (agent/vulnerability_assessment.py, assess_hypothesis(),
lines 253-331): NO. supporting_evidence, supporting_tcs, and
supporting_tc_categories are populated inside the SAME iteration over the SAME
``(tc, er)`` pair, and the category is recorded ONLY inside the
``elif tc_supports:`` branch — i.e. only for test cases whose OWN
``er.evidence_collected`` contributed at least one string to
supporting_evidence. A trusted-but-non-supporting test case takes the ``else``
branch (inconclusive_tcs) and never enters supporting_tc_categories.

This file permanently proves that invariant with real production flows (no
provenance-bypassing mocks):

- CENTRAL SCENARIO: weak TC (PARAMETER_DISCOVERY) with evidence that passes the
  Phase 15F selection gate + trusted TC (HTTP_GET_EVIDENCE_CHECK) whose own
  evidence does NOT support -> must be POTENTIAL; the trusted TC must NOT
  appear in supporting_test_cases.
- The 12 correlation edge cases (STEP 7 of the audit).
- Determinism of every scenario.

No network requests. No AI calls. No execution.
"""

import pytest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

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

# Evidence that PASSES the Phase 15F INFORMATION_DISCLOSURE selection gate
# (explicit disclosure language + sensitive context, no negation, no
# "discovered parameter:" marker) even though its provenance is weak.
STRONG_TEXT_WEAK_PROVENANCE = [
    "Stack trace disclosed in error response: java.lang.NullPointerException "
    "at com.example.Controller.method(Controller.java:42)",
]
# Evidence that does NOT support an INFORMATION_DISCLOSURE hypothesis.
NON_SUPPORTING_TEXT = [
    "User list rendered successfully with 5 items",
]


def build(hypothesis_id, tc_specs):
    """Build a real assess_hypothesis input from (category, evidence) specs.

    tc_specs: list of (operation_category, evidence_collected) tuples.
    Returns (engine, hypothesis, results_map, tc_list) with distinct
    test_case_ids across specs.
    """
    from dataclasses import replace

    engine = VulnerabilityAssessmentEngine()
    hypothesis = make_vulnerability_hypothesis(
        hypothesis_id=hypothesis_id, category=VulnerabilityCategory.INFORMATION_DISCLOSURE)
    results = {}
    tcs = []
    for i, (cat, evidence) in enumerate(tc_specs):
        tc = make_security_test_case(
            hypothesis_id=hypothesis.hypothesis_id,
            operation_category=cat)
        if i > 0:
            tc = replace(tc, test_case_id=f"{tc.test_case_id}-{i}")
        er = make_evidence_result(
            test_case_id=tc.test_case_id,
            operation_category=cat,
            status=EvidenceResultStatus.COMPLETED,
            evidence_collected=evidence)
        results[tc.test_case_id] = er
        tcs.append(tc)
    return engine, hypothesis, results, tcs


def run(engine, hypothesis, results, tcs):
    return engine.assess_hypothesis(
        hypothesis=hypothesis,
        test_case_evidence_results=results,
        workflow_security_test_cases=tcs,
    )


class TestCorrelationCentralScenario:
    """The exact adversarial scenario from the Phase 16.2 audit question."""

    def test_trusted_non_supporting_tc_cannot_authorize_weak_evidence(self):
        """TC-A (weak, supporting text) + TC-B (trusted, non-supporting text)
        MUST NOT confirm: the trusted TC's category is only recorded when its
        OWN evidence contributed support."""
        engine, hypothesis, results, tcs = build("hyp-corr-central", [
            (WEAK, STRONG_TEXT_WEAK_PROVENANCE),   # TC-A: weak provenance, passes 15F gate
            (TRUSTED, NON_SUPPORTING_TEXT),        # TC-B: trusted provenance, no support
        ])
        a = run(engine, hypothesis, results, tcs)

        # The trusted TC did NOT support -> must not be in supporting list
        assert len(a.supporting_test_cases) == 1
        trusted_tc_id = tcs[1].test_case_id
        assert trusted_tc_id not in a.supporting_test_cases, \
            f"Trusted-but-non-supporting TC entered supporting_test_cases: {a.supporting_test_cases}"
        # The weak TC's evidence IS in supporting_evidence (Phase 15F selection gate)
        assert STRONG_TEXT_WEAK_PROVENANCE[0] in a.supporting_evidence
        assert NON_SUPPORTING_TEXT[0] not in a.supporting_evidence
        # Correlation gate => no trusted provenance available => no CONFIRMED
        assert a.status != VulnerabilityAssessmentStatus.CONFIRMED
        assert a.status == VulnerabilityAssessmentStatus.POTENTIAL
        # Provenance notes must show the trusted TC's non-supporting role
        assert f"TestCase:{trusted_tc_id}" in a.provenance_notes
        print(f"\nCENTRAL SCENARIO: status={a.status.value}, "
              f"supporting={a.supporting_test_cases}, "
              f"evidence={len(a.supporting_evidence)} string(s)")

    def test_supporting_tc_categories_only_contains_contributing_tcs(self):
        """Structural invariant: the provenance map passed to the status decision
        contains ONLY test cases whose own evidence contributed support.
        Verified through the observable assessment surface."""
        engine, hypothesis, results, tcs = build("hyp-corr-map", [
            (WEAK, STRONG_TEXT_WEAK_PROVENANCE),
            (TRUSTED, NON_SUPPORTING_TEXT),
        ])
        a = run(engine, hypothesis, results, tcs)
        # supporting_test_cases is built in the same elif-branch as the
        # provenance map, so its members == provenance map keys.
        assert set(a.supporting_test_cases) == {tcs[0].test_case_id}
        assert tcs[1].test_case_id not in a.supporting_test_cases
        print("STRUCTURAL INVARIANT: supporting_tc_categories keys == "
              "supporting_test_cases == evidence-contributing TCs")

    def test_reverse_scenario_trusted_supports_weak_does_not(self):
        """Mirror image: trusted TC with supporting evidence + weak TC with
        non-supporting evidence -> CONFIRMED via the trusted TC's OWN evidence
        (legitimate, correlated)."""
        engine, hypothesis, results, tcs = build("hyp-corr-reverse", [
            (WEAK, NON_SUPPORTING_TEXT),
            (TRUSTED, STRONG_TEXT_WEAK_PROVENANCE),
        ])
        a = run(engine, hypothesis, results, tcs)
        assert a.status == VulnerabilityAssessmentStatus.CONFIRMED
        assert set(a.supporting_test_cases) == {tcs[1].test_case_id}
        print(f"REVERSE SCENARIO: status={a.status.value} (trusted TC's own evidence supports)")


class TestCorrelationEdgeCases:
    """STEP 7 edge-case matrix (cases 1-12 of the audit)."""

    # Case 1: one weak TC, multiple evidence strings (one independent TC only)
    def test_case_1_weak_tc_multiple_strings(self):
        engine, hyp, res, tcs = build("hyp-e1", [
            (WEAK, STRONG_TEXT_WEAK_PROVENANCE + [
                "Server version revealed in response: Apache/2.4.41"]),
        ])
        a = run(engine, hyp, res, tcs)
        assert len(a.supporting_test_cases) == 1
        assert a.status == VulnerabilityAssessmentStatus.POTENTIAL
        print("CASE 1: 1 weak TC / 2 strings -> POTENTIAL (no fake independence)")

    # Case 2: one trusted TC with valid supporting evidence
    def test_case_2_trusted_tc_supports(self):
        engine, hyp, res, tcs = build("hyp-e2", [
            (TRUSTED, STRONG_TEXT_WEAK_PROVENANCE),
        ])
        a = run(engine, hyp, res, tcs)
        assert a.status == VulnerabilityAssessmentStatus.CONFIRMED
        print("CASE 2: 1 trusted TC with support -> CONFIRMED")

    # Case 3: trusted supports + weak non-supporting
    def test_case_3_trusted_supports_weak_does_not(self):
        engine, hyp, res, tcs = build("hyp-e3", [
            (TRUSTED, STRONG_TEXT_WEAK_PROVENANCE),
            (WEAK, NON_SUPPORTING_TEXT),
        ])
        a = run(engine, hyp, res, tcs)
        assert a.status == VulnerabilityAssessmentStatus.CONFIRMED
        assert set(a.supporting_test_cases) == {tcs[0].test_case_id}
        print("CASE 3: trusted supports, weak does not -> CONFIRMED via trusted TC")

    # Case 4: trusted non-supporting + weak disclosure-flavored (central scenario)
    def test_case_4_weak_supports_trusted_does_not(self):
        engine, hyp, res, tcs = build("hyp-e4", [
            (TRUSTED, NON_SUPPORTING_TEXT),
            (WEAK, STRONG_TEXT_WEAK_PROVENANCE),
        ])
        a = run(engine, hyp, res, tcs)
        assert a.status == VulnerabilityAssessmentStatus.POTENTIAL
        assert tcs[0].test_case_id not in a.supporting_test_cases
        print("CASE 4: weak supports, trusted does not -> POTENTIAL (no cross-authorization)")

    # Case 5: multiple trusted TCs, only one contributes evidence
    def test_case_5_two_trusted_one_supports(self):
        engine, hyp, res, tcs = build("hyp-e5", [
            (TRUSTED, NON_SUPPORTING_TEXT),
            (TRUSTED, STRONG_TEXT_WEAK_PROVENANCE),
        ])
        a = run(engine, hyp, res, tcs)
        assert a.status == VulnerabilityAssessmentStatus.CONFIRMED
        assert set(a.supporting_test_cases) == {tcs[1].test_case_id}
        print("CASE 5: 2 trusted, 1 contributes -> CONFIRMED (support correlated)")

    # Case 6: multiple weak TCs with evidence
    def test_case_6_multiple_weak_tcs_with_evidence(self):
        engine, hyp, res, tcs = build("hyp-e6", [
            (WEAK, STRONG_TEXT_WEAK_PROVENANCE),
            (ControlledOperationCategory.LOCAL_VALIDATION,
             ["Server version revealed in response: nginx/1.18.0"]),
        ])
        a = run(engine, hyp, res, tcs)
        assert len(a.supporting_test_cases) == 2
        assert a.status == VulnerabilityAssessmentStatus.POTENTIAL
        print("CASE 6: 2 weak TCs both supporting -> POTENTIAL (weakness cannot pool)")

    # Case 7: missing supporting_tc_categories (direct decision call)
    def test_case_7_missing_provenance_map(self):
        engine = VulnerabilityAssessmentEngine()
        hyp = make_vulnerability_hypothesis(
            hypothesis_id="hyp-e7", category=VulnerabilityCategory.INFORMATION_DISCLOSURE)
        status, _ = engine._determine_assessment_status(
            hypothesis=hyp,
            supporting_tcs=["tc-x"],
            contradicting_tcs=[], inconclusive_tcs=[], failed_tcs=[],
            supporting_evidence=set(STRONG_TEXT_WEAK_PROVENANCE),
            contradicting_evidence=set(), expected_patterns=[], missing_expected=set(),
            supporting_tc_categories=None,
        )
        assert status == VulnerabilityAssessmentStatus.POTENTIAL
        print("CASE 7: missing provenance map -> POTENTIAL (fail-closed)")

    # Case 8: test case absent from the workflow never gets evaluated
    def test_case_8_tc_missing_from_workflow(self):
        engine, hyp, res, tcs = build("hyp-e8", [
            (TRUSTED, STRONG_TEXT_WEAK_PROVENANCE),
        ])
        # Drop the TC from the workflow list: its result exists but no TC binds it
        a = run(engine, hyp, res, [])
        assert a.status == VulnerabilityAssessmentStatus.INCONCLUSIVE
        assert a.supporting_test_cases == []
        print("CASE 8: TC absent from workflow -> INCONCLUSIVE (no orphan evidence)")

    # Case 9: duplicate test_case_id - both TC iterations share ONE EvidenceResult
    def test_case_9_duplicate_test_case_id(self):
        engine, hyp, _, _ = build("hyp-e9", [(WEAK, STRONG_TEXT_WEAK_PROVENANCE)])
        # Two TCs with the SAME id; results map holds one er under that id
        from dataclasses import replace
        tc_a = make_security_test_case(
            hypothesis_id=hyp.hypothesis_id, operation_category=WEAK)
        tc_b = replace(tc_a)  # identical id
        er = make_evidence_result(
            test_case_id=tc_a.test_case_id,
            operation_category=WEAK,
            status=EvidenceResultStatus.COMPLETED,
            evidence_collected=STRONG_TEXT_WEAK_PROVENANCE)
        a = engine.assess_hypothesis(
            hypothesis=hyp,
            test_case_evidence_results={tc_a.test_case_id: er},
            workflow_security_test_cases=[tc_a, tc_b],
        )
        # Both iterations observe the SAME er (same weak category) -> no trusted
        # category can appear from a duplicate-id collision
        assert a.status == VulnerabilityAssessmentStatus.POTENTIAL
        assert a.supporting_test_cases.count(tc_a.test_case_id) == 2
        print("CASE 9: duplicate test_case_id -> same er observed twice, "
              "no cross-provenance contamination")

    # Case 10: identical evidence string copied into both TCs
    def test_case_10_evidence_string_copied_between_tcs(self):
        shared = STRONG_TEXT_WEAK_PROVENANCE
        engine, hyp, res, tcs = build("hyp-e10", [
            (WEAK, shared),
            (TRUSTED, shared),
        ])
        a = run(engine, hyp, res, tcs)
        # The trusted TC's OWN copy of the string is genuine supporting evidence
        # from a trusted operation -> CONFIRMED is correct and correlated
        assert a.status == VulnerabilityAssessmentStatus.CONFIRMED
        assert set(a.supporting_test_cases) == {tcs[0].test_case_id, tcs[1].test_case_id}
        # Set dedup keeps one string copy but per-TC categories stay distinct
        assert len(a.supporting_evidence) == 1
        print("CASE 10: shared string -> CONFIRMED via trusted TC's own copy "
              "(set dedup does not detach per-TC provenance)")

    # Case 11: aggregation across multiple EvidenceResult objects
    def test_case_11_multi_result_aggregation(self):
        engine, hyp, res, tcs = build("hyp-e11", [
            (TRUSTED, STRONG_TEXT_WEAK_PROVENANCE),
            (TRUSTED, ["Server version revealed in response: Apache/2.4.41"]),
        ])
        a = run(engine, hyp, res, tcs)
        assert a.status == VulnerabilityAssessmentStatus.CONFIRMED
        assert len(a.supporting_test_cases) == 2
        assert len(a.supporting_evidence) == 2
        assert a.test_case_evidence_result_ids and len(a.test_case_evidence_result_ids) == 2
        print("CASE 11: 2 trusted results aggregate -> CONFIRMED, provenance ids kept")

    # Case 12: no dedup step detaches evidence from its originating TC
    def test_case_12_no_provenance_detaching_dedup(self):
        """The only dedup is string-set membership in supporting_evidence; the
        status decision consumes per-TC categories, never string->TC mappings,
        so dedup cannot misattribute provenance."""
        engine, hyp, res, tcs = build("hyp-e12", [
            (TRUSTED, NON_SUPPORTING_TEXT),          # trusted, non-supporting
            (WEAK, STRONG_TEXT_WEAK_PROVENANCE),     # weak, supporting
        ])
        a = run(engine, hyp, res, tcs)
        # If a string->TC dedup misattributed, the trusted TC would confirm.
        assert a.status == VulnerabilityAssessmentStatus.POTENTIAL
        print("CASE 12: string-set dedup cannot misattribute provenance -> POTENTIAL")


class TestCorrelationDeterminism:
    """STEP 8: deterministic behavior across repeated runs."""

    @pytest.mark.parametrize("spec_id,tc_specs", [
        ("central", [(WEAK, STRONG_TEXT_WEAK_PROVENANCE), (TRUSTED, NON_SUPPORTING_TEXT)]),
        ("reverse", [(WEAK, NON_SUPPORTING_TEXT), (TRUSTED, STRONG_TEXT_WEAK_PROVENANCE)]),
        ("both-weak", [(WEAK, STRONG_TEXT_WEAK_PROVENANCE),
                       (ControlledOperationCategory.LOCAL_VALIDATION,
                        ["Server version revealed in response: nginx/1.18.0"])]),
    ])
    def test_deterministic_assessments(self, spec_id, tc_specs):
        snapshots = []
        for _ in range(3):
            engine, hyp, res, tcs = build(f"hyp-det-{spec_id}", tc_specs)
            a = run(engine, hyp, res, tcs)
            snapshots.append((
                a.status.value,
                a.rationale,
                a.assessment_id,
                tuple(a.supporting_test_cases),
                tuple(a.supporting_evidence),
                a.provenance_notes,
            ))
        assert snapshots[0] == snapshots[1] == snapshots[2]
        print(f"DETERMINISM [{spec_id}]: 3 runs identical "
              f"(status={snapshots[0][0]}, id={snapshots[0][2][:12]}...)")


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short", "-s"])
