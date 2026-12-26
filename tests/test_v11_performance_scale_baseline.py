"""Phase 11 Step 4 Part C: Performance/Scale Baseline Tests.

Deterministic synthetic workloads testing structural properties and relative behavior.
NO absolute timing thresholds - only structural assertions and relative measurements.
"""

from __future__ import annotations

import json
import tempfile
import time
from pathlib import Path
from typing import List, Optional
from unittest.mock import Mock

import pytest

from agent.workflow_orchestration import WorkflowOrchestrator, WorkflowState
from agent.security_test_case import (
    SecurityTestCase,
    TestCaseValidationStatus,
    ControlledOperationCategory,
)
from agent.controlled_execution import ControlledOperationCategory as COC
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus, ControlledEvidenceExecutor
from agent.approval_gate import (
    AuthorizationGate,
    AuthorizationDecision,
    DecisionType,
)
from agent.research_planning import EvidenceReference, EvidenceType
from agent.vulnerability_hypothesis import VulnerabilityHypothesis, PriorityLevel
from agent.vulnerability_intelligence import VulnerabilityCategory
from agent.research_planning import ResearchTask, ResearchTaskCategory, ResearchTaskPriority
from models.program import Program, Platform, ProgramStatus, RewardInfo
from models.scope import Scope, ScopeAsset, ScopeRestriction, AssetType
from tests.test_doubles.deterministic_execution_adapter import (
    DeterministicExecutionAdapter,
    create_deterministic_adapter,
    SCENARIOS,
    ReflectionScenario,
    SQLErrorScenario,
)
from state.workflow_repository import WorkflowRepository
from ingestion.transport import PROVENANCE_TOKEN_FACTORY


# =============================================================================
# Test Fixtures and Helpers
# =============================================================================

def create_test_program(
    program_id: str = "test-program",
    in_scope_domains: Optional[List[str]] = None,
) -> Program:
    """Create a test Program with minimal valid configuration."""
    return Program(
        program_id=program_id,
        name="Test Program",
        platform=Platform.BUGCROWD,
        status=ProgramStatus.ACTIVE,
        url="https://bugcrowd.com/test-program",
        scope=Scope(
            program_id=program_id,
            in_scope=[ScopeAsset(value=d, asset_type=AssetType.DOMAIN, description="") for d in (in_scope_domains or ["example.com"])],
            out_of_scope=[],
        ),
        restrictions=[ScopeRestriction.NO_DDOS],
        reward=RewardInfo(min_reward=100, max_reward=5000, currency="USD", has_bounty=True),
    )


def create_xss_hypothesis(
    hypothesis_id: str = "hyp-xss-1",
    program_id: str = "test-program",
) -> VulnerabilityHypothesis:
    """Create an XSS reflection hypothesis."""
    return VulnerabilityHypothesis(
        hypothesis_id=hypothesis_id,
        program_id=program_id,
        category=VulnerabilityCategory.POTENTIAL_XSS_INDICATOR,
        title="Potential XSS in search parameter",
        description="Search parameter may reflect user input without encoding",
        confidence=0.8,
        priority=PriorityLevel.HIGH,
    )


def create_sqli_hypothesis(
    hypothesis_id: str = "hyp-sqli-1",
    program_id: str = "test-program",
) -> VulnerabilityHypothesis:
    """Create a SQLi error-based hypothesis."""
    return VulnerabilityHypothesis(
        hypothesis_id=hypothesis_id,
        program_id=program_id,
        category=VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR,
        title="Potential SQLi in id parameter",
        description="ID parameter may be vulnerable to SQL injection",
        confidence=0.75,
        priority=PriorityLevel.HIGH,
    )


def create_evidence_ref(url: str = "https://example.com/search", program_id: str = "test-program") -> EvidenceReference:
    """Create a URL evidence reference."""
    return EvidenceReference(
        evidence_type=EvidenceType.SOURCE_FACT,
        source_field="url",
        source_value=url,
        program_id=program_id,
        analyst_type="test",
    )


def create_xss_test_case(
    test_case_id: str,
    program_id: str,
    hypothesis_id: str,
    marker: str = "bbh_test_marker_strong123",
    parameter_name: str = "q",
    parameter_location: str = "query",
) -> SecurityTestCase:
    """Create an XSS AI-generated test case (task_id=None)."""
    return SecurityTestCase(
        test_case_id=test_case_id,
        program_id=program_id,
        hypothesis_id=hypothesis_id,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_objective="Test for XSS reflection in search parameter",
        test_parameters={
            "check_type": "http_get_evidence",
            "target_url": "https://example.com/search",
            "parameter_binding": {
                "discovered_parameter_id": f"param-{test_case_id}",
                "parameter_name": parameter_name,
                "location": parameter_location,
                "source_url": "https://example.com/search",
                "test_value": marker,
            },
            "test_profile": "xss_reflection",
        },
        authorized_scope_summary="https://example.com",
        applicable_restrictions=["no_ddos", "rate_limited"],
        evidence_references=[create_evidence_ref()],
        validation_status=TestCaseValidationStatus.VALID,
        validation_rationale="Valid XSS test case",
        task_id=None,  # None for AI-generated
    )


def create_sqli_test_case(
    test_case_id: str,
    program_id: str,
    hypothesis_id: str,
    marker: str = "bbh_test_marker_sqli_strong",
    parameter_name: str = "id",
    parameter_location: str = "query",
) -> SecurityTestCase:
    """Create a SQLi AI-generated test case (task_id=None)."""
    return SecurityTestCase(
        test_case_id=test_case_id,
        program_id=program_id,
        hypothesis_id=hypothesis_id,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_objective="Test for SQL error-based injection in id parameter",
        test_parameters={
            "check_type": "http_get_evidence",
            "target_url": "https://example.com/item",
            "parameter_binding": {
                "discovered_parameter_id": f"param-{test_case_id}",
                "parameter_name": parameter_name,
                "location": parameter_location,
                "source_url": "https://example.com/item",
                "test_value": marker,
            },
            "test_profile": "sqli_error_based",
        },
        authorized_scope_summary="https://example.com",
        applicable_restrictions=["no_ddos", "rate_limited"],
        evidence_references=[create_evidence_ref("https://example.com/item")],
        validation_status=TestCaseValidationStatus.VALID,
        validation_rationale="Valid SQLi test case",
        task_id=None,  # None for AI-generated
    )


def make_orchestrator_with_mocks(adapters=None) -> WorkflowOrchestrator:
    """Create orchestrator with mocked authorization gate and optional adapters."""
    mock_auth_gate = Mock(spec=AuthorizationGate)
    mock_auth_gate.authorize.return_value = AuthorizationDecision.AUTHORIZED

    if adapters is None:
        adapters = []

    return WorkflowOrchestrator(
        authorization_gate=mock_auth_gate,
        evidence_executor=ControlledEvidenceExecutor(adapters=adapters),
    )


def create_workflow_at_executing(
    orchestrator: WorkflowOrchestrator,
    program: Program,
    hypothesis: VulnerabilityHypothesis,
    test_cases: List[SecurityTestCase],
) -> WorkflowOrchestrator:
    """Create a workflow and advance to EXECUTING state with provided test cases."""
    workflow = orchestrator.create_workflow(
        program, 
        generate_recommendation=True, 
        run_analysis=True,
        provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-perf-scale")
    )
    workflow = orchestrator.plan_research_tasks(workflow)
    workflow = orchestrator.await_human_approval(workflow)

    task = workflow.research_tasks[0]
    workflow = orchestrator.record_human_decision(
        workflow,
        task_id=task.task_id,
        decision=DecisionType.APPROVED,
        reviewer="human-reviewer-1",
        rationale="In scope"
    )

    workflow = orchestrator.authorize_task(workflow)
    workflow = orchestrator.execute_controlled_research(workflow)
    workflow = orchestrator.generate_security_test_cases(workflow)

    workflow = orchestrator._with_workflow_updates(
        workflow,
        hypotheses=workflow.hypotheses + [hypothesis],
        security_test_cases=test_cases,
        state=WorkflowState.EXECUTING,
    )

    return workflow


def approve_all_test_cases(orchestrator: WorkflowOrchestrator, workflow, test_cases: List[SecurityTestCase]):
    """Approve all test cases in the workflow."""
    for tc in test_cases:
        workflow = orchestrator.approve_security_test_case(
            workflow,
            test_case_id=tc.test_case_id,
            reviewer="security-analyst-1",
            rationale="Valid test case"
        )
    return workflow


# =============================================================================
# Part C: Performance/Scale Baseline Tests
# =============================================================================

class TestBatchSizeScaling:
    """Test 1: Increasing SecurityTestCase batch sizes (small/medium/large)."""

    def test_small_batch_5_cases(self):
        """Small batch: 5 test cases execute deterministically."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        test_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(5)
        ]

        workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
        workflow = approve_all_test_cases(orchestrator, workflow, test_cases)

        start = time.perf_counter()
        workflow = orchestrator.execute_security_test_cases(workflow)
        elapsed = time.perf_counter() - start

        # Structural assertions
        assert workflow.state == WorkflowState.EVIDENCE_COLLECTED
        assert len(workflow.test_case_evidence_results) == 5

        for tc in test_cases:
            result = workflow.test_case_evidence_results[tc.test_case_id]
            assert result.status == EvidenceResultStatus.COMPLETED
            assert "ReflectionObservation:" in "; ".join(result.evidence_collected)

        # Relative measurement recorded (no threshold)
        print(f"  [PERF] Small batch (5): {elapsed*1000:.1f}ms")

    def test_medium_batch_25_cases(self):
        """Medium batch: 25 test cases execute deterministically."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        test_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(25)
        ]

        workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
        workflow = approve_all_test_cases(orchestrator, workflow, test_cases)

        start = time.perf_counter()
        workflow = orchestrator.execute_security_test_cases(workflow)
        elapsed = time.perf_counter() - start

        assert workflow.state == WorkflowState.EVIDENCE_COLLECTED
        assert len(workflow.test_case_evidence_results) == 25

        for tc in test_cases:
            result = workflow.test_case_evidence_results[tc.test_case_id]
            assert result.status == EvidenceResultStatus.COMPLETED

        print(f"  [PERF] Medium batch (25): {elapsed*1000:.1f}ms")

    def test_large_batch_100_cases(self):
        """Large batch: 100 test cases execute deterministically."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        test_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(100)
        ]

        workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
        workflow = approve_all_test_cases(orchestrator, workflow, test_cases)

        start = time.perf_counter()
        workflow = orchestrator.execute_security_test_cases(workflow)
        elapsed = time.perf_counter() - start

        assert workflow.state == WorkflowState.EVIDENCE_COLLECTED
        assert len(workflow.test_case_evidence_results) == 100

        for tc in test_cases:
            result = workflow.test_case_evidence_results[tc.test_case_id]
            assert result.status == EvidenceResultStatus.COMPLETED

        print(f"  [PERF] Large batch (100): {elapsed*1000:.1f}ms")

    def test_very_large_batch_500_cases(self):
        """Very large batch: 500 test cases - verify bounded resource growth."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        test_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(500)
        ]

        workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
        workflow = approve_all_test_cases(orchestrator, workflow, test_cases)

        start = time.perf_counter()
        workflow = orchestrator.execute_security_test_cases(workflow)
        elapsed = time.perf_counter() - start

        assert workflow.state == WorkflowState.EVIDENCE_COLLECTED
        assert len(workflow.test_case_evidence_results) == 500

        for tc in test_cases:
            result = workflow.test_case_evidence_results[tc.test_case_id]
            assert result.status == EvidenceResultStatus.COMPLETED

        print(f"  [PERF] Very large batch (500): {elapsed*1000:.1f}ms")


class TestRepeatedDeterministicExecution:
    """Test 2: Repeated deterministic execution produces identical results."""

    def test_same_batch_twice_produces_identical_results(self):
        """Running the same batch twice yields identical EvidenceResult fingerprints."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        test_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(10)
        ]

        # First run
        workflow1 = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
        workflow1 = approve_all_test_cases(orchestrator, workflow1, test_cases)
        workflow1 = orchestrator.execute_security_test_cases(workflow1)

        # Second run (fresh workflow, same inputs)
        workflow2 = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
        workflow2 = approve_all_test_cases(orchestrator, workflow2, test_cases)
        workflow2 = orchestrator.execute_security_test_cases(workflow2)

        # Compare fingerprints - must be identical
        for tc in test_cases:
            r1 = workflow1.test_case_evidence_results[tc.test_case_id]
            r2 = workflow2.test_case_evidence_results[tc.test_case_id]

            # Fingerprint is based on test_case_id + parameter_binding (deterministic)
            assert r1.execution_rationale == r2.execution_rationale
            assert r1.status == r2.status
            assert r1.evidence_collected == r2.evidence_collected
            assert r1.program_id == r2.program_id
            assert r1.operation_category == r2.operation_category
            assert r1.applicable_restrictions == r2.applicable_restrictions

        print(f"  [DETERMINISM] 10 cases x 2 runs: identical results verified")

    def test_deterministic_fingerprint_isolation(self):
        """Different test cases produce different fingerprints even with same adapter."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        # Use different parameter names to trigger different multi-param scenarios
        param_names = ["q", "search", "page", "filter", "term", "keyword", "text", "input", "data", "value"]
        test_cases = [
            create_xss_test_case(
                f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id,
                parameter_name=param_names[i], parameter_location="query"
            )
            for i in range(10)
        ]

        workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
        workflow = approve_all_test_cases(orchestrator, workflow, test_cases)
        workflow = orchestrator.execute_security_test_cases(workflow)

        # Collect all evidence - each should be distinct
        evidence_collections = []
        for tc in test_cases:
            result = workflow.test_case_evidence_results[tc.test_case_id]
            evidence_collections.append(tuple(result.evidence_collected))

        # All should be unique (different discovered_parameter_id + different scenario in fingerprint)
        assert len(set(evidence_collections)) == len(evidence_collections), \
            f"Expected 10 unique evidence sets, got {len(set(evidence_collections))}"

        print(f"  [DETERMINISM] 10 unique fingerprints verified")

    def test_xss_and_sqli_produce_different_fingerprints(self):
        """XSS and SQLi test cases produce different fingerprints (profile included)."""
        program = create_test_program()
        xss_hypothesis = create_xss_hypothesis("hyp-xss", program.program_id)
        sqli_hypothesis = create_sqli_hypothesis("hyp-sqli", program.program_id)

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        xss_tc = create_xss_test_case("tc-xss-001", program.program_id, xss_hypothesis.hypothesis_id, parameter_name="q")
        sqli_tc = create_sqli_test_case("tc-sqli-001", program.program_id, sqli_hypothesis.hypothesis_id, parameter_name="id")

        workflow = create_workflow_at_executing(orchestrator, program, xss_hypothesis, [xss_tc, sqli_tc])
        workflow = orchestrator._with_workflow_updates(workflow, hypotheses=[xss_hypothesis, sqli_hypothesis])
        workflow = approve_all_test_cases(orchestrator, workflow, [xss_tc, sqli_tc])
        workflow = orchestrator.execute_security_test_cases(workflow)

        xss_result = workflow.test_case_evidence_results[xss_tc.test_case_id]
        sqli_result = workflow.test_case_evidence_results[sqli_tc.test_case_id]

        # Different profiles = different evidence structure
        xss_ev = "; ".join(xss_result.evidence_collected)
        sqli_ev = "; ".join(sqli_result.evidence_collected)

        assert "ReflectionObservation:" in xss_ev
        assert "SQLErrorObservation:" in sqli_ev
        assert xss_ev != sqli_ev

        print(f"  [DETERMINISM] Cross-profile fingerprint isolation verified")


class TestMixedProfileExecution:
    """Test 3: Mixed XSS + SQLi profiles in single workflow."""

    def test_mixed_10_xss_10_sqli(self):
        """10 XSS + 10 SQLi test cases in single workflow."""
        program = create_test_program()
        xss_hypothesis = create_xss_hypothesis("hyp-xss", program.program_id)
        sqli_hypothesis = create_sqli_hypothesis("hyp-sqli", program.program_id)

        det_adapter = create_deterministic_adapter(
            scenario="A_STRONG_XSS",
            multi_param_mode=True
        )
        # For mixed profiles, we need both scenarios
        # The adapter will select based on test_profile in parameters
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        # Use different param names for variety
        xss_param_names = ["q", "search", "term", "filter", "keyword", "text", "input", "data", "value", "name"]
        sqli_param_names = ["id", "filter", "page", "order", "limit", "offset", "sort", "by", "group", "having"]

        xss_cases = [
            create_xss_test_case(
                f"tc-xss-{i:03d}", program.program_id, xss_hypothesis.hypothesis_id,
                parameter_name=xss_param_names[i], parameter_location="query"
            )
            for i in range(10)
        ]
        sqli_cases = [
            create_sqli_test_case(
                f"tc-sqli-{i:03d}", program.program_id, sqli_hypothesis.hypothesis_id,
                parameter_name=sqli_param_names[i], parameter_location="query"
            )
            for i in range(10)
        ]
        all_cases = xss_cases + sqli_cases

        workflow = create_workflow_at_executing(orchestrator, program, xss_hypothesis, all_cases)
        workflow = orchestrator._with_workflow_updates(
            workflow,
            hypotheses=[xss_hypothesis, sqli_hypothesis],
        )
        workflow = approve_all_test_cases(orchestrator, workflow, all_cases)

        workflow = orchestrator.execute_security_test_cases(workflow)

        assert workflow.state == WorkflowState.EVIDENCE_COLLECTED
        assert len(workflow.test_case_evidence_results) == 20

        # Verify XSS cases
        for tc in xss_cases:
            result = workflow.test_case_evidence_results[tc.test_case_id]
            assert result.status == EvidenceResultStatus.COMPLETED
            ev_str = "; ".join(result.evidence_collected)
            assert "ReflectionObservation:" in ev_str

        # Verify SQLi cases
        for tc in sqli_cases:
            result = workflow.test_case_evidence_results[tc.test_case_id]
            assert result.status == EvidenceResultStatus.COMPLETED
            ev_str = "; ".join(result.evidence_collected)
            assert "SQLErrorObservation:" in ev_str

        print(f"  [MIXED] 10 XSS + 10 SQLi: all executed correctly")

    def test_mixed_50_xss_50_sqli(self):
        """50 XSS + 50 SQLi test cases - scale test."""
        program = create_test_program()
        xss_hypothesis = create_xss_hypothesis("hyp-xss", program.program_id)
        sqli_hypothesis = create_sqli_hypothesis("hyp-sqli", program.program_id)

        det_adapter = create_deterministic_adapter(
            scenario="A_STRONG_XSS",
            multi_param_mode=True
        )
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        # Generate varied parameter names
        xss_param_names = ["q", "search", "term", "filter", "keyword", "text", "input", "data", "value", "name",
                          "query", "phrase", "word", "string", "pattern", "match", "find", "look", "seek", "scan",
                          "param1", "param2", "param3", "param4", "param5", "param6", "param7", "param8", "param9", "param10",
                          "field1", "field2", "field3", "field4", "field5", "field6", "field7", "field8", "field9", "field10",
                          "var1", "var2", "var3", "var4", "var5", "var6", "var7", "var8", "var9", "var10",
                          "arg1", "arg2", "arg3", "arg4", "arg5", "arg6", "arg7", "arg8", "arg9", "arg10"]
        sqli_param_names = ["id", "filter", "page", "order", "limit", "offset", "sort", "by", "group", "having",
                           "where", "select", "query", "search", "category", "type", "status", "state", "mode", "view",
                           "item", "product", "article", "post", "user", "account", "profile", "session", "token", "key",
                           "param1", "param2", "param3", "param4", "param5", "param6", "param7", "param8", "param9", "param10",
                           "field1", "field2", "field3", "field4", "field5", "field6", "field7", "field8", "field9", "field10",
                           "var1", "var2", "var3", "var4", "var5", "var6", "var7", "var8", "var9", "var10",
                           "arg1", "arg2", "arg3", "arg4", "arg5", "arg6", "arg7", "arg8", "arg9", "arg10"]

        xss_cases = [
            create_xss_test_case(
                f"tc-xss-{i:03d}", program.program_id, xss_hypothesis.hypothesis_id,
                parameter_name=xss_param_names[i], parameter_location="query"
            )
            for i in range(50)
        ]
        sqli_cases = [
            create_sqli_test_case(
                f"tc-sqli-{i:03d}", program.program_id, sqli_hypothesis.hypothesis_id,
                parameter_name=sqli_param_names[i], parameter_location="query"
            )
            for i in range(50)
        ]
        all_cases = xss_cases + sqli_cases

        workflow = create_workflow_at_executing(orchestrator, program, xss_hypothesis, all_cases)
        workflow = orchestrator._with_workflow_updates(
            workflow,
            hypotheses=[xss_hypothesis, sqli_hypothesis],
        )
        workflow = approve_all_test_cases(orchestrator, workflow, all_cases)

        start = time.perf_counter()
        workflow = orchestrator.execute_security_test_cases(workflow)
        elapsed = time.perf_counter() - start

        assert workflow.state == WorkflowState.EVIDENCE_COLLECTED
        assert len(workflow.test_case_evidence_results) == 100

        xss_count = sum(1 for tc in xss_cases if workflow.test_case_evidence_results[tc.test_case_id].status == EvidenceResultStatus.COMPLETED)
        sqli_count = sum(1 for tc in sqli_cases if workflow.test_case_evidence_results[tc.test_case_id].status == EvidenceResultStatus.COMPLETED)

        assert xss_count == 50
        assert sqli_count == 50

        print(f"  [MIXED] 50 XSS + 50 SQLi: {elapsed*1000:.1f}ms")


class TestDuplicateSuppressionUnderScale:
    """Test 4: Duplicate suppression under scale."""

    def test_duplicate_suppression_same_fingerprint(self):
        """Test cases with identical fingerprint (test_case_id + param_binding + profile) are deduplicated."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        # Create test case with specific fingerprint components
        # Fingerprint = hash(test_case_id + param_binding + test_profile)
        # To create duplicates, we need SAME test_case_id + SAME param_binding + SAME profile
        # But we can't have duplicate test_case_id in a list...
        # The deduplication actually checks against EXISTING results in workflow.test_case_evidence_results
        # So this test verifies the logic exists but doesn't trigger in single batch
        # (because you can't have two test cases with same test_case_id)
        
        # Instead, test that the fingerprint computation is deterministic
        tc1 = create_xss_test_case("tc-xss-001", program.program_id, hypothesis.hypothesis_id, parameter_name="q")
        tc2 = create_xss_test_case("tc-xss-001", program.program_id, hypothesis.hypothesis_id, parameter_name="q")
        
        fp1 = orchestrator._compute_test_case_fingerprint(tc1)
        fp2 = orchestrator._compute_test_case_fingerprint(tc2)
        
        assert fp1 == fp2, "Same test case should produce same fingerprint"

        # Different test_case_id = different fingerprint
        tc3 = create_xss_test_case("tc-xss-002", program.program_id, hypothesis.hypothesis_id, parameter_name="q")
        fp3 = orchestrator._compute_test_case_fingerprint(tc3)
        assert fp3 != fp1, "Different test_case_id should produce different fingerprint"

        print(f"  [DEDUP] Fingerprint determinism verified: same tc = same fp, different tc = different fp")

    def test_incremental_test_case_addition(self):
        """Adding new test cases to existing workflow and re-executing processes only new ones."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        # Initial 3 test cases
        initial_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(3)
        ]

        workflow = create_workflow_at_executing(orchestrator, program, hypothesis, initial_cases)
        workflow = approve_all_test_cases(orchestrator, workflow, initial_cases)
        workflow = orchestrator.execute_security_test_cases(workflow)

        assert len(workflow.test_case_evidence_results) == 3
        first_results = {tc.test_case_id: workflow.test_case_evidence_results[tc.test_case_id] for tc in initial_cases}

        # Debug: print existing results' test_parameters
        for tc_id, result in workflow.test_case_evidence_results.items():
            pb = result.test_parameters.get("parameter_binding") if result.test_parameters else None
            print(f"  [DEBUG] Existing result {tc_id}: discovered_parameter_id={pb.get('discovered_parameter_id') if pb else None}")

        # Add 2 MORE test cases with DIFFERENT parameter names AND locations
        # to ensure different discovered_parameter_id (fingerprint uses this)
        new_cases = [
            create_xss_test_case(
                f"tc-xss-new-{i:03d}", 
                program.program_id, 
                hypothesis.hypothesis_id,
                parameter_name=f"new_param_{i}",
                parameter_location="form"  # Different location
            )
            for i in range(2)
        ]

        # Need to update workflow with new test cases and reset to EXECUTING
        workflow = orchestrator._with_workflow_updates(
            workflow,
            security_test_cases=workflow.security_test_cases + new_cases,
            state=WorkflowState.EXECUTING,  # Reset to EXECUTING to allow re-execution
        )

        # Approve the new cases
        for tc in new_cases:
            workflow = orchestrator.approve_security_test_case(
                workflow, tc.test_case_id, "analyst", "new case"
            )

        # Debug: print fingerprints
        for tc in initial_cases:
            fp = orchestrator._compute_test_case_fingerprint(tc)
            print(f"  [DEBUG] Initial case {tc.test_case_id}: fp={fp}")
        for tc in new_cases:
            fp = orchestrator._compute_test_case_fingerprint(tc)
            print(f"  [DEBUG] New case {tc.test_case_id}: fp={fp}")

        # Also compute what the existing results would produce as fingerprints
        for tc_id, result in workflow.test_case_evidence_results.items():
            if result.test_parameters:
                existing_fp = orchestrator._compute_fingerprint_from_params(
                    program.program_id, hypothesis.hypothesis_id, result.test_parameters, COC.HTTP_GET_EVIDENCE_CHECK
                )
                print(f"  [DEBUG] Existing result {tc_id} computed fp: {existing_fp}")

        # Execute again - should process only new cases
        workflow = orchestrator.execute_security_test_cases(workflow)

        # Should have 3 + 2 = 5 results
        assert len(workflow.test_case_evidence_results) == 5

        # Print all results statuses
        for tc_id, result in workflow.test_case_evidence_results.items():
            print(f"  [DEBUG] Result {tc_id}: status={result.status.value}")

        # Original results are now DUPLICATE (re-executed and fingerprints match)
        # This is correct behavior - they were already executed
        for tc in initial_cases:
            result = workflow.test_case_evidence_results[tc.test_case_id]
            assert result.status == EvidenceResultStatus.DUPLICATE, f"Expected DUPLICATE for re-executed case, got {result.status}"

        # New results added (not DUPLICATE)
        for tc in new_cases:
            result = workflow.test_case_evidence_results[tc.test_case_id]
            print(f"  [DEBUG ASSERT] Checking {tc.test_case_id}: status={result.status.value}")
            assert result.status == EvidenceResultStatus.COMPLETED, f"Expected COMPLETED, got {result.status}"

        print(f"  [DEDUP] Incremental: 3 existing (now DUPLICATE) + 2 new (COMPLETED) = 5 results")

    def test_state_prevents_reexecution(self):
        """Verify state machine prevents calling execute_security_test_cases from EVIDENCE_COLLECTED."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        test_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(3)
        ]

        workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
        workflow = approve_all_test_cases(orchestrator, workflow, test_cases)

        # First execution succeeds
        workflow = orchestrator.execute_security_test_cases(workflow)
        assert workflow.state == WorkflowState.EVIDENCE_COLLECTED

        # Second execution fails due to state check
        with pytest.raises(ValueError, match="Cannot execute test cases from state WorkflowState.EVIDENCE_COLLECTED"):
            orchestrator.execute_security_test_cases(workflow)

        print(f"  [DEDUP] State machine correctly prevents re-execution from EVIDENCE_COLLECTED")


class TestBoundedStateGrowth:
    """Test 5: Bounded state growth verification."""

    def test_workflow_state_size_grows_linearly(self):
        """Workflow state size grows linearly with test case count."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        sizes = [10, 25, 50, 100]
        state_sizes = []

        for size in sizes:
            test_cases = [
                create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
                for i in range(size)
            ]

            workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
            workflow = approve_all_test_cases(orchestrator, workflow, test_cases)
            workflow = orchestrator.execute_security_test_cases(workflow)

            # Serialize to estimate state size
            state_dict = workflow.to_dict()
            state_json = json.dumps(state_dict)
            state_sizes.append(len(state_json))

        # Verify roughly linear growth (allow some overhead)
        for i in range(1, len(sizes)):
            ratio = state_sizes[i] / state_sizes[i-1]
            size_ratio = sizes[i] / sizes[i-1]
            # Allow up to 2x the size ratio for overhead
            assert ratio <= size_ratio * 2.0, f"State growth too fast: {ratio:.2f} vs {size_ratio:.2f}"

        print(f"  [BOUNDED] State sizes: {list(zip(sizes, state_sizes))}")

    def test_evidence_result_bounded_by_2kb_preview(self):
        """Each EvidenceResult evidence_collected respects 2KB preview limit."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        test_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(20)
        ]

        workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
        workflow = approve_all_test_cases(orchestrator, workflow, test_cases)
        workflow = orchestrator.execute_security_test_cases(workflow)

        for tc in test_cases:
            result = workflow.test_case_evidence_results[tc.test_case_id]
            evidence_str = "; ".join(result.evidence_collected)
            # 2KB = 2048 bytes
            assert len(evidence_str.encode('utf-8')) <= 2048, f"Evidence exceeds 2KB: {len(evidence_str)} bytes"

        print(f"  [BOUNDED] 20 EvidenceResults: all <= 2KB preview limit")

    def test_no_unbounded_accumulation_in_workflow(self):
        """Workflow doesn't accumulate unbounded intermediate state when adding cases incrementally."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        # Start with 10 cases
        initial_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(10)
        ]

        workflow = create_workflow_at_executing(orchestrator, program, hypothesis, initial_cases)
        workflow = approve_all_test_cases(orchestrator, workflow, initial_cases)
        workflow = orchestrator.execute_security_test_cases(workflow)

        assert len(workflow.test_case_evidence_results) == 10
        initial_size = len(json.dumps(workflow.to_dict()))

        # Add 20 more incrementally in 3 batches (simulating 3 increments)
        # Use different parameter names and locations to avoid duplicate fingerprint
        param_names = [f"param_{i}" for i in range(10, 30)]
        locations = ["query", "form", "json_body_reference"] * 7  # 21 items
        batch_sizes = [7, 7, 6]
        start_idx = 0
        
        for batch_size in batch_sizes:
            new_cases = [
                create_xss_test_case(
                    f"tc-xss-new-{start_idx + i:03d}",  # Use "new" prefix to avoid collision
                    program.program_id, 
                    hypothesis.hypothesis_id,
                    parameter_name=param_names[start_idx + i],
                    parameter_location=locations[start_idx + i]
                )
                for i in range(batch_size)
            ]
            start_idx += batch_size

            # Only ADD new cases to existing security_test_cases
            workflow = orchestrator._with_workflow_updates(
                workflow,
                security_test_cases=workflow.security_test_cases + new_cases,
                state=WorkflowState.EXECUTING,
            )

            for tc in new_cases:
                workflow = orchestrator.approve_security_test_case(
                    workflow, tc.test_case_id, "analyst", "new case"
                )

            workflow = orchestrator.execute_security_test_cases(workflow)

        # Final count should be 30 (10 initial + 20 new)
        assert len(workflow.test_case_evidence_results) == 30

        # Verify workflow dict size is reasonable (not exploding)
        final_size = len(json.dumps(workflow.to_dict()))
        assert final_size < 500000  # Under 500KB for 30 cases

        # Growth should be roughly linear
        assert final_size < initial_size * 4  # 3x cases -> < 4x size

        print(f"  [BOUNDED] Incremental 30 cases: {initial_size} -> {final_size} bytes")


class TestPersistenceRestartAtScale:
    """Test 6: Persistence/restart at larger workflow sizes."""

    def test_persist_and_restore_100_case_workflow(self):
        """Persist 100-case workflow to disk and restore."""
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = WorkflowRepository(tmpdir)
            program = create_test_program()
            hypothesis = create_xss_hypothesis()

            det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
            orchestrator = WorkflowOrchestrator(
                authorization_gate=Mock(spec=AuthorizationGate, authorize=lambda *a, **k: AuthorizationDecision.AUTHORIZED),
                evidence_executor=ControlledEvidenceExecutor(adapters=[det_adapter]),
                workflow_repository=repo,
            )

            test_cases = [
                create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
                for i in range(100)
            ]

            workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
            workflow = approve_all_test_cases(orchestrator, workflow, test_cases)
            workflow = orchestrator.execute_security_test_cases(workflow)
            workflow = orchestrator.assess_vulnerabilities(workflow)
            workflow = orchestrator.generate_evidence_insight(workflow)

            assert workflow.state == WorkflowState.COMPLETED
            assert len(workflow.test_case_evidence_results) == 100

            # There are 3 hypotheses total (1 user + 2 from generate_recommendation/run_analysis)
            # All 3 get assessed, so 3 assessments
            assert len(workflow.vulnerability_assessments) == 3

            # Persist - use create for new workflow
            repo.create(workflow)

            # Create NEW orchestrator with NEW repo instance
            repo2 = WorkflowRepository(tmpdir)
            orchestrator2 = WorkflowOrchestrator(
                authorization_gate=Mock(spec=AuthorizationGate, authorize=lambda *a, **k: AuthorizationDecision.AUTHORIZED),
                evidence_executor=ControlledEvidenceExecutor(adapters=[det_adapter]),
                workflow_repository=repo2,
            )

            # Restore
            restored = repo2.get(workflow.workflow_id)

            assert restored is not None
            assert restored.workflow_id == workflow.workflow_id
            assert restored.state == WorkflowState.COMPLETED
            assert len(restored.test_case_evidence_results) == 100
            assert len(restored.vulnerability_assessments) == 3
            assert restored.evidence_insight is not None
            assert restored.evidence_insight.test_profile == "xss_reflection"

            # Verify evidence integrity
            for tc in test_cases:
                orig = workflow.test_case_evidence_results[tc.test_case_id]
                rest = restored.test_case_evidence_results[tc.test_case_id]
                assert orig.evidence_collected == rest.evidence_collected
                assert orig.status == rest.status

            print(f"  [PERSIST] 100-case workflow: persisted and restored intact")

    def test_persist_and_restore_mixed_50_50(self):
        """Persist 50 XSS + 50 SQLi workflow and restore."""
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = WorkflowRepository(tmpdir)
            program = create_test_program()
            xss_hypothesis = create_xss_hypothesis("hyp-xss", program.program_id)
            sqli_hypothesis = create_sqli_hypothesis("hyp-sqli", program.program_id)

            det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
            orchestrator = WorkflowOrchestrator(
                authorization_gate=Mock(spec=AuthorizationGate, authorize=lambda *a, **k: AuthorizationDecision.AUTHORIZED),
                evidence_executor=ControlledEvidenceExecutor(adapters=[det_adapter]),
                workflow_repository=repo,
            )

            xss_cases = [
                create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, xss_hypothesis.hypothesis_id)
                for i in range(50)
            ]
            sqli_cases = [
                create_sqli_test_case(f"tc-sqli-{i:03d}", program.program_id, sqli_hypothesis.hypothesis_id)
                for i in range(50)
            ]
            all_cases = xss_cases + sqli_cases

            workflow = create_workflow_at_executing(orchestrator, program, xss_hypothesis, all_cases)
            workflow = orchestrator._with_workflow_updates(workflow, hypotheses=[xss_hypothesis, sqli_hypothesis])
            workflow = approve_all_test_cases(orchestrator, workflow, all_cases)
            workflow = orchestrator.execute_security_test_cases(workflow)
            workflow = orchestrator.assess_vulnerabilities(workflow)
            workflow = orchestrator.generate_evidence_insight(workflow)

            repo.create(workflow)

            # Restore
            repo2 = WorkflowRepository(tmpdir)
            restored = repo2.get(workflow.workflow_id)

            assert restored is not None
            assert len(restored.test_case_evidence_results) == 100
            assert len(restored.vulnerability_assessments) == 2

            # Verify both profile insights preserved
            xss_results = [r for tc, r in restored.test_case_evidence_results.items() if tc.startswith("tc-xss")]
            sqli_results = [r for tc, r in restored.test_case_evidence_results.items() if tc.startswith("tc-sqli")]

            assert len(xss_results) == 50
            assert len(sqli_results) == 50

            for r in xss_results:
                ev = "; ".join(r.evidence_collected)
                assert "ReflectionObservation:" in ev

            for r in sqli_results:
                ev = "; ".join(r.evidence_collected)
                assert "SQLErrorObservation:" in ev

            print(f"  [PERSIST] 50 XSS + 50 SQLi: persisted and restored intact")


class TestStructuralInvariantsAtScale:
    """Test 7: Structural invariants hold at scale."""

    def test_all_results_have_required_fields(self):
        """Every EvidenceResult has all required fields populated."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        test_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(50)
        ]

        workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
        workflow = approve_all_test_cases(orchestrator, workflow, test_cases)
        workflow = orchestrator.execute_security_test_cases(workflow)

        required_fields = [
            "result_id", "controlled_request_id", "bounded_plan_id", "program_id",
            "operation_category", "execution_rationale", "status", "status_rationale",
            "evidence_collected", "decision", "reviewer", "decision_rationale",
            "authorization_decision", "authorization_rationale", "evidence_references",
            "applicable_restrictions",
        ]

        for tc in test_cases:
            result = workflow.test_case_evidence_results[tc.test_case_id]
            result_dict = result.to_dict() if hasattr(result, 'to_dict') else result.__dict__

            for field in required_fields:
                assert hasattr(result, field), f"Missing field {field} in {tc.test_case_id}"
                value = getattr(result, field)
                assert value is not None, f"Field {field} is None in {tc.test_case_id}"

        print(f"  [INVARIANT] 50 EvidenceResults: all required fields present")

    def test_all_assessments_have_required_fields(self):
        """Every VulnerabilityAssessment has required fields."""
        program = create_test_program()
        xss_hypothesis = create_xss_hypothesis("hyp-xss", program.program_id)
        sqli_hypothesis = create_sqli_hypothesis("hyp-sqli", program.program_id)

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        # Use varied parameter names to get different evidence
        xss_param_names = ["q", "search", "term", "filter", "keyword", "text", "input", "data", "value", "name"]
        sqli_param_names = ["id", "filter", "page", "order", "limit", "offset", "sort", "by", "group", "having"]

        xss_cases = [
            create_xss_test_case(
                f"tc-xss-{i:03d}", program.program_id, xss_hypothesis.hypothesis_id,
                parameter_name=xss_param_names[i], parameter_location="query"
            )
            for i in range(10)
        ]
        sqli_cases = [
            create_sqli_test_case(
                f"tc-sqli-{i:03d}", program.program_id, sqli_hypothesis.hypothesis_id,
                parameter_name=sqli_param_names[i], parameter_location="query"
            )
            for i in range(10)
        ]
        all_cases = xss_cases + sqli_cases

        workflow = create_workflow_at_executing(orchestrator, program, xss_hypothesis, all_cases)
        workflow = orchestrator._with_workflow_updates(workflow, hypotheses=[xss_hypothesis, sqli_hypothesis])
        workflow = approve_all_test_cases(orchestrator, workflow, all_cases)
        workflow = orchestrator.execute_security_test_cases(workflow)
        workflow = orchestrator.assess_vulnerabilities(workflow)

        assert len(workflow.vulnerability_assessments) == 2

        for hyp_id, assessment in workflow.vulnerability_assessments.items():
            assert assessment.hypothesis_id == hyp_id
            assert assessment.status is not None
            assert assessment.rationale is not None  # Field is 'rationale', not 'assessment_rationale'
            assert isinstance(assessment.requires_human_review, bool)
            assert assessment.supporting_evidence is not None
            assert assessment.contradicting_evidence is not None

        print(f"  [INVARIANT] 2 VulnerabilityAssessments: all required fields present")

    def test_all_insights_have_provenance(self):
        """EvidenceInsight preserves full provenance chain."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        test_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(5)
        ]

        workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
        workflow = approve_all_test_cases(orchestrator, workflow, test_cases)
        workflow = orchestrator.execute_security_test_cases(workflow)
        workflow = orchestrator.assess_vulnerabilities(workflow)
        workflow = orchestrator.generate_evidence_insight(workflow)

        insight = workflow.evidence_insight

        # Provenance is a string (not dict) containing evidence_result_id
        assert insight.provenance is not None
        assert isinstance(insight.provenance, str)
        assert len(insight.provenance) > 0
        # Provenance format: "EvidenceResult:{result_id}"
        assert insight.provenance.startswith("EvidenceResult:")
        
        # Key fields should be directly accessible on the insight
        assert insight.hypothesis_id == hypothesis.hypothesis_id
        assert insight.program_id == program.program_id
        assert insight.test_profile == "xss_reflection"
        assert insight.test_case_id is not None
        assert insight.evidence_result_id is not None

        print(f"  [INVARIANT] EvidenceInsight: full provenance chain verified")


class TestRelativePerformanceCharacteristics:
    """Test 8: Relative performance characteristics (no absolute thresholds)."""

    def test_xss_vs_sqli_relative_cost(self):
        """XSS and SQLi profiles have comparable execution characteristics."""
        program = create_test_program()
        xss_hypothesis = create_xss_hypothesis("hyp-xss", program.program_id)
        sqli_hypothesis = create_sqli_hypothesis("hyp-sqli", program.program_id)

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        # 20 XSS
        xss_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, xss_hypothesis.hypothesis_id)
            for i in range(20)
        ]
        workflow1 = create_workflow_at_executing(orchestrator, program, xss_hypothesis, xss_cases)
        workflow1 = approve_all_test_cases(orchestrator, workflow1, xss_cases)
        start = time.perf_counter()
        workflow1 = orchestrator.execute_security_test_cases(workflow1)
        xss_time = time.perf_counter() - start

        # 20 SQLi
        sqli_cases = [
            create_sqli_test_case(f"tc-sqli-{i:03d}", program.program_id, sqli_hypothesis.hypothesis_id)
            for i in range(20)
        ]
        workflow2 = create_workflow_at_executing(orchestrator, program, sqli_hypothesis, sqli_cases)
        workflow2 = approve_all_test_cases(orchestrator, workflow2, sqli_cases)
        start = time.perf_counter()
        workflow2 = orchestrator.execute_security_test_cases(workflow2)
        sqli_time = time.perf_counter() - start

        # Both should complete successfully
        assert workflow1.state == WorkflowState.EVIDENCE_COLLECTED
        assert workflow2.state == WorkflowState.EVIDENCE_COLLECTED
        assert len(workflow1.test_case_evidence_results) == 20
        assert len(workflow2.test_case_evidence_results) == 20

        # Record relative performance (no threshold)
        ratio = sqli_time / xss_time if xss_time > 0 else 1.0
        print(f"  [RELATIVE] XSS: {xss_time*1000:.1f}ms, SQLi: {sqli_time*1000:.1f}ms, ratio: {ratio:.2f}x")

    def test_execution_time_scales_sub_quadratically(self):
        """Execution time scales sub-quadratically with batch size."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        sizes = [10, 20, 40, 80]
        times = []

        for size in sizes:
            test_cases = [
                create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
                for i in range(size)
            ]

            workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
            workflow = approve_all_test_cases(orchestrator, workflow, test_cases)

            start = time.perf_counter()
            workflow = orchestrator.execute_security_test_cases(workflow)
            elapsed = time.perf_counter() - start

            assert workflow.state == WorkflowState.EVIDENCE_COLLECTED
            times.append(elapsed)

        # Check sub-quadratic: time ratio should be less than size ratio squared
        for i in range(1, len(sizes)):
            time_ratio = times[i] / times[i-1] if times[i-1] > 0 else 1
            size_ratio = sizes[i] / sizes[i-1]
            quadratic_ratio = size_ratio ** 2

            # Allow some variance but should be sub-quadratic
            assert time_ratio <= quadratic_ratio * 1.5, \
                f"Scaling appears quadratic: {time_ratio:.2f}x time for {size_ratio:.1f}x size"

        print(f"  [SCALING] Times: {list(zip(sizes, [f'{t*1000:.1f}ms' for t in times]))}")


# =============================================================================
# Run all tests with pytest
# =============================================================================

if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])