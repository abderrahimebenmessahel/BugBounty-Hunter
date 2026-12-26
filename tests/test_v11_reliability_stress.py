"""Phase 11 Step 4 Part D: Reliability Stress Testing.

Tests repeated workflows, varying order, restart boundaries, mixed profiles.
NO absolute timing thresholds - only structural assertions.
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
        provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-reliability-stress")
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


def execute_full_workflow(
    orchestrator: WorkflowOrchestrator,
    workflow,
    test_cases: List[SecurityTestCase],
    hypotheses: List[VulnerabilityHypothesis],
):
    """Execute complete workflow: approve -> execute -> assess -> insight."""
    # NOTE: Test cases must already be approved before calling this
    workflow = orchestrator.execute_security_test_cases(workflow)
    workflow = orchestrator.assess_vulnerabilities(workflow)
    workflow = orchestrator.generate_evidence_insight(workflow)
    return workflow


def workflow_json_without_id(workflow) -> str:
    """Serialize workflow to JSON excluding non-deterministic fields for comparison."""
    import copy
    data = copy.deepcopy(workflow.to_dict())
    
    # Remove non-deterministic fields
    data.pop('workflow_id', None)
    data.pop('provenance_token', None)
    
    # Remove task_id from bounded_research_plan (UUID changes each run)
    if data.get('bounded_research_plan'):
        data['bounded_research_plan'].pop('task_id', None)
        data['bounded_research_plan'].pop('bounded_plan_id', None)
        # Remove provenance_token from bounded_research_plan (has timestamp)
        data['bounded_research_plan'].pop('provenance_token', None)
    
    # Remove bounded_plan_id from controlled_research_request
    if data.get('controlled_research_request'):
        data['controlled_research_request'].pop('bounded_plan_id', None)
        data['controlled_research_request'].pop('request_id', None)
        # Remove provenance_token from controlled_research_request (has timestamp)
        data['controlled_research_request'].pop('provenance_token', None)
    
    # Remove bounded_plan_id and request/result IDs from evidence_result
    if data.get('evidence_result'):
        data['evidence_result'].pop('bounded_plan_id', None)
        data['evidence_result'].pop('controlled_request_id', None)
        data['evidence_result'].pop('result_id', None)
    
    # Remove task_id from research_tasks
    for task in data.get('research_tasks', []):
        task.pop('task_id', None)
    
    # Remove IDs from evidence_insights
    for insight in data.get('evidence_insights', []):
        insight.pop('insight_id', None)
        insight.pop('evidence_result_id', None)
        insight.pop('test_case_id', None)
        insight.pop('provenance', None)
    if data.get('evidence_insight'):
        data['evidence_insight'].pop('insight_id', None)
        data['evidence_insight'].pop('evidence_result_id', None)
        data['evidence_insight'].pop('test_case_id', None)
        data['evidence_insight'].pop('provenance', None)
    
    # Remove IDs from reasoning_insights
    for insight in data.get('reasoning_insights', []):
        insight.pop('insight_id', None)
    
    # Remove IDs from strategies
    for strategy in data.get('strategies', []):
        strategy.pop('strategy_id', None)
    
    # Remove IDs from vulnerability_assessments
    for va in data.get('vulnerability_assessments', {}).values():
        va.pop('assessment_id', None)
    
    # Remove IDs from test_case_evidence_results
    for tc_result in data.get('test_case_evidence_results', {}).values():
        tc_result.pop('bounded_plan_id', None)
        tc_result.pop('controlled_request_id', None)
        tc_result.pop('result_id', None)
    
    # Remove task_id from task_decision
    if data.get('task_decision'):
        data['task_decision'].pop('task_id', None)
    
    return json.dumps(data, sort_keys=True)


# =============================================================================
# Part D: Reliability Stress Testing
# =============================================================================

class TestRepeatedWorkflowExecution:
    """Test 1: Repeat same workflow multiple times - results must be identical."""

    def test_same_workflow_10_repetitions(self):
        """Execute identical workflow 10 times - all results identical."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        test_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(10)
        ]

        # Collect results from 10 independent runs
        all_results = []
        for run in range(10):
            workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
            workflow = approve_all_test_cases(orchestrator, workflow, test_cases)
            workflow = execute_full_workflow(orchestrator, workflow, test_cases, [hypothesis])

            assert workflow.state == WorkflowState.COMPLETED
            assert len(workflow.test_case_evidence_results) == 10

            # Collect evidence for comparison
            run_evidence = {}
            for tc in test_cases:
                result = workflow.test_case_evidence_results[tc.test_case_id]
                run_evidence[tc.test_case_id] = tuple(result.evidence_collected)
            all_results.append(run_evidence)

        # All 10 runs must produce identical evidence
        first_run = all_results[0]
        for i, run_evidence in enumerate(all_results[1:], 1):
            assert run_evidence == first_run, f"Run {i} differs from run 0"

        print(f"  [RELIABILITY] 10 repeated workflows: all identical")

    def test_same_workflow_50_repetitions(self):
        """Execute identical workflow 50 times - stress test determinism."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        test_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(5)
        ]

        for run in range(50):
            workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
            workflow = approve_all_test_cases(orchestrator, workflow, test_cases)
            workflow = execute_full_workflow(orchestrator, workflow, test_cases, [hypothesis])

            assert workflow.state == WorkflowState.COMPLETED
            assert len(workflow.test_case_evidence_results) == 5

            for tc in test_cases:
                result = workflow.test_case_evidence_results[tc.test_case_id]
                assert result.status == EvidenceResultStatus.COMPLETED
                ev = "; ".join(result.evidence_collected)
                assert "ReflectionObservation:" in ev

        print(f"  [RELIABILITY] 50 repeated workflows: all deterministic")


class TestVaryingExecutionOrder:
    """Test 2: Vary test case order - results must be independent of order."""

    def test_reverse_order_same_results(self):
        """Execute same test cases in reverse order - same results."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        test_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(10)
        ]
        reversed_cases = list(reversed(test_cases))

        # Forward order
        workflow1 = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
        workflow1 = approve_all_test_cases(orchestrator, workflow1, test_cases)
        workflow1 = execute_full_workflow(orchestrator, workflow1, test_cases, [hypothesis])

        # Reverse order
        workflow2 = create_workflow_at_executing(orchestrator, program, hypothesis, reversed_cases)
        workflow2 = approve_all_test_cases(orchestrator, workflow2, reversed_cases)
        workflow2 = execute_full_workflow(orchestrator, workflow2, reversed_cases, [hypothesis])

        # Results must be identical (fingerprint-based, not order-based)
        for tc in test_cases:
            r1 = workflow1.test_case_evidence_results[tc.test_case_id]
            r2 = workflow2.test_case_evidence_results[tc.test_case_id]
            assert r1.evidence_collected == r2.evidence_collected
            assert r1.status == r2.status

        print(f"  [ORDER-INDEPENDENT] Forward vs reverse: identical results")

    def test_shuffled_order_same_results(self):
        """Execute same test cases in random order - same results."""
        import random
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        test_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(20)
        ]

        # Original order
        workflow1 = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
        workflow1 = approve_all_test_cases(orchestrator, workflow1, test_cases)
        workflow1 = execute_full_workflow(orchestrator, workflow1, test_cases, [hypothesis])

        # Shuffled order (5 different shuffles)
        for shuffle_idx in range(5):
            shuffled = list(test_cases)
            random.shuffle(shuffled)
            
            workflow2 = create_workflow_at_executing(orchestrator, program, hypothesis, shuffled)
            workflow2 = approve_all_test_cases(orchestrator, workflow2, shuffled)
            workflow2 = execute_full_workflow(orchestrator, workflow2, shuffled, [hypothesis])

            # Results must be identical
            for tc in test_cases:
                r1 = workflow1.test_case_evidence_results[tc.test_case_id]
                r2 = workflow2.test_case_evidence_results[tc.test_case_id]
                assert r1.evidence_collected == r2.evidence_collected

        print(f"  [ORDER-INDEPENDENT] 5 random shuffles: all identical")

    def test_interleaved_profiles_order_independent(self):
        """Interleave XSS and SQLi test cases - order doesn't matter."""
        program = create_test_program()
        xss_hypothesis = create_xss_hypothesis("hyp-xss", program.program_id)
        sqli_hypothesis = create_sqli_hypothesis("hyp-sqli", program.program_id)

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        # Create interleaved test cases
        xss_cases = [
            create_xss_test_case(
                f"tc-xss-{i:03d}", program.program_id, xss_hypothesis.hypothesis_id,
                parameter_name=f"xss_param_{i}"
            )
            for i in range(10)
        ]
        sqli_cases = [
            create_sqli_test_case(
                f"tc-sqli-{i:03d}", program.program_id, sqli_hypothesis.hypothesis_id,
                parameter_name=f"sqli_param_{i}"
            )
            for i in range(10)
        ]

        # Order 1: All XSS then all SQLi
        order1 = xss_cases + sqli_cases
        workflow1 = create_workflow_at_executing(orchestrator, program, xss_hypothesis, order1)
        workflow1 = orchestrator._with_workflow_updates(workflow1, hypotheses=[xss_hypothesis, sqli_hypothesis])
        workflow1 = approve_all_test_cases(orchestrator, workflow1, order1)
        workflow1 = execute_full_workflow(orchestrator, workflow1, order1, [xss_hypothesis, sqli_hypothesis])

        # Order 2: All SQLi then all XSS
        order2 = sqli_cases + xss_cases
        workflow2 = create_workflow_at_executing(orchestrator, program, xss_hypothesis, order2)
        workflow2 = orchestrator._with_workflow_updates(workflow2, hypotheses=[xss_hypothesis, sqli_hypothesis])
        workflow2 = approve_all_test_cases(orchestrator, workflow2, order2)
        workflow2 = execute_full_workflow(orchestrator, workflow2, order2, [xss_hypothesis, sqli_hypothesis])

        # Order 3: Interleaved
        order3 = []
        for i in range(10):
            order3.append(xss_cases[i])
            order3.append(sqli_cases[i])
        workflow3 = create_workflow_at_executing(orchestrator, program, xss_hypothesis, order3)
        workflow3 = orchestrator._with_workflow_updates(workflow3, hypotheses=[xss_hypothesis, sqli_hypothesis])
        workflow3 = approve_all_test_cases(orchestrator, workflow3, order3)
        workflow3 = execute_full_workflow(orchestrator, workflow3, order3, [xss_hypothesis, sqli_hypothesis])

        # All three must produce identical results per test case
        all_cases = xss_cases + sqli_cases
        for tc in all_cases:
            r1 = workflow1.test_case_evidence_results[tc.test_case_id]
            r2 = workflow2.test_case_evidence_results[tc.test_case_id]
            r3 = workflow3.test_case_evidence_results[tc.test_case_id]
            assert r1.evidence_collected == r2.evidence_collected == r3.evidence_collected

        print(f"  [ORDER-INDEPENDENT] 3 different mixed orders: all identical")


class TestRestartBoundaries:
    """Test 3: Test persistence/restart at various workflow states."""

    def test_restart_at_every_state(self):
        """Persist and restore workflow at each state transition."""
        with tempfile.TemporaryDirectory() as tmpdir:
            program = create_test_program()
            hypothesis = create_xss_hypothesis()

            det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)

            test_cases = [
                create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
                for i in range(5)
            ]

            repo = WorkflowRepository(tmpdir)

            # Build up to each state and persist/restore
            orchestrator = WorkflowOrchestrator(
                authorization_gate=Mock(spec=AuthorizationGate, authorize=lambda *a, **k: AuthorizationDecision.AUTHORIZED),
                evidence_executor=ControlledEvidenceExecutor(adapters=[det_adapter]),
                workflow_repository=repo,
            )

            workflow = orchestrator.create_workflow(
                program,
                generate_recommendation=True,
                run_analysis=True,
                provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-reliability-stress")
            )
            assert workflow.state == WorkflowState.CREATED
            repo.create(workflow)
            restored = repo.get(workflow.workflow_id)
            assert restored.state == WorkflowState.CREATED

            workflow = orchestrator.plan_research_tasks(workflow)
            assert workflow.state == WorkflowState.PLANNED
            repo.update(workflow)
            restored = repo.get(workflow.workflow_id)
            assert restored.state == WorkflowState.PLANNED

            workflow = orchestrator.await_human_approval(workflow)
            assert workflow.state == WorkflowState.AWAITING_APPROVAL
            repo.update(workflow)
            restored = repo.get(workflow.workflow_id)
            assert restored.state == WorkflowState.AWAITING_APPROVAL

            task = workflow.research_tasks[0]
            workflow = orchestrator.record_human_decision(workflow, task.task_id, DecisionType.APPROVED, "reviewer", "ok")
            assert workflow.state == WorkflowState.APPROVED
            repo.update(workflow)
            restored = repo.get(workflow.workflow_id)
            assert restored.state == WorkflowState.APPROVED

            workflow = orchestrator.authorize_task(workflow)
            assert workflow.state == WorkflowState.EXECUTING
            repo.update(workflow)
            restored = repo.get(workflow.workflow_id)
            assert restored.state == WorkflowState.EXECUTING

            workflow = orchestrator.execute_controlled_research(workflow)
            # After controlled research, state becomes EVIDENCE_COLLECTED (not EXECUTING)
            assert workflow.state == WorkflowState.EVIDENCE_COLLECTED
            repo.update(workflow)
            restored = repo.get(workflow.workflow_id)
            assert restored.state == WorkflowState.EVIDENCE_COLLECTED

            workflow = orchestrator.generate_security_test_cases(workflow)
            workflow = orchestrator._with_workflow_updates(
                workflow,
                hypotheses=workflow.hypotheses + [hypothesis],
                security_test_cases=test_cases,
                state=WorkflowState.EXECUTING,
            )
            workflow = approve_all_test_cases(orchestrator, workflow, test_cases)
            repo.update(workflow)
            restored = repo.get(workflow.workflow_id)
            assert restored.state == WorkflowState.EXECUTING

            workflow = orchestrator.execute_security_test_cases(workflow)
            assert workflow.state == WorkflowState.EVIDENCE_COLLECTED
            repo.update(workflow)
            restored = repo.get(workflow.workflow_id)
            assert restored.state == WorkflowState.EVIDENCE_COLLECTED
            assert len(restored.test_case_evidence_results) == 5

            workflow = orchestrator.assess_vulnerabilities(workflow)
            assert workflow.state == WorkflowState.ASSESSED
            repo.update(workflow)
            restored = repo.get(workflow.workflow_id)
            assert restored.state == WorkflowState.ASSESSED
            assert len(restored.vulnerability_assessments) >= 1

            workflow = orchestrator.generate_evidence_insight(workflow)
            assert workflow.state == WorkflowState.COMPLETED
            repo.update(workflow)
            restored = repo.get(workflow.workflow_id)
            assert restored.state == WorkflowState.COMPLETED
            assert restored.evidence_insight is not None

            print(f"  [RESTART] All 8 state boundaries: persist/restore verified")

    def test_restart_mid_execution_resumes(self):
        """Restart after partial execution - should not duplicate work."""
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
                for i in range(10)
            ]

            # Build and persist at EXECUTING state with test cases (approved, not yet executed)
            workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
            workflow = approve_all_test_cases(orchestrator, workflow, test_cases)
            # Persist at EXECUTING state
            repo.create(workflow)

            # Restore and execute
            repo2 = WorkflowRepository(tmpdir)
            orchestrator2 = WorkflowOrchestrator(
                authorization_gate=Mock(spec=AuthorizationGate, authorize=lambda *a, **k: AuthorizationDecision.AUTHORIZED),
                evidence_executor=ControlledEvidenceExecutor(adapters=[det_adapter]),
                workflow_repository=repo2,
            )

            restored = repo2.get(workflow.workflow_id)
            assert restored is not None
            assert restored.state == WorkflowState.EXECUTING
            assert len(restored.security_test_cases) == 10

            # Execute
            restored = orchestrator2.execute_security_test_cases(restored)
            assert restored.state == WorkflowState.EVIDENCE_COLLECTED
            assert len(restored.test_case_evidence_results) == 10

            # Execute again (should be DUPLICATE for all) - must reset to EXECUTING first
            restored = orchestrator2._with_workflow_updates(
                restored,
                state=WorkflowState.EXECUTING,
            )
            restored = orchestrator2.execute_security_test_cases(restored)
            assert len(restored.test_case_evidence_results) == 10

            for tc in test_cases:
                result = restored.test_case_evidence_results[tc.test_case_id]
                # Second execution of already-executed cases should be DUPLICATE
                assert result.status == EvidenceResultStatus.DUPLICATE

            print(f"  [RESTART] Mid-execution restart: no duplicate work")

    def test_restart_after_assessment_preserves_insight(self):
        """Restart after assessment - insight must be preserved."""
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
                for i in range(3)
            ]

            workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
            workflow = approve_all_test_cases(orchestrator, workflow, test_cases)
            workflow = orchestrator.execute_security_test_cases(workflow)
            workflow = orchestrator.assess_vulnerabilities(workflow)
            workflow = orchestrator.generate_evidence_insight(workflow)

            assert workflow.state == WorkflowState.COMPLETED
            assert workflow.evidence_insight is not None
            original_insight_id = workflow.evidence_insight.insight_id
            repo.create(workflow)

            # Restore
            repo2 = WorkflowRepository(tmpdir)
            restored = repo2.get(workflow.workflow_id)

            assert restored.state == WorkflowState.COMPLETED
            assert restored.evidence_insight is not None
            assert restored.evidence_insight.insight_id == original_insight_id
            assert restored.evidence_insight.test_profile == "xss_reflection"

            print(f"  [RESTART] Post-insight restart: insight preserved with same ID")


class TestMixedProfilesUnderStress:
    """Test 4: Mixed XSS + SQLi profiles under various stress conditions."""

    def test_alternating_profiles_many_times(self):
        """Alternate XSS/SQLi test cases many times."""
        program = create_test_program()
        xss_hypothesis = create_xss_hypothesis("hyp-xss", program.program_id)
        sqli_hypothesis = create_sqli_hypothesis("hyp-sqli", program.program_id)

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        # 50 alternating pairs = 100 test cases
        test_cases = []
        for i in range(50):
            test_cases.append(create_xss_test_case(
                f"tc-xss-{i:03d}", program.program_id, xss_hypothesis.hypothesis_id,
                parameter_name=f"xss_{i}"
            ))
            test_cases.append(create_sqli_test_case(
                f"tc-sqli-{i:03d}", program.program_id, sqli_hypothesis.hypothesis_id,
                parameter_name=f"sqli_{i}"
            ))

        workflow = create_workflow_at_executing(orchestrator, program, xss_hypothesis, test_cases)
        workflow = orchestrator._with_workflow_updates(workflow, hypotheses=[xss_hypothesis, sqli_hypothesis])
        workflow = approve_all_test_cases(orchestrator, workflow, test_cases)
        workflow = orchestrator.execute_security_test_cases(workflow)

        assert workflow.state == WorkflowState.EVIDENCE_COLLECTED
        assert len(workflow.test_case_evidence_results) == 100

        xss_count = sum(1 for tc in test_cases if tc.test_case_id.startswith("tc-xss") 
                       and workflow.test_case_evidence_results[tc.test_case_id].status == EvidenceResultStatus.COMPLETED)
        sqli_count = sum(1 for tc in test_cases if tc.test_case_id.startswith("tc-sqli")
                        and workflow.test_case_evidence_results[tc.test_case_id].status == EvidenceResultStatus.COMPLETED)

        assert xss_count == 50
        assert sqli_count == 50

        print(f"  [MIXED-STRESS] 50 XSS + 50 SQLi alternating: all executed")

    def test_mixed_batch_sizes(self):
        """Vary batch sizes: 1, 5, 10, 25, 50 test cases."""
        program = create_test_program()
        xss_hypothesis = create_xss_hypothesis("hyp-xss", program.program_id)
        sqli_hypothesis = create_sqli_hypothesis("hyp-sqli", program.program_id)

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        batch_sizes = [1, 5, 10, 25, 50]

        for batch_size in batch_sizes:
            test_cases = []
            for i in range(batch_size):
                if i % 2 == 0:
                    test_cases.append(create_xss_test_case(
                        f"tc-xss-{i:03d}", program.program_id, xss_hypothesis.hypothesis_id,
                        parameter_name=f"xss_{i}"
                    ))
                else:
                    test_cases.append(create_sqli_test_case(
                        f"tc-sqli-{i:03d}", program.program_id, sqli_hypothesis.hypothesis_id,
                        parameter_name=f"sqli_{i}"
                    ))

            workflow = create_workflow_at_executing(orchestrator, program, xss_hypothesis, test_cases)
            workflow = orchestrator._with_workflow_updates(workflow, hypotheses=[xss_hypothesis, sqli_hypothesis])
            workflow = approve_all_test_cases(orchestrator, workflow, test_cases)
            workflow = orchestrator.execute_security_test_cases(workflow)

            assert workflow.state == WorkflowState.EVIDENCE_COLLECTED
            assert len(workflow.test_case_evidence_results) == batch_size

        print(f"  [MIXED-STRESS] Batch sizes [1,5,10,25,50]: all successful")

    def test_many_hypotheses_many_test_cases(self):
        """Many hypotheses (10) each with many test cases (10) = 100 total."""
        program = create_test_program()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        # Create 10 hypotheses (5 XSS, 5 SQLi)
        hypotheses = []
        for i in range(5):
            hypotheses.append(create_xss_hypothesis(f"hyp-xss-{i}", program.program_id))
            hypotheses.append(create_sqli_hypothesis(f"hyp-sqli-{i}", program.program_id))

        # 10 test cases per hypothesis
        all_test_cases = []
        for i, hyp in enumerate(hypotheses):
            profile = "xss_reflection" if "xss" in hyp.hypothesis_id else "sqli_error_based"
            for j in range(10):
                if profile == "xss_reflection":
                    all_test_cases.append(create_xss_test_case(
                        f"tc-{i:02d}-{j:02d}", program.program_id, hyp.hypothesis_id,
                        parameter_name=f"param_{j}"
                    ))
                else:
                    all_test_cases.append(create_sqli_test_case(
                        f"tc-{i:02d}-{j:02d}", program.program_id, hyp.hypothesis_id,
                        parameter_name=f"param_{j}"
                    ))

        workflow = create_workflow_at_executing(orchestrator, program, hypotheses[0], all_test_cases)
        workflow = orchestrator._with_workflow_updates(workflow, hypotheses=hypotheses)
        workflow = approve_all_test_cases(orchestrator, workflow, all_test_cases)
        workflow = orchestrator.execute_security_test_cases(workflow)

        assert workflow.state == WorkflowState.EVIDENCE_COLLECTED
        assert len(workflow.test_case_evidence_results) == 100

        workflow = orchestrator.assess_vulnerabilities(workflow)
        assert len(workflow.vulnerability_assessments) == 10  # One per hypothesis

        workflow = orchestrator.generate_evidence_insight(workflow)
        assert workflow.state == WorkflowState.COMPLETED

        print(f"  [MIXED-STRESS] 10 hypotheses x 10 test cases = 100: all successful")


class TestConcurrentWorkflowSimulation:
    """Test 5: Simulate concurrent workflows (sequential but independent)."""

    def test_10_independent_workflows_same_program(self):
        """10 independent workflows for same program - all complete correctly."""
        program = create_test_program()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        workflow_results = []
        for wf_idx in range(10):
            hypothesis = create_xss_hypothesis(f"hyp-{wf_idx}", program.program_id)
            test_cases = [
                create_xss_test_case(f"tc-{wf_idx}-{i:03d}", program.program_id, hypothesis.hypothesis_id)
                for i in range(5)
            ]

            workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
            workflow = approve_all_test_cases(orchestrator, workflow, test_cases)
            workflow = execute_full_workflow(orchestrator, workflow, test_cases, [hypothesis])

            assert workflow.state == WorkflowState.COMPLETED
            assert len(workflow.test_case_evidence_results) == 5
            workflow_results.append(workflow)

        # Verify all workflows have unique IDs and correct state
        workflow_ids = {w.workflow_id for w in workflow_results}
        assert len(workflow_ids) == 10

        print(f"  [CONCURRENT] 10 independent workflows: all completed")

    def test_10_independent_workflows_different_programs(self):
        """10 independent workflows for 10 different programs - all complete."""
        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        workflow_results = []
        for wf_idx in range(10):
            program = create_test_program(program_id=f"program-{wf_idx}", in_scope_domains=[f"example{wf_idx}.com"])
            hypothesis = create_xss_hypothesis(f"hyp-{wf_idx}", program.program_id)
            test_cases = [
                create_xss_test_case(f"tc-{wf_idx}-{i:03d}", program.program_id, hypothesis.hypothesis_id)
                for i in range(3)
            ]

            workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
            workflow = approve_all_test_cases(orchestrator, workflow, test_cases)
            workflow = execute_full_workflow(orchestrator, workflow, test_cases, [hypothesis])

            assert workflow.state == WorkflowState.COMPLETED
            assert len(workflow.test_case_evidence_results) == 3
            workflow_results.append(workflow)

        # Verify all workflows have unique IDs and correct program IDs
        workflow_ids = {w.workflow_id for w in workflow_results}
        assert len(workflow_ids) == 10

        for w in workflow_results:
            assert w.program.program_id.startswith("program-")

        print(f"  [CONCURRENT] 10 workflows x 10 programs: all completed")


class TestEdgeCaseReliability:
    """Test 6: Edge cases and error conditions."""

    def test_empty_test_case_batch(self):
        """Workflow with no test cases - should handle gracefully."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        workflow = create_workflow_at_executing(orchestrator, program, hypothesis, [])
        # Empty test cases - execute_security_test_cases should fail
        with pytest.raises(ValueError, match="no security_test_cases in workflow"):
            orchestrator.execute_security_test_cases(workflow)

        print(f"  [EDGE] Empty batch: correctly rejected")

    def test_all_test_cases_rejected(self):
        """All test cases rejected - execution produces BLOCKED results."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        test_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(3)
        ]

        workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)

        # Reject all
        for tc in test_cases:
            workflow = orchestrator.reject_security_test_case(workflow, tc.test_case_id, "reviewer", "rejected")

        # Verify rejected
        for tc in test_cases:
            assert workflow.test_case_decisions[tc.test_case_id].decision == DecisionType.REJECTED

        # Execute - should produce BLOCKED results for all rejected test cases
        workflow = orchestrator.execute_security_test_cases(workflow)
        assert workflow.state == WorkflowState.EVIDENCE_COLLECTED
        assert len(workflow.test_case_evidence_results) == 3

        # All should be BLOCKED
        blocked_count = 0
        for tc in test_cases:
            result = workflow.test_case_evidence_results.get(tc.test_case_id)
            assert result is not None
            assert result.status == EvidenceResultStatus.BLOCKED
            blocked_count += 1

        assert blocked_count == 3

        print(f"  [EDGE] All rejected: {blocked_count} BLOCKED results")

    def test_mixed_approved_rejected_test_cases(self):
        """Some approved, some rejected - only approved execute to COMPLETED."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        test_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(5)
        ]

        workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)

        # Approve first 3, reject last 2
        for tc in test_cases[:3]:
            workflow = orchestrator.approve_security_test_case(workflow, tc.test_case_id, "reviewer", "approved")
        for tc in test_cases[3:]:
            workflow = orchestrator.reject_security_test_case(workflow, tc.test_case_id, "reviewer", "rejected")

        # Execute
        workflow = orchestrator.execute_security_test_cases(workflow)
        assert workflow.state == WorkflowState.EVIDENCE_COLLECTED

        # Check results - approved should be COMPLETED, rejected should be BLOCKED
        completed_count = 0
        blocked_count = 0
        for tc in test_cases:
            result = workflow.test_case_evidence_results.get(tc.test_case_id)
            if result:
                if result.status == EvidenceResultStatus.COMPLETED:
                    completed_count += 1
                elif result.status == EvidenceResultStatus.BLOCKED:
                    blocked_count += 1

        # Approved = 3 completed, Rejected = 2 blocked
        assert completed_count == 3
        assert blocked_count == 2

        print(f"  [EDGE] Mixed approved/rejected: {completed_count} completed, {blocked_count} blocked")


class TestLongRunningWorkflowStability:
    """Test 7: Long-running workflow stability."""

    def test_workflow_with_many_state_transitions(self):
        """Workflow going through many state transitions remains stable."""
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

        # Execute -> Assess -> Insight -> (reset to EXECUTING) -> Execute -> Assess -> Insight
        for cycle in range(3):
            # Reset to EXECUTING before each execution (except first iteration which starts at EXECUTING)
            if cycle > 0:
                workflow = orchestrator._with_workflow_updates(
                    workflow,
                    state=WorkflowState.EXECUTING,
                )
            workflow = orchestrator.execute_security_test_cases(workflow)
            workflow = orchestrator.assess_vulnerabilities(workflow)
            workflow = orchestrator.generate_evidence_insight(workflow)

            assert workflow.state == WorkflowState.COMPLETED

            # Add new test cases and reset to EXECUTING
            new_tc = create_xss_test_case(f"tc-new-{cycle}", program.program_id, hypothesis.hypothesis_id)
            workflow = orchestrator._with_workflow_updates(
                workflow,
                security_test_cases=workflow.security_test_cases + [new_tc],
                state=WorkflowState.EXECUTING,
            )
            workflow = orchestrator.approve_security_test_case(workflow, new_tc.test_case_id, "reviewer", "new")
            # Execute again
            workflow = orchestrator.execute_security_test_cases(workflow)

        # Final assessment
        workflow = orchestrator.assess_vulnerabilities(workflow)
        workflow = orchestrator.generate_evidence_insight(workflow)

        assert workflow.state == WorkflowState.COMPLETED
        assert len(workflow.test_case_evidence_results) == 8  # 5 + 3 new
        assert len(workflow.vulnerability_assessments) >= 1

        print(f"  [STABILITY] 3 execution cycles + 3 new cases: stable")


class TestDeterminismUnderScale:
    """Test 8: Determinism verification at scale."""

    def test_100_identical_workflows_produce_identical_results(self):
        """100 identical workflows produce identical outputs (excluding workflow_id)."""
        program = create_test_program()
        hypothesis = create_xss_hypothesis()

        det_adapter = create_deterministic_adapter(scenario="A_STRONG_XSS", multi_param_mode=True)
        orchestrator = make_orchestrator_with_mocks([det_adapter])

        test_cases = [
            create_xss_test_case(f"tc-xss-{i:03d}", program.program_id, hypothesis.hypothesis_id)
            for i in range(5)
        ]

        workflow_json_outputs = []
        for run in range(100):
            workflow = create_workflow_at_executing(orchestrator, program, hypothesis, test_cases)
            workflow = approve_all_test_cases(orchestrator, workflow, test_cases)
            workflow = execute_full_workflow(orchestrator, workflow, test_cases, [hypothesis])

            # Serialize full workflow state excluding workflow_id
            workflow_json = workflow_json_without_id(workflow)
            workflow_json_outputs.append(workflow_json)

        # All 100 must be identical (excluding workflow_id)
        first = workflow_json_outputs[0]
        for i, wf_json in enumerate(workflow_json_outputs[1:], 1):
            assert wf_json == first, f"Run {i} differs from run 0"

        print(f"  [DETERMINISM-SCALE] 100 workflows: identical (excluding workflow_id)")


# =============================================================================
# Run all tests with pytest
# =============================================================================

if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])