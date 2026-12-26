"""Phase 12 Step 1 Tests: Minimum Production Safety Hardening.

Tests for the two surgical changes:
1. Analyzer exception containment
2. Final runtime scope validation
"""

from __future__ import annotations

import pytest
from typing import List, Optional
from unittest.mock import Mock, patch

# Import profiles to ensure they're registered
from agent import xss_reflection_profile  # noqa: F401
from agent import sqli_error_based_profile  # noqa: F401

from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
from agent.controlled_execution import (
    ControlledResearchRequest,
    ControlledOperationCategory,
    ControlledExecutionGate,
    ExecutionValidationResult,
)
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.research_planning import EvidenceReference, EvidenceType
from agent.vulnerability_profile import VulnerabilityProfileRegistry
from agent.vulnerability_intelligence import VulnerabilityCategory
from scope_validator import ScopeValidator, AuthorizationResult
from models.scope import Scope, ScopeAsset, AssetType
from agent.approval_gate import DecisionType, AuthorizationDecision
from ingestion.transport import PROVENANCE_TOKEN_FACTORY, ProvenanceClassification


# =============================================================================
# Test Helpers
# =============================================================================

def create_mock_request(
    request_id: str = "req-test",
    program_id: str = "prog-1",
    url: str = "https://example.com/test",
    test_profile: Optional[str] = "xss_reflection",
    parameter_binding: Optional[dict] = None,
    evidence_references: Optional[List[EvidenceReference]] = None,
    provenance_token: Optional[object] = None,
) -> ControlledResearchRequest:
    """Create a test ControlledResearchRequest."""
    if evidence_references is None:
        evidence_references = [
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value=url,
                program_id=program_id,
            )
        ]
    
    test_parameters = {"check_type": "http_get_evidence", "target_url": url}
    if test_profile:
        test_parameters["test_profile"] = test_profile
    if parameter_binding:
        test_parameters["parameter_binding"] = parameter_binding
    
    if provenance_token is None:
        provenance_token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-phase12")
    
    return ControlledResearchRequest(
        request_id=request_id,
        bounded_plan_id="plan-1",
        program_id=program_id,
        decision="approved",
        reviewer="tester",
        decision_rationale="Test",
        authorization_decision="authorized",
        authorization_rationale="Test",
        title="Test",
        description="Test",
        category="test",
        priority="high",
        rationale="Test",
        evidence_references=evidence_references,
        authorized_scope_summary="https://example.com",
        applicable_restrictions=[],
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="Test",
        test_parameters=test_parameters,
        provenance_token=provenance_token,
    )


def create_adapter_with_scope(program_id: str = "prog-1", in_scope_domains: Optional[List[str]] = None) -> HttpGetEvidenceAdapter:
    """Create HttpGetEvidenceAdapter with scope validator loaded."""
    scope_validator = ScopeValidator()
    scope_validator.load_scope_from_dict(program_id, {
        "program_id": program_id,
        "in_scope": [
            {"value": d, "asset_type": "domain", "description": ""} 
            for d in (in_scope_domains or ["example.com", "api.example.com"])
        ],
        "out_of_scope": [],
        "allowed_types": [],
    })
    return HttpGetEvidenceAdapter(scope_validator=scope_validator)


def create_xss_profile_with_exception():
    """Create an XSS profile whose analyzer raises an exception."""
    from agent.vulnerability_profile import VulnerabilityProfile
    from agent.controlled_execution import ControlledOperationCategory
    from agent.vulnerability_intelligence import VulnerabilityCategory
    from typing import Callable, Any, Dict, List, Optional
    
    def failing_analyzer(response_body: str, test_marker: str):
        raise ValueError("Simulated analyzer failure")
    
    def format_observation(observation: Any) -> str:
        return "ReflectionObservation: reflected=true"
    
    def parse_observation(evidence_str: str) -> Optional[Dict[str, Any]]:
        return {}
    
    # Other required callables
    def validate_test_case(*args, **kwargs):
        pass
    
    def build_expected_evidence(marker: str) -> List[str]:
        return []
    
    def build_expected_patterns(marker: str) -> List[str]:
        return []
    
    def extract_ai_context(insight: Any) -> Optional[Dict[str, Any]]:
        return None
    
    def filter_relevant_insights(insights: List[Any]) -> List[Any]:
        return []
    
    def check_parameter_relevance(hypothesis: Any, params: Dict[str, Any]) -> bool:
        return True
    
    profile = VulnerabilityProfile(
        profile_id="xss_reflection_failing",
        display_name="XSS Reflection (Failing)",
        supported_operation_categories=frozenset([ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK]),
        supported_hypothesis_categories=frozenset([VulnerabilityCategory.POTENTIAL_XSS_INDICATOR]),
        evidence_analyzer=failing_analyzer,
        format_observation=format_observation,
        parse_observation=parse_observation,
        validate_test_case=validate_test_case,
        build_expected_evidence=build_expected_evidence,
        build_expected_patterns=build_expected_patterns,
        extract_ai_context=extract_ai_context,
        filter_relevant_insights=filter_relevant_insights,
        check_parameter_relevance=check_parameter_relevance,
    )
    return profile


# =============================================================================
# Test Class: CHANGE 1 - Exception Containment
# =============================================================================

class TestAnalyzerExceptionContainment:
    """Tests for CHANGE 1: Profile analyzer exceptions must not crash adapter/workflow."""
    
    def test_analyzer_exception_does_not_crash_adapter(self):
        """Analyzer exception should be caught, adapter returns FAILED result."""
        # Clear registry and register failing profile
        VulnerabilityProfileRegistry.clear()
        failing_profile = create_xss_profile_with_exception()
        VulnerabilityProfileRegistry.register(failing_profile)
        # Also register normal profiles for other tests
        VulnerabilityProfileRegistry.register(xss_reflection_profile.XSS_REFLECTION_PROFILE)
        VulnerabilityProfileRegistry.register(sqli_error_based_profile.SQLI_ERROR_BASED_PROFILE)
        
        try:
            adapter = create_adapter_with_scope()
            
            # Create mock request with failing profile
            request = create_mock_request(
                test_profile="xss_reflection_failing",
                parameter_binding={
                    "discovered_parameter_id": "param-1",
                    "parameter_name": "q",
                    "location": "query",
                    "source_url": "https://example.com/test",
                    "test_value": "bbh_test_marker",
                }
            )
            
            # This should NOT raise an exception
            # We'll use a mock that simulates successful HTTP but then analyzer fails
            with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
                mock_response = Mock()
                mock_response.status_code = 200
                mock_response.headers = {"Content-Type": "text/html"}
                mock_response.iter_content.return_value = [b"<html>test</html>"]
                mock_get.return_value = mock_response
                
                result, _ = adapter.collect_evidence(request)
            
            # Adapter should not crash - should return a result
            assert result is not None
            assert isinstance(result, EvidenceResult)
            
        finally:
            VulnerabilityProfileRegistry.clear()
            # Re-register normal XSS profile for other tests
            VulnerabilityProfileRegistry.register(xss_reflection_profile.XSS_REFLECTION_PROFILE)
            VulnerabilityProfileRegistry.register(sqli_error_based_profile.SQLI_ERROR_BASED_PROFILE)
    
    def test_analyzer_exception_produces_failed_result(self):
        """Analyzer exception should produce FAILED status, not COMPLETED."""
        VulnerabilityProfileRegistry.clear()
        failing_profile = create_xss_profile_with_exception()
        VulnerabilityProfileRegistry.register(failing_profile)
        VulnerabilityProfileRegistry.register(xss_reflection_profile.XSS_REFLECTION_PROFILE)
        VulnerabilityProfileRegistry.register(sqli_error_based_profile.SQLI_ERROR_BASED_PROFILE)
        
        try:
            adapter = create_adapter_with_scope()
            
            request = create_mock_request(
                test_profile="xss_reflection_failing",
                parameter_binding={
                    "discovered_parameter_id": "param-1",
                    "parameter_name": "q",
                    "location": "query",
                    "source_url": "https://example.com/test",
                    "test_value": "bbh_test_marker",
                }
            )
            
            with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
                mock_response = Mock()
                mock_response.status_code = 200
                mock_response.headers = {"Content-Type": "text/html"}
                mock_response.iter_content.return_value = [b"<html>test</html>"]
                mock_get.return_value = mock_response
                
                result, _ = adapter.collect_evidence(request)
            
            # Should be FAILED, not COMPLETED
            assert result.status == EvidenceResultStatus.FAILED
            assert "Profile analysis failed" in result.status_rationale
            assert "ValueError" in result.status_rationale
            assert "Simulated analyzer failure" in result.status_rationale
            
        finally:
            VulnerabilityProfileRegistry.clear()
            VulnerabilityProfileRegistry.register(xss_reflection_profile.XSS_REFLECTION_PROFILE)
            VulnerabilityProfileRegistry.register(sqli_error_based_profile.SQLI_ERROR_BASED_PROFILE)
    
    def test_analyzer_exception_preserves_provenance(self):
        """FAILED result from analyzer exception must preserve all provenance."""
        VulnerabilityProfileRegistry.clear()
        failing_profile = create_xss_profile_with_exception()
        VulnerabilityProfileRegistry.register(failing_profile)
        VulnerabilityProfileRegistry.register(xss_reflection_profile.XSS_REFLECTION_PROFILE)
        VulnerabilityProfileRegistry.register(sqli_error_based_profile.SQLI_ERROR_BASED_PROFILE)
        
        try:
            adapter = create_adapter_with_scope(program_id="prog-prov")
            
            request = create_mock_request(
                request_id="req-prov-test",
                program_id="prog-prov",
                test_profile="xss_reflection_failing",
                parameter_binding={
                    "discovered_parameter_id": "param-1",
                    "parameter_name": "q",
                    "location": "query",
                    "source_url": "https://example.com/test",
                    "test_value": "bbh_test_marker",
                }
            )
            
            with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
                mock_response = Mock()
                mock_response.status_code = 200
                mock_response.headers = {"Content-Type": "text/html"}
                mock_response.iter_content.return_value = [b"<html>test</html>"]
                mock_get.return_value = mock_response
                
                result, _ = adapter.collect_evidence(request)
            
            # Verify provenance preserved
            assert result.controlled_request_id == "req-prov-test"
            assert result.bounded_plan_id == "plan-1"
            assert result.program_id == "prog-prov"
            assert result.operation_category == ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK
            assert result.decision == "approved"
            assert result.reviewer == "tester"
            assert result.authorization_decision == "authorized"
            assert result.title == "Test"
            assert result.authorized_scope_summary == "https://example.com"
            assert len(result.evidence_references) == 1
            
        finally:
            VulnerabilityProfileRegistry.clear()
            VulnerabilityProfileRegistry.register(xss_reflection_profile.XSS_REFLECTION_PROFILE)
            VulnerabilityProfileRegistry.register(sqli_error_based_profile.SQLI_ERROR_BASED_PROFILE)
    
    def test_analyzer_exception_preserves_request_identity(self):
        """FAILED result must preserve request_id linkage."""
        VulnerabilityProfileRegistry.clear()
        failing_profile = create_xss_profile_with_exception()
        VulnerabilityProfileRegistry.register(failing_profile)
        VulnerabilityProfileRegistry.register(xss_reflection_profile.XSS_REFLECTION_PROFILE)
        VulnerabilityProfileRegistry.register(sqli_error_based_profile.SQLI_ERROR_BASED_PROFILE)
        
        try:
            adapter = create_adapter_with_scope()
            
            request = create_mock_request(
                request_id="req-identity-123",
                test_profile="xss_reflection_failing",
                parameter_binding={
                    "discovered_parameter_id": "param-1",
                    "parameter_name": "q",
                    "location": "query",
                    "source_url": "https://example.com/test",
                    "test_value": "bbh_test_marker",
                }
            )
            
            with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
                mock_response = Mock()
                mock_response.status_code = 200
                mock_response.headers = {"Content-Type": "text/html"}
                mock_response.iter_content.return_value = [b"<html>test</html>"]
                mock_get.return_value = mock_response
                
                result, _ = adapter.collect_evidence(request)
            
            # Result ID should be deterministic from request_id
            assert result.result_id == "res-req-identity-123-http_get_evidence_check"
            assert result.controlled_request_id == "req-identity-123"
            
        finally:
            VulnerabilityProfileRegistry.clear()
            VulnerabilityProfileRegistry.register(xss_reflection_profile.XSS_REFLECTION_PROFILE)
            VulnerabilityProfileRegistry.register(sqli_error_based_profile.SQLI_ERROR_BASED_PROFILE)
    
    def test_analyzer_exception_never_fabricates_evidence(self):
        """Analyzer exception must not add fabricated evidence to evidence_collected."""
        VulnerabilityProfileRegistry.clear()
        failing_profile = create_xss_profile_with_exception()
        VulnerabilityProfileRegistry.register(failing_profile)
        VulnerabilityProfileRegistry.register(xss_reflection_profile.XSS_REFLECTION_PROFILE)
        VulnerabilityProfileRegistry.register(sqli_error_based_profile.SQLI_ERROR_BASED_PROFILE)
        
        try:
            adapter = create_adapter_with_scope()
            
            request = create_mock_request(
                test_profile="xss_reflection_failing",
                parameter_binding={
                    "discovered_parameter_id": "param-1",
                    "parameter_name": "q",
                    "location": "query",
                    "source_url": "https://example.com/test",
                    "test_value": "bbh_test_marker",
                }
            )
            
            with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
                mock_response = Mock()
                mock_response.status_code = 200
                mock_response.headers = {"Content-Type": "text/html"}
                mock_response.iter_content.return_value = [b"<html>test</html>"]
                mock_get.return_value = mock_response
                
                result, _ = adapter.collect_evidence(request)
            
            # Should NOT contain fabricated reflection evidence
            reflection_evidence = [e for e in result.evidence_collected if "ReflectionObservation" in e]
            assert len(reflection_evidence) == 0
            
            # Should contain the diagnostic message instead
            diagnostic_evidence = [e for e in result.evidence_collected if "Profile analysis failed" in e]
            assert len(diagnostic_evidence) == 1
            assert "ValueError" in diagnostic_evidence[0]
            assert "Simulated analyzer failure" in diagnostic_evidence[0]
            
        finally:
            VulnerabilityProfileRegistry.clear()
            VulnerabilityProfileRegistry.register(xss_reflection_profile.XSS_REFLECTION_PROFILE)
            VulnerabilityProfileRegistry.register(sqli_error_based_profile.SQLI_ERROR_BASED_PROFILE)
    
    def test_analyzer_exception_does_not_crash_workflow(self):
        """Full workflow should not crash when analyzer fails."""
        VulnerabilityProfileRegistry.clear()
        failing_profile = create_xss_profile_with_exception()
        VulnerabilityProfileRegistry.register(failing_profile)
        
        try:
            from agent.workflow_orchestration import WorkflowOrchestrator
            from agent.controlled_evidence import ControlledEvidenceExecutor
            from agent.approval_gate import AuthorizationGate
            from models.program import Program, Platform, ProgramStatus, RewardInfo
            
            # Create mock auth gate
            mock_auth_gate = Mock(spec=AuthorizationGate)
            mock_auth_gate.authorize.return_value = AuthorizationDecision.AUTHORIZED
            
            # Create adapter with scope loaded
            adapter = create_adapter_with_scope(program_id="prog-workflow")
            
            orchestrator = WorkflowOrchestrator(
                authorization_gate=mock_auth_gate,
                evidence_executor=ControlledEvidenceExecutor(adapters=[adapter]),
            )
            
            # Create minimal program
            program = Program(
                program_id="prog-workflow",
                name="Test",
                platform=Platform.BUGCROWD,
                status=ProgramStatus.ACTIVE,
                url="https://bugcrowd.com/test",
                scope=Scope(
                    program_id="prog-workflow",
                    in_scope=[ScopeAsset(value="example.com", asset_type=AssetType.DOMAIN, description="")],
                    out_of_scope=[],
                ),
                restrictions=[],
                reward=RewardInfo(min_reward=100, max_reward=5000, currency="USD", has_bounty=True),
            )
            
            # Advance workflow to EXECUTING state
            workflow = orchestrator.create_workflow(
                program, 
                generate_recommendation=True, 
                run_analysis=True,
                provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-phase12-workflow")
            )
            workflow = orchestrator.plan_research_tasks(workflow)
            workflow = orchestrator.await_human_approval(workflow)
            
            task = workflow.research_tasks[0]
            workflow = orchestrator.record_human_decision(
                workflow,
                task_id=task.task_id,
                decision=DecisionType.APPROVED,
                reviewer="human-reviewer",
                rationale="In scope"
            )
            
            workflow = orchestrator.authorize_task(workflow)
            
            # Add failing test case - use V6.1 style with task_id set to approved task
            # This avoids needing per-test-case approval
            from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
            tc = SecurityTestCase(
                test_case_id="tc-fail",
                program_id="prog-workflow",
                hypothesis_id="hyp-1",
                operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
                test_objective="Test",
                test_parameters={
                    "check_type": "http_get_evidence",
                    "target_url": "https://example.com/test",
                    "parameter_binding": {
                        "discovered_parameter_id": "param-1",
                        "parameter_name": "q",
                        "location": "query",
                        "source_url": "https://example.com/test",
                        "test_value": "bbh_test_marker",
                    },
                    "test_profile": "xss_reflection_failing",
                },
                authorized_scope_summary="https://example.com",
                applicable_restrictions=[],
                evidence_references=[
                    EvidenceReference(
                        evidence_type=EvidenceType.SOURCE_FACT,
                        source_field="url",
                        source_value="https://example.com/test",
                        program_id="prog-workflow",
                    )
                ],
                validation_status=TestCaseValidationStatus.VALID,
                validation_rationale="Valid",
                task_id=task.task_id,  # Use the approved task's ID for V6.1 approval path
            )
            
            workflow = orchestrator._with_workflow_updates(
                workflow,
                security_test_cases=workflow.security_test_cases + [tc],
            )
            
            # Execute - should not crash
            with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
                mock_response = Mock()
                mock_response.status_code = 200
                mock_response.headers = {"Content-Type": "text/html"}
                mock_response.iter_content.return_value = [b"<html>test</html>"]
                mock_get.return_value = mock_response
                
                workflow = orchestrator.execute_security_test_cases(workflow)
            
            # Workflow should be in EVIDENCE_COLLECTED, not crashed
            assert workflow.state.value == "evidence_collected"
            
            tc_result = workflow.test_case_evidence_results.get("tc-fail")
            
            assert tc_result is not None
            assert tc_result.status == EvidenceResultStatus.FAILED
            assert "Profile analysis failed" in tc_result.status_rationale
            
        finally:
            VulnerabilityProfileRegistry.clear()
            VulnerabilityProfileRegistry.register(xss_reflection_profile.XSS_REFLECTION_PROFILE)
            VulnerabilityProfileRegistry.register(sqli_error_based_profile.SQLI_ERROR_BASED_PROFILE)


# =============================================================================
# Test Class: CHANGE 2 - Final Runtime Scope Validation
# =============================================================================

class TestFinalRuntimeScopeValidation:
    """Tests for CHANGE 2: Final runtime scope validation after parameter binding."""
    
    def setup_method(self):
        """Setup scope validator with test scope."""
        self.scope_validator = ScopeValidator()
        self.scope_validator.load_scope_from_dict("prog-1", {
            "program_id": "prog-1",
            "in_scope": [
                {"value": "example.com", "asset_type": "domain", "description": ""},
                {"value": "api.example.com", "asset_type": "domain", "description": ""},
            ],
            "out_of_scope": [
                {"value": "evil.com", "asset_type": "domain", "description": ""},
            ],
            "allowed_types": [],
        })
    
    def test_out_of_scope_final_url_blocked_before_http_request(self):
        """Out-of-scope final URL hostname after parameter binding should be BLOCKED."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        # Base URL is in scope, but parameter binding creates URL with out-of-scope hostname
        # Use a parameter that changes the hostname (e.g., via URL manipulation)
        # For this test, we test that a URL with evil.com hostname is blocked
        request = create_mock_request(
            url="https://evil.com/test",  # Out-of-scope hostname
            test_profile="xss_reflection",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "q",
                "location": "query",
                "source_url": "https://evil.com/test",
                "test_value": "bbh_test_marker",
            }
        )
        
        # The adapter should NOT make an HTTP request - it should validate scope first
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            result, _ = adapter.collect_evidence(request)
            
            # HTTP request should NEVER be called
            mock_get.assert_not_called()
        
        # Should be BLOCKED
        assert result.status == EvidenceResultStatus.BLOCKED
        assert "not authorized" in result.status_rationale
        assert "evil.com" in result.status_rationale
    
    def test_out_of_scope_final_url_zero_http_requests(self):
        """Out-of-scope final URL must cause ZERO HTTP requests."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        request = create_mock_request(
            url="https://evil.com/item",
            test_profile="xss_reflection",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "callback",
                "location": "query",
                "source_url": "https://evil.com/item",
                "test_value": "bbh_test_marker",
            }
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            result, _ = adapter.collect_evidence(request)
            mock_get.assert_not_called()
        
        assert result.status == EvidenceResultStatus.BLOCKED
    
    def test_in_scope_final_url_continues_normally(self):
        """Valid in-scope final URL should work normally."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        request = create_mock_request(
            url="https://example.com/search",
            test_profile="xss_reflection",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "q",
                "location": "query",
                "source_url": "https://example.com/search",
                "test_value": "bbh_test_marker",
            }
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.headers = {"Content-Type": "text/html"}
            mock_response.iter_content.return_value = [b"<html>test</html>"]
            mock_get.return_value = mock_response
            
            result, _ = adapter.collect_evidence(request)
            
            # HTTP request SHOULD be called
            mock_get.assert_called_once()
            call_args = mock_get.call_args
            assert "https://example.com/search" in call_args[0][0]
        
        assert result.status == EvidenceResultStatus.COMPLETED
        assert "GET https://example.com/search" in result.evidence_collected[0]
    
    def test_in_scope_subdomain_works(self):
        """In-scope subdomain should work."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        request = create_mock_request(
            url="https://api.example.com/search",
            test_profile="xss_reflection",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "q",
                "location": "query",
                "source_url": "https://api.example.com/search",
                "test_value": "bbh_test_marker",
            }
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.headers = {"Content-Type": "text/html"}
            mock_response.iter_content.return_value = [b"<html>test</html>"]
            mock_get.return_value = mock_response
            
            result, _ = adapter.collect_evidence(request)
            mock_get.assert_called_once()
        
        assert result.status == EvidenceResultStatus.COMPLETED
    
    def test_no_parameter_binding_validates_original_url(self):
        """Without parameter binding, original URL hostname should be validated."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        # Base URL is in scope - should work
        request = create_mock_request(
            url="https://example.com/test",
            test_profile="xss_reflection",
            parameter_binding=None,  # No binding
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.headers = {"Content-Type": "text/html"}
            mock_response.iter_content.return_value = [b"<html>test</html>"]
            mock_get.return_value = mock_response
            
            result, _ = adapter.collect_evidence(request)
            mock_get.assert_called_once()
        
        assert result.status == EvidenceResultStatus.COMPLETED
        
        # Now test with out-of-scope base URL
        request_oos = create_mock_request(
            url="https://evil.com/test",  # Out of scope hostname
            test_profile="xss_reflection",
            parameter_binding=None,
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            result, _ = adapter.collect_evidence(request_oos)
            mock_get.assert_not_called()
        
        assert result.status == EvidenceResultStatus.BLOCKED
        assert "not authorized" in result.status_rationale


# =============================================================================
# Test Class: Regression - Existing Behavior Preserved
# =============================================================================

class TestExistingBehaviorPreserved:
    """Tests to verify existing XSS and SQLi behavior remains unchanged."""
    
    def setup_method(self):
        """Setup scope validator."""
        self.scope_validator = ScopeValidator()
        self.scope_validator.load_scope_from_dict("prog-1", {
            "program_id": "prog-1",
            "in_scope": [
                {"value": "example.com", "asset_type": "domain", "description": ""},
            ],
            "out_of_scope": [],
            "allowed_types": [],
        })
    
    def test_xss_reflection_profile_unchanged(self):
        """XSS reflection profile should work as before."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        request = create_mock_request(
            test_profile="xss_reflection",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "q",
                "location": "query",
                "source_url": "https://example.com/search",
                "test_value": "bbh_test_marker_strong123",
            }
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.headers = {"Content-Type": "text/html"}
            mock_response.iter_content.return_value = [b'<input value="bbh_test_marker_strong123">']
            mock_get.return_value = mock_response
            
            result, _ = adapter.collect_evidence(request)
        
        assert result.status == EvidenceResultStatus.COMPLETED
        # Should have reflection evidence
        reflection_evidence = [e for e in result.evidence_collected if "ReflectionObservation" in e]
        assert len(reflection_evidence) == 1
        assert "reflected=true" in reflection_evidence[0]
    
    def test_sqli_error_based_profile_unchanged(self):
        """SQLi error-based profile should work as before."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        request = create_mock_request(
            test_profile="sqli_error_based",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "id",
                "location": "query",
                "source_url": "https://example.com/item",
                "test_value": "bbh_test_marker_sqli_strong",
            }
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.headers = {"Content-Type": "text/html"}
            mock_response.iter_content.return_value = [b'You have an error in your SQL syntax near \'bbh_test_marker_sqli_strong\'']
            mock_get.return_value = mock_response
            
            result, _ = adapter.collect_evidence(request)
        
        assert result.status == EvidenceResultStatus.COMPLETED
        # Should have SQLi evidence
        sqli_evidence = [e for e in result.evidence_collected if "SQLErrorObservation" in e]
        assert len(sqli_evidence) == 1
        assert "indicator_detected=true" in sqli_evidence[0]
    
    def test_unknown_profile_still_fails_closed(self):
        """Unknown test_profile should fail closed (no profile found)."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        request = create_mock_request(
            test_profile="unknown_profile_xyz",
            parameter_binding={
                "discovered_parameter_id": "param-1",
                "parameter_name": "q",
                "location": "query",
                "source_url": "https://example.com/search",
                "test_value": "test",
            }
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.headers = {"Content-Type": "text/html"}
            mock_response.iter_content.return_value = [b"<html>test</html>"]
            mock_get.return_value = mock_response
            
            result, _ = adapter.collect_evidence(request)
        
        # Should complete successfully but WITHOUT profile evidence
        assert result.status == EvidenceResultStatus.COMPLETED
        reflection_evidence = [e for e in result.evidence_collected if "ReflectionObservation" in e or "SQLErrorObservation" in e]
        assert len(reflection_evidence) == 0
    
    def test_no_test_profile_works_normally(self):
        """Request without test_profile should work normally."""
        adapter = HttpGetEvidenceAdapter(scope_validator=self.scope_validator)
        
        request = create_mock_request(
            test_profile=None,
            parameter_binding=None,
        )
        
        with patch('agent.http_get_evidence_adapter.requests.get') as mock_get:
            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.headers = {"Content-Type": "text/html", "Server": "nginx"}
            mock_response.iter_content.return_value = [b"<html>test</html>"]
            mock_get.return_value = mock_response
            
            result, _ = adapter.collect_evidence(request)
        
        assert result.status == EvidenceResultStatus.COMPLETED
        assert "Server: nginx" in result.evidence_collected
        # No profile evidence
        reflection_evidence = [e for e in result.evidence_collected if "ReflectionObservation" in e or "SQLErrorObservation" in e]
        assert len(reflection_evidence) == 0


# =============================================================================
# Test Class: Approval/Authorization Boundaries
# =============================================================================

class TestApprovalAuthorizationBoundaries:
    """Verify approval remains separate from authorization."""
    
    def setup_method(self):
        self.scope_validator = ScopeValidator()
        self.scope_validator.load_scope_from_dict("prog-1", {
            "program_id": "prog-1",
            "in_scope": [{"value": "example.com", "asset_type": "domain", "description": ""}],
            "out_of_scope": [],
            "allowed_types": [],
        })
    
    def test_blocked_without_approval(self):
        """Request without approval should be blocked by gate, not adapter."""
        # The adapter doesn't check approval - it trusts the request
        # The ControlledExecutionGate validates approval
        gate = ControlledExecutionGate()
        
        request = create_mock_request(
            test_profile=None,
        )
        # Create new request with rejected decision (frozen dataclass)
        request = ControlledResearchRequest(
            request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            decision=DecisionType.REJECTED,  # Not approved
            reviewer=request.reviewer,
            decision_rationale=request.decision_rationale,
            authorization_decision=request.authorization_decision,
            authorization_rationale=request.authorization_rationale,
            title=request.title,
            description=request.description,
            category=request.category,
            priority=request.priority,
            rationale=request.rationale,
            evidence_references=request.evidence_references,
            authorized_scope_summary=request.authorized_scope_summary,
            applicable_restrictions=request.applicable_restrictions,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            test_parameters=request.test_parameters,
        )
        
        result = gate.validate_request(request)
        assert result == ExecutionValidationResult.MISSING_AUTHORIZATION
    
    def test_blocked_without_authorization(self):
        """Request without authorization should be blocked by gate."""
        gate = ControlledExecutionGate()
        
        request = create_mock_request(
            test_profile=None,
        )
        # Create new request without authorization
        request = ControlledResearchRequest(
            request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            decision=request.decision,
            reviewer=request.reviewer,
            decision_rationale=request.decision_rationale,
            authorization_decision=AuthorizationDecision.BLOCKED,
            authorization_rationale=request.authorization_rationale,
            title=request.title,
            description=request.description,
            category=request.category,
            priority=request.priority,
            rationale=request.rationale,
            evidence_references=request.evidence_references,
            authorized_scope_summary=request.authorized_scope_summary,
            applicable_restrictions=request.applicable_restrictions,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            test_parameters=request.test_parameters,
        )
        
        result = gate.validate_request(request)
        assert result == ExecutionValidationResult.UNAUTHORIZED_PLAN


if __name__ == "__main__":
    pytest.main([__file__, "-v"])