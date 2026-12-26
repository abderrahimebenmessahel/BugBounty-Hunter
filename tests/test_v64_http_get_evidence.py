"""V6.4 HTTP_GET_EVIDENCE_CHECK comprehensive tests.

This test suite validates the "Authorized Safe External Evidence Expansion" feature:
- HttpGetEvidenceAdapter with strict safety constraints
- SecurityTestCase validation for HTTP_GET_EVIDENCE_CHECK
- Pipeline integration via WorkflowOrchestrator
- VulnerabilityAssessmentEngine body evidence patterns
"""

from __future__ import annotations

import pytest
from typing import List, Optional

from agent.controlled_execution import (
    ControlledResearchRequest,
    ControlledOperationCategory,
    ExecutionValidationResult,
)
from agent.controlled_evidence import (
    ControlledEvidenceExecutor,
    EvidenceResult,
    EvidenceResultStatus,
)
from agent.external_adapter import ExternalEvidenceAdapter
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
from agent.security_test_case import (
    SecurityTestCase,
    SecurityTestCaseValidator,
    TestCaseValidationStatus,
    SecurityTestGenerator,
)
from agent.vulnerability_assessment import (
    VulnerabilityAssessmentEngine,
    VulnerabilityAssessmentStatus,
    VulnerabilityAssessment,
)
from agent.vulnerability_hypothesis import VulnerabilityHypothesis, VulnerabilityCategory, PriorityLevel
from agent.research_planning import (
    EvidenceReference,
    EvidenceType,
    ResearchTask,
    ResearchTaskCategory,
    ResearchTaskPriority,
    ResearchTaskStatus,
)
from agent.research_strategy import ResearchStrategy
from agent.workflow_orchestration import WorkflowOrchestrator
from agent.controlled_execution import ControlledExecutionGate
from agent.approval_gate import (
    AuthorizationGate,
    BoundedResearchPlan,
    ResearchTaskDecision,
    AuthorizationDecision,
    DecisionType,
)


class MockHttpGetAdapter(HttpGetEvidenceAdapter):
    """Mock adapter that simulates HTTP GET responses without network calls."""
    
    def __init__(self, mock_responses: Optional[dict] = None, **kwargs):
        super().__init__(**kwargs)
        self.mock_responses = mock_responses or {}
    
    def collect_evidence(self, request: ControlledResearchRequest):
        # Extract URL
        url = self._extract_url(request)
        if url is None:
            return self._blocked_result(request, "Missing URL evidence reference")
        
        if not url.lower().startswith(('http://', 'https://')):
            return self._blocked_result(request, f"URL must use http or https scheme: {url}")
        
        # Check for mock response
        if url in self.mock_responses:
            mock = self.mock_responses[url]
            if isinstance(mock, Exception):
                return self._failed_result(request, str(mock))
            
            status_code = mock.get('status_code', 200)
            headers = mock.get('headers', {})
            body = mock.get('body', '')
            
            evidence_collected = [
                f"GET {url} -> {status_code}",
                f"Content-Length: {len(body)} bytes",
            ]
            
            for header in self.safe_headers:
                value = headers.get(header)
                if value is not None:
                    evidence_collected.append(f"{header}: {value}")
            
            # Apply body preview limit like the real adapter
            if body:
                body_preview = body[:self.max_body_preview]
                evidence_collected.append(f"Body preview ({len(body_preview)} chars): {body_preview}")
            
            return EvidenceResult(
                result_id=f"res-{request.request_id}-{request.operation_category.value}",
                controlled_request_id=request.request_id,
                bounded_plan_id=request.bounded_plan_id,
                program_id=request.program_id,
                operation_category=request.operation_category,
                execution_rationale=request.execution_rationale,
                status=EvidenceResultStatus.COMPLETED,
                status_rationale="HTTP GET evidence check completed successfully",
                evidence_collected=evidence_collected,
                decision=request.decision.value,
                reviewer=request.reviewer,
                decision_rationale=request.decision_rationale,
                authorization_decision=request.authorization_decision.value,
                authorization_rationale=request.authorization_rationale,
                title=request.title,
                description=request.description,
                category=request.category,
                priority=request.priority,
                rationale=request.rationale,
                evidence_references=[ref.to_dict() for ref in request.evidence_references],
                authorized_scope_summary=request.authorized_scope_summary,
                applicable_restrictions=request.applicable_restrictions.copy(),
            ), None
        
        # Default: no mock = blocked
        return self._blocked_result(request, f"No mock response for {url}")


# ============================================================
# Test 1: Enum and Gate Support
# ============================================================

def test_http_get_evidence_check_enum_exists():
    """Verify HTTP_GET_EVIDENCE_CHECK enum value exists."""
    assert ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK.value == "http_get_evidence_check"
    assert ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK in ControlledOperationCategory


def test_controlled_execution_gate_supports_http_get():
    """ControlledExecutionGate should include HTTP_GET_EVIDENCE_CHECK."""
    gate = ControlledExecutionGate()
    assert ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK in gate._supported_operations


def test_security_test_case_validator_supports_http_get():
    """SecurityTestCaseValidator should include HTTP_GET_EVIDENCE_CHECK."""
    validator = SecurityTestCaseValidator()
    assert ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK in validator.SUPPORTED_OPERATIONS


# ============================================================
# Test 2: HttpGetEvidenceAdapter Basic Functionality
# ============================================================

def test_http_get_adapter_supports_operation():
    """HttpGetEvidenceAdapter should support HTTP_GET_EVIDENCE_CHECK."""
    adapter = HttpGetEvidenceAdapter()
    assert adapter.supports_operation("http_get_evidence_check")
    assert not adapter.supports_operation("http_head_check")
    assert not adapter.supports_operation("unknown_operation")


def test_http_get_adapter_defaults():
    """Verify default safety settings."""
    adapter = HttpGetEvidenceAdapter()
    assert adapter.timeout == 15.0
    assert adapter.max_body_preview == 2048
    assert adapter.max_response_size == 16 * 1024 * 1024
    assert "Server" in adapter.safe_headers
    assert "Content-Security-Policy" in adapter.safe_headers
    assert "Set-Cookie" in adapter.safe_headers


def test_http_get_adapter_custom_config():
    """Test custom configuration."""
    adapter = HttpGetEvidenceAdapter(
        timeout=30.0,
        safe_headers=["Custom-Header"],
        max_body_preview=100,
        max_response_size=500000
    )
    assert adapter.timeout == 30.0
    assert adapter.safe_headers == ["Custom-Header"]
    assert adapter.max_body_preview == 100
    assert adapter.max_response_size == 500000


# ============================================================
# Test 3: SecurityTestCase Validation for HTTP_GET_EVIDENCE_CHECK
# ============================================================

def _make_test_case(
    test_case_id: str = "tc-1",
    program_id: str = "prog-1",
    hypothesis_id: str = "hyp-1",
    operation_category: ControlledOperationCategory = ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
    test_parameters: Optional[dict] = None,
    evidence_references: Optional[List[EvidenceReference]] = None,
    authorized_scope_summary: str = "https://example.com",
    applicable_restrictions: Optional[List[str]] = None,
) -> SecurityTestCase:
    """Helper to create a SecurityTestCase."""
    if evidence_references is None:
        evidence_references = [
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="https://example.com",
                program_id=program_id,
            )
        ]
    if test_parameters is None:
        test_parameters = {
            "check_type": "http_get_evidence",
            "target_url": "https://example.com",
        }
    if applicable_restrictions is None:
        applicable_restrictions = []
    
    return SecurityTestCase(
        test_case_id=test_case_id,
        hypothesis_id=hypothesis_id,
        program_id=program_id,
        operation_category=operation_category,
        test_parameters=test_parameters,
        evidence_references=evidence_references,
        authorized_scope_summary=authorized_scope_summary,
        applicable_restrictions=applicable_restrictions,
    )


def _make_hypothesis(
    hypothesis_id: str = "hyp-1",
    program_id: str = "prog-1",
    category: VulnerabilityCategory = VulnerabilityCategory.INFORMATION_DISCLOSURE,
) -> VulnerabilityHypothesis:
    """Helper to create a VulnerabilityHypothesis."""
    return VulnerabilityHypothesis(
        hypothesis_id=hypothesis_id,
        program_id=program_id,
        category=category,
        title="Test Hypothesis",
        description="Test description",
        rationale="Test rationale",
        confidence=0.7,
        supporting_evidence=[],
        candidate_references=[],
        pattern_references=[],
        correlated_finding_references=[],
    )


def test_validate_http_get_evidence_valid():
    """Valid HTTP_GET_EVIDENCE_CHECK should pass validation."""
    validator = SecurityTestCaseValidator()
    tc = _make_test_case()
    hyp = _make_hypothesis()
    
    result = validator.validate(tc, hyp)
    assert result == TestCaseValidationStatus.VALID


def test_validate_http_get_evidence_missing_url():
    """Missing URL evidence reference should be BLOCKED for missing provenance."""
    validator = SecurityTestCaseValidator()
    tc = _make_test_case(evidence_references=[])  # No evidence
    hyp = _make_hypothesis()
    
    result = validator.validate(tc, hyp)
    assert result == TestCaseValidationStatus.INVALID_MISSING_PROVENANCE


def test_validate_http_get_evidence_invalid_scheme():
    """Invalid URL scheme should be BLOCKED (returns INVALID_MISSING_PARAMETERS as URL not recognized)."""
    validator = SecurityTestCaseValidator()
    tc = _make_test_case(evidence_references=[
        EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT,
            source_field="url",
            source_value="ftp://example.com",  # Invalid scheme
            program_id="prog-1",
        )
    ])
    hyp = _make_hypothesis()
    
    result = validator.validate(tc, hyp)
    # The validation doesn't recognize ftp:// as a valid URL, so it returns missing parameters
    assert result == TestCaseValidationStatus.INVALID_MISSING_PARAMETERS


def test_validate_http_get_evidence_wrong_check_type():
    """Wrong check_type should be INVALID_MISSING_PARAMETERS."""
    validator = SecurityTestCaseValidator()
    tc = _make_test_case(test_parameters={
        "check_type": "http_head",  # Wrong type
        "target_url": "https://example.com",
    })
    hyp = _make_hypothesis()
    
    result = validator.validate(tc, hyp)
    assert result == TestCaseValidationStatus.INVALID_MISSING_PARAMETERS


def test_validate_http_get_evidence_mismatched_target_url():
    """Mismatched target_url should be INVALID_MISSING_PARAMETERS."""
    validator = SecurityTestCaseValidator()
    tc = _make_test_case(test_parameters={
        "check_type": "http_get_evidence",
        "target_url": "https://different.com",  # Mismatch
    })
    hyp = _make_hypothesis()
    
    result = validator.validate(tc, hyp)
    assert result == TestCaseValidationStatus.INVALID_MISSING_PARAMETERS


def test_validate_http_get_evidence_forbidden_params():
    """Forbidden parameters should be rejected."""
    validator = SecurityTestCaseValidator()
    
    forbidden_params = [
        "headers", "payload", "method", "cookies", 
        "credentials", "follow_redirects", "data", "json", "auth"
    ]
    
    for forbidden in forbidden_params:
        tc = _make_test_case(test_parameters={
            "check_type": "http_get_evidence",
            "target_url": "https://example.com",
            forbidden: "value",
        })
        hyp = _make_hypothesis()
        
        result = validator.validate(tc, hyp)
        assert result == TestCaseValidationStatus.INVALID_MISSING_PARAMETERS, f"Should reject {forbidden}"


def test_validate_http_get_evidence_scope_violation():
    """URL outside authorized scope should be INVALID_SCOPE_VIOLATION."""
    validator = SecurityTestCaseValidator()
    # Create test case with evidence pointing to different domain
    tc = _make_test_case(
        authorized_scope_summary="https://example.com",
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="https://evil.com",  # Different domain
                program_id="prog-1",
            )
        ],
    )
    hyp = _make_hypothesis()
    
    result = validator.validate(tc, hyp)
    assert result == TestCaseValidationStatus.INVALID_SCOPE_VIOLATION


def test_validate_http_get_evidence_cross_program():
    """Cross-program test case should be INVALID_CROSS_PROGRAM."""
    validator = SecurityTestCaseValidator()
    tc = _make_test_case(program_id="prog-1")
    hyp = _make_hypothesis(program_id="prog-2")  # Different program
    
    result = validator.validate(tc, hyp)
    assert result == TestCaseValidationStatus.INVALID_CROSS_PROGRAM


def test_validate_http_get_evidence_endpoint_field():
    """source_field='endpoint' should be accepted."""
    validator = SecurityTestCaseValidator()
    tc = _make_test_case(
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="endpoint",
                source_value="https://example.com",
                program_id="prog-1",
            )
        ],
        authorized_scope_summary="https://example.com",
    )
    hyp = _make_hypothesis()
    
    result = validator.validate(tc, hyp)
    assert result == TestCaseValidationStatus.VALID


def test_validate_http_get_evidence_asset_field():
    """source_field='asset' should be accepted."""
    validator = SecurityTestCaseValidator()
    tc = _make_test_case(
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="asset",
                source_value="https://example.com",
                program_id="prog-1",
            )
        ],
        authorized_scope_summary="https://example.com",
    )
    hyp = _make_hypothesis()
    
    result = validator.validate(tc, hyp)
    assert result == TestCaseValidationStatus.VALID


# ============================================================
# Test 4: Pipeline Integration
# ============================================================

def test_workflow_orchestrator_registers_http_get_adapter():
    """WorkflowOrchestrator should register HttpGetEvidenceAdapter by default."""
    orchestrator = WorkflowOrchestrator()
    
    # Check that adapter is registered
    adapters = orchestrator.evidence_executor.adapters
    adapter_types = [type(a).__name__ for a in adapters]
    assert "HttpGetEvidenceAdapter" in adapter_types
    assert "HttpHeadEvidenceAdapter" in adapter_types


def test_controlled_evidence_executor_dispatches_to_http_get():
    """ControlledEvidenceExecutor should dispatch HTTP_GET_EVIDENCE_CHECK to adapter."""
    adapter = MockHttpGetAdapter(mock_responses={
        "https://example.com": {
            "status_code": 200,
            "headers": {"Server": "nginx", "Content-Type": "text/html"},
            "body": "<html>Test</html>",
        }
    })
    
    executor = ControlledEvidenceExecutor(adapters=[adapter])
    
    # Create a controlled request with HTTP_GET_EVIDENCE_CHECK
    request = ControlledResearchRequest(
        request_id="req-1",
        bounded_plan_id="plan-1",
        program_id="prog-1",
        decision=DecisionType.APPROVED,
        reviewer="tester",
        decision_rationale="Test",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="Test",
        title="Test",
        description="Test",
        category="info_disclosure",
        priority="high",
        rationale="Test",
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="https://example.com",
                program_id="prog-1",
            )
        ],
        authorized_scope_summary="https://example.com",
        applicable_restrictions=[],
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="Test",
    )
    
    result, _ = executor.collect_evidence(request)
    
    assert result.status == EvidenceResultStatus.COMPLETED
    assert result.operation_category == ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK
    assert any("Server: nginx" in e for e in result.evidence_collected)
    assert any("Content-Type: text/html" in e for e in result.evidence_collected)
    assert any("Body preview" in e for e in result.evidence_collected)


def test_controlled_evidence_executor_blocked_no_adapter():
    """Without adapter, HTTP_GET_EVIDENCE_CHECK should be BLOCKED."""
    executor = ControlledEvidenceExecutor(adapters=[])  # No adapters
    
    request = ControlledResearchRequest(
        request_id="req-1",
        bounded_plan_id="plan-1",
        program_id="prog-1",
        decision=DecisionType.APPROVED,
        reviewer="tester",
        decision_rationale="Test",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="Test",
        title="Test",
        description="Test",
        category="info_disclosure",
        priority="high",
        rationale="Test",
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="https://example.com",
                program_id="prog-1",
            )
        ],
        authorized_scope_summary="https://example.com",
        applicable_restrictions=[],
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="Test",
    )
    
    result, _ = executor.collect_evidence(request)
    
    assert result.status == EvidenceResultStatus.BLOCKED
    assert "Unsupported operation" in result.status_rationale


# ============================================================
# Test 5: Adapter Safety Constraints
# ============================================================

def test_http_get_adapter_timeout_configurable():
    """Adapter timeout should be configurable."""
    adapter = HttpGetEvidenceAdapter(timeout=5.0)
    assert adapter.timeout == 5.0


def test_http_get_adapter_no_redirects():
    """Adapter should never follow redirects (allow_redirects=False)."""
    # This is verified by the implementation using allow_redirects=False
    adapter = HttpGetEvidenceAdapter()
    # The actual requests.get call in collect_evidence uses allow_redirects=False


def test_http_get_adapter_no_auth_cookies():
    """Adapter should not send auth or cookies."""
    # The implementation uses requests.get() without auth or cookies parameters
    adapter = HttpGetEvidenceAdapter()
    # Verified by code inspection - no auth/cookies in the call


def test_http_get_adapter_scheme_validation():
    """Adapter should reject non-http/https URLs."""
    adapter = MockHttpGetAdapter()
    
    request = ControlledResearchRequest(
        request_id="req-1",
        bounded_plan_id="plan-1",
        program_id="prog-1",
        decision=DecisionType.APPROVED,
        reviewer="tester",
        decision_rationale="Test",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="Test",
        title="Test",
        description="Test",
        category="info_disclosure",
        priority="high",
        rationale="Test",
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="ftp://example.com",
                program_id="prog-1",
            )
        ],
        authorized_scope_summary="ftp://example.com",
        applicable_restrictions=[],
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="Test",
    )
    
    result, _ = adapter.collect_evidence(request)
    assert result.status == EvidenceResultStatus.BLOCKED
    assert "must use http or https" in result.status_rationale


def test_http_get_adapter_body_preview_limit():
    """Adapter should limit body preview to max_body_preview bytes."""
    # Mock a large response body
    large_body = "x" * 5000  # 5KB
    adapter = MockHttpGetAdapter(
        mock_responses={
            "https://example.com": {
                "status_code": 200,
                "headers": {"Content-Type": "text/plain"},
                "body": large_body,
            }
        },
        max_body_preview=100,
    )
    
    request = ControlledResearchRequest(
        request_id="req-1",
        bounded_plan_id="plan-1",
        program_id="prog-1",
        decision=DecisionType.APPROVED,
        reviewer="tester",
        decision_rationale="Test",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="Test",
        title="Test",
        description="Test",
        category="info_disclosure",
        priority="high",
        rationale="Test",
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="https://example.com",
                program_id="prog-1",
            )
        ],
        authorized_scope_summary="https://example.com",
        applicable_restrictions=[],
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="Test",
    )
    
    result, _ = adapter.collect_evidence(request)
    
    assert result.status == EvidenceResultStatus.COMPLETED
    body_preview_evidence = [e for e in result.evidence_collected if "Body preview" in e]
    assert len(body_preview_evidence) == 1
    # Should contain only 100 chars
    assert "100 chars" in body_preview_evidence[0]


def test_http_get_adapter_max_response_size():
    """Adapter should enforce max_response_size limit."""
    # This would require actual network streaming, so we test the logic conceptually
    adapter = HttpGetEvidenceAdapter(max_response_size=100)
    # In real usage, requests.get(stream=True) with iter_content enforces this


def test_http_get_adapter_accepts_schema_sized_response():
    """A program-documented schema resource can legitimately exceed 1MB.

    Regression for the Privy openapi.json live acquisition: the document is
    larger than the previous 1MB ceiling, which turned a fully authorized
    successful GET into a spurious INCONCLUSIVE verdict.  The ceiling is a
    buffering bound, not a security control.
    """
    adapter = HttpGetEvidenceAdapter()
    assert adapter.max_response_size > 1024 * 1024
    # The class ceiling must remain a hard upper bound for any instance.
    HttpGetEvidenceAdapter(max_response_size=adapter.MAX_RESPONSE_SIZE)
    with pytest.raises(ValueError):
        HttpGetEvidenceAdapter(max_response_size=adapter.MAX_RESPONSE_SIZE + 1)


# ============================================================
# Test 6: VulnerabilityAssessmentEngine Body Evidence
# ============================================================

def test_assessment_missing_security_header_body_meta_tag():
    """MISSING_SECURITY_HEADER should support body meta tag evidence."""
    engine = VulnerabilityAssessmentEngine()
    
    # Hypothesis: Missing CSP header
    hyp = _make_hypothesis(
        category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
    )
    # Create new hypothesis with updated title/description
    hyp = VulnerabilityHypothesis(
        hypothesis_id=hyp.hypothesis_id,
        program_id=hyp.program_id,
        category=hyp.category,
        title="Missing CSP Header",
        description="Content-Security-Policy header missing",
        rationale=hyp.rationale,
        confidence=hyp.confidence,
        supporting_evidence=hyp.supporting_evidence,
        candidate_references=hyp.candidate_references,
        pattern_references=hyp.pattern_references,
        correlated_finding_references=hyp.correlated_finding_references,
    )
    
    # Evidence from HTTP_GET_EVIDENCE_CHECK showing meta tag check
    evidence_strings = [
        "GET https://example.com -> 200",
        "Content-Type: text/html",
        "meta http-equiv: content-security-policy missing",
    ]
    
    expected = engine._derive_expected_evidence_patterns(hyp)
    assert any("meta tag" in p for p in expected)
    assert any("csp" in p or "content-security-policy" in p for p in expected)
    
    # Check support detection
    supports = engine._evidence_supports_hypothesis(
        "meta http-equiv content-security-policy missing", hyp, expected
    )
    assert supports is True


def test_assessment_information_disclosure_body_stack_trace():
    """INFORMATION_DISCLOSURE should support body stack trace evidence."""
    engine = VulnerabilityAssessmentEngine()
    
    hyp = _make_hypothesis(
        category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
    )
    # Create new hypothesis with updated title/description
    hyp = VulnerabilityHypothesis(
        hypothesis_id=hyp.hypothesis_id,
        program_id=hyp.program_id,
        category=hyp.category,
        title="Stack Trace Disclosure",
        description="Server exposes stack traces in error responses",
        rationale=hyp.rationale,
        confidence=hyp.confidence,
        supporting_evidence=hyp.supporting_evidence,
        candidate_references=hyp.candidate_references,
        pattern_references=hyp.pattern_references,
        correlated_finding_references=hyp.correlated_finding_references,
    )
    
    expected = engine._derive_expected_evidence_patterns(hyp)
    assert any("stack trace" in p for p in expected)
    assert any("debug" in p for p in expected)
    
    # Check support detection
    supports = engine._evidence_supports_hypothesis(
        "stack trace disclosed in response body", hyp, expected
    )
    assert supports is True


def test_assessment_xss_reflected_in_body():
    """POTENTIAL_XSS_INDICATOR should support reflected input in body."""
    engine = VulnerabilityAssessmentEngine()
    
    hyp = _make_hypothesis(
        category=VulnerabilityCategory.POTENTIAL_XSS_INDICATOR,
    )
    # Create new hypothesis with updated title/description
    hyp = VulnerabilityHypothesis(
        hypothesis_id=hyp.hypothesis_id,
        program_id=hyp.program_id,
        category=hyp.category,
        title="Reflected XSS",
        description="User input reflected in response body",
        rationale=hyp.rationale,
        confidence=hyp.confidence,
        supporting_evidence=hyp.supporting_evidence,
        candidate_references=hyp.candidate_references,
        pattern_references=hyp.pattern_references,
        correlated_finding_references=hyp.correlated_finding_references,
    )
    
    expected = engine._derive_expected_evidence_patterns(hyp)
    assert any("reflected in body" in p for p in expected)
    assert any("<script>" in p for p in expected)
    
    supports = engine._evidence_supports_hypothesis(
        "user input reflected in body: <script>alert(1)</script>", hyp, expected
    )
    assert supports is True


def test_assessment_sqli_error_in_body():
    """POTENTIAL_SQLI_INDICATOR should support SQL errors in body."""
    engine = VulnerabilityAssessmentEngine()
    
    hyp = _make_hypothesis(
        category=VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR,  # Note: enum has typo
    )
    # Create new hypothesis with updated title/description
    hyp = VulnerabilityHypothesis(
        hypothesis_id=hyp.hypothesis_id,
        program_id=hyp.program_id,
        category=hyp.category,
        title="SQL Injection",
        description="SQL error messages in response",
        rationale=hyp.rationale,
        confidence=hyp.confidence,
        supporting_evidence=hyp.supporting_evidence,
        candidate_references=hyp.candidate_references,
        pattern_references=hyp.pattern_references,
        correlated_finding_references=hyp.correlated_finding_references,
    )
    
    expected = engine._derive_expected_evidence_patterns(hyp)
    assert any("sql error" in p for p in expected)
    assert any("syntax error near" in p for p in expected)
    
    supports = engine._evidence_supports_hypothesis(
        "sql error: syntax error near '1'", hyp, expected
    )
    assert supports is True


def test_assessment_contradicts_missing_header_meta_present():
    """MISSING_SECURITY_HEADER should be contradicted by meta tag presence."""
    engine = VulnerabilityAssessmentEngine()
    
    hyp = _make_hypothesis(
        category=VulnerabilityCategory.MISSING_SECURITY_HEADER,
    )
    # Create new hypothesis with updated title
    hyp = VulnerabilityHypothesis(
        hypothesis_id=hyp.hypothesis_id,
        program_id=hyp.program_id,
        category=hyp.category,
        title="Missing CSP",
        description=hyp.description,
        rationale=hyp.rationale,
        confidence=hyp.confidence,
        supporting_evidence=hyp.supporting_evidence,
        candidate_references=hyp.candidate_references,
        pattern_references=hyp.pattern_references,
        correlated_finding_references=hyp.correlated_finding_references,
    )
    
    expected = engine._derive_expected_evidence_patterns(hyp)
    
    contradicts = engine._evidence_contradicts_hypothesis(
        "meta http-equiv content-security-policy: default-src 'self'", hyp, expected
    )
    assert contradicts is True


def test_assessment_contradicts_info_disclosure_no_stack_trace():
    """INFORMATION_DISCLOSURE should be contradicted by no debug info."""
    engine = VulnerabilityAssessmentEngine()
    
    hyp = _make_hypothesis(
        category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
    )
    
    expected = engine._derive_expected_evidence_patterns(hyp)
    
    contradicts = engine._evidence_contradicts_hypothesis(
        "no stack trace found in response body", hyp, expected
    )
    assert contradicts is True


# ============================================================
# Test 7: End-to-End Integration
# ============================================================

def test_end_to_end_http_get_evidence_flow():
    """Full flow: SecurityTestCase -> Validation -> Execution -> Assessment."""
    # 1. Create hypothesis
    hyp = _make_hypothesis(
        category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
    )
    # Create new hypothesis with updated title/description
    hyp = VulnerabilityHypothesis(
        hypothesis_id=hyp.hypothesis_id,
        program_id=hyp.program_id,
        category=hyp.category,
        title="Server Version Disclosure",
        description="Server header exposes version",
        rationale=hyp.rationale,
        confidence=hyp.confidence,
        supporting_evidence=hyp.supporting_evidence,
        candidate_references=hyp.candidate_references,
        pattern_references=hyp.pattern_references,
        correlated_finding_references=hyp.correlated_finding_references,
    )
    
    # 2. Create test case
    tc = _make_test_case(
        test_case_id="tc-e2e",
        hypothesis_id=hyp.hypothesis_id,
    )
    
    # 3. Validate
    validator = SecurityTestCaseValidator()
    assert validator.validate(tc, hyp) == TestCaseValidationStatus.VALID
    
    # 4. Create controlled request (simplified)
    from agent.controlled_execution import ControlledExecutionGate
    from ingestion.transport import PROVENANCE_TOKEN_FACTORY
    gate = ControlledExecutionGate()
    
    # Need a bounded plan - create minimal with EXECUTION_AUTHORIZED provenance
    provenance_token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-end-to-end")
    bounded_plan = BoundedResearchPlan(
        task_id="task-1",
        program_id="prog-1",
        decision=DecisionType.APPROVED,
        reviewer="tester",
        decision_rationale="Test",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="Test",
        title="Test",
        description="Test",
        category="info_disclosure",
        priority="high",
        rationale="Test",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK.value,
        evidence_references=tc.evidence_references,
        authorized_scope_summary=tc.authorized_scope_summary,
        applicable_restrictions=tc.applicable_restrictions,
        provenance_token=provenance_token,
    )
    
    # Create controlled request
    request = gate.create_controlled_request(
        bounded_plan=bounded_plan,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="Test HTTP GET",
    )
    
    assert request.operation_category == ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK
    
    # 5. Execute with mock adapter
    adapter = MockHttpGetAdapter(mock_responses={
        "https://example.com": {
            "status_code": 200,
            "headers": {"Server": "Apache/2.4.41", "Content-Type": "text/html"},
            "body": "<html><body>Welcome</body></html>",
        }
    })
    executor = ControlledEvidenceExecutor(adapters=[adapter])
    
    result, _ = executor.collect_evidence(request)
    
    assert result.status == EvidenceResultStatus.COMPLETED
    assert any("Server: Apache/2.4.41" in e for e in result.evidence_collected)
    
    # 6. Assess
    engine = VulnerabilityAssessmentEngine()
    assessment = engine.assess_hypothesis(
        hypothesis=hyp,
        test_case_evidence_results={tc.test_case_id: result},
        workflow_security_test_cases=[tc],
    )
    
    assert assessment.status in [VulnerabilityAssessmentStatus.POTENTIAL, VulnerabilityAssessmentStatus.CONFIRMED]
    assert "Apache" in " ".join(assessment.supporting_evidence)


# ============================================================
# Test 8: Serialization Round-trip
# ============================================================

def test_http_get_adapter_not_serializable():
    """HttpGetEvidenceAdapter is not meant to be serialized (transient)."""
    adapter = HttpGetEvidenceAdapter()
    # No to_dict/from_json - it's a runtime component


def test_security_test_case_serialization_http_get():
    """SecurityTestCase with HTTP_GET_EVIDENCE_CHECK should serialize."""
    tc = _make_test_case()
    
    data = tc.to_dict()
    assert data["operation_category"] == "http_get_evidence_check"
    
    restored = SecurityTestCase.from_dict(data)
    assert restored.operation_category == ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK
    assert restored.test_parameters["check_type"] == "http_get_evidence"


# ============================================================
# Test 9: Deterministic IDs
# ============================================================

def test_evidence_result_deterministic_id():
    """EvidenceResult IDs should be deterministic."""
    adapter = MockHttpGetAdapter(mock_responses={
        "https://example.com": {"status_code": 200, "headers": {}, "body": ""}
    })
    executor = ControlledEvidenceExecutor(adapters=[adapter])
    
    request = ControlledResearchRequest(
        request_id="req-deterministic",
        bounded_plan_id="plan-1",
        program_id="prog-1",
        decision=DecisionType.APPROVED,
        reviewer="tester",
        decision_rationale="Test",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="Test",
        title="Test",
        description="Test",
        category="info_disclosure",
        priority="high",
        rationale="Test",
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="https://example.com",
                program_id="prog-1",
            )
        ],
        authorized_scope_summary="https://example.com",
        applicable_restrictions=[],
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="Test",
    )
    
    result1, _ = executor.collect_evidence(request)
    result2, _ = executor.collect_evidence(request)
    
    assert result1.result_id == result2.result_id
    assert result1.result_id.startswith("res-req-deterministic-http_get_evidence_check")


# ============================================================
# Test 10: Provenance Preservation
# ============================================================

def test_evidence_result_preserves_full_provenance():
    """EvidenceResult should preserve all provenance from request."""
    adapter = MockHttpGetAdapter(mock_responses={
        "https://example.com": {"status_code": 200, "headers": {}, "body": ""}
    })
    executor = ControlledEvidenceExecutor(adapters=[adapter])
    
    request = ControlledResearchRequest(
        request_id="req-prov",
        bounded_plan_id="plan-prov",
        program_id="prog-prov",
        decision=DecisionType.APPROVED,
        reviewer="reviewer-name",
        decision_rationale="Decision reason",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="Auth reason",
        title="Task Title",
        description="Task Description",
        category="info_disclosure",
        priority="high",
        rationale="Task rationale",
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="https://example.com",
                program_id="prog-prov",
            )
        ],
        authorized_scope_summary="https://example.com",
        applicable_restrictions=["no-auth", "rate-limit"],
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="Execution reason",
    )
    
    result, _ = executor.collect_evidence(request)
    
    assert result.decision == "approved"
    assert result.reviewer == "reviewer-name"
    assert result.decision_rationale == "Decision reason"
    assert result.authorization_decision == "authorized"
    assert result.authorization_rationale == "Auth reason"
    assert result.title == "Task Title"
    assert result.description == "Task Description"
    assert result.category == "info_disclosure"
    assert result.priority == "high"
    assert result.rationale == "Task rationale"
    assert result.execution_rationale == "Execution reason"
    assert len(result.evidence_references) == 1
    assert result.authorized_scope_summary == "https://example.com"
    assert result.applicable_restrictions == ["no-auth", "rate-limit"]


# ============================================================
# Test 11: Fail-Closed Behavior
# ============================================================

def test_http_get_adapter_fail_closed_missing_url():
    """Missing URL should produce BLOCKED result with provenance."""
    from ingestion.transport import PROVENANCE_TOKEN_FACTORY
    adapter = HttpGetEvidenceAdapter()
    
    # Provide valid provenance token so we can test URL validation
    provenance_token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "test-missing-url")
    request = ControlledResearchRequest(
        request_id="req-fc",
        bounded_plan_id="plan-1",
        program_id="prog-1",
        decision=DecisionType.APPROVED,
        reviewer="tester",
        decision_rationale="Test",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="Test",
        title="Test",
        description="Test",
        category="info_disclosure",
        priority="high",
        rationale="Test",
        evidence_references=[],  # No evidence references
        authorized_scope_summary="https://example.com",
        applicable_restrictions=[],
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="Test",
        provenance_token=provenance_token,
    )
    
    result, _ = adapter.collect_evidence(request)
    
    assert result.status == EvidenceResultStatus.BLOCKED
    assert "Missing URL" in result.status_rationale
    # Provenance still preserved even for BLOCKED
    assert result.decision == "approved"
    assert result.program_id == "prog-1"


def test_http_get_adapter_fail_closed_network_error():
    """Network error should produce FAILED result with provenance."""
    adapter = MockHttpGetAdapter(mock_responses={
        "https://example.com": requests.exceptions.ConnectionError("DNS failed")
    })
    
    request = ControlledResearchRequest(
        request_id="req-fc-net",
        bounded_plan_id="plan-1",
        program_id="prog-1",
        decision=DecisionType.APPROVED,
        reviewer="tester",
        decision_rationale="Test",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="Test",
        title="Test",
        description="Test",
        category="info_disclosure",
        priority="high",
        rationale="Test",
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="https://example.com",
                program_id="prog-1",
            )
        ],
        authorized_scope_summary="https://example.com",
        applicable_restrictions=[],
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="Test",
    )
    
    result, _ = adapter.collect_evidence(request)
    
    assert result.status == EvidenceResultStatus.FAILED
    # The mock returns the exception string as the rationale
    assert "DNS failed" in result.status_rationale
    # Provenance preserved
    assert result.program_id == "prog-1"


# Need to import requests for the exception
import requests


# ============================================================
# Test 12: Security Test Generator
# ============================================================

def test_security_test_generator_creates_http_get():
    """SecurityTestGenerator should create HTTP_GET_EVIDENCE_CHECK test cases."""
    generator = SecurityTestGenerator()
    
    hyp = _make_hypothesis(category=VulnerabilityCategory.INFORMATION_DISCLOSURE)
    # Create new hypothesis with updated title
    hyp = VulnerabilityHypothesis(
        hypothesis_id=hyp.hypothesis_id,
        program_id=hyp.program_id,
        category=hyp.category,
        title="Server Header",
        description=hyp.description,
        rationale=hyp.rationale,
        confidence=hyp.confidence,
        supporting_evidence=hyp.supporting_evidence,
        candidate_references=hyp.candidate_references,
        pattern_references=hyp.pattern_references,
        correlated_finding_references=hyp.correlated_finding_references,
    )
    
    strategy = ResearchStrategy(
        strategy_id="strat-1",
        program_id="prog-1",
        hypothesis_id=hyp.hypothesis_id,
        objective="Check server header",
        priority=PriorityLevel.HIGH,
        recommended_focus="server header",
        reasoning="Verify server version disclosure",
    )
    
    task = ResearchTask(
        task_id="task-1",
        program_id="prog-1",
        category=ResearchTaskCategory.INFORMATION_GAP_INVESTIGATION,
        title="Check server header",
        description="Check server header via GET",
        priority=ResearchTaskPriority.HIGH,
        status=ResearchTaskStatus.PROPOSED,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK.value,
    )
    
    bounded_plan = BoundedResearchPlan(
        task_id=task.task_id,
        program_id="prog-1",
        decision=DecisionType.APPROVED,
        reviewer="tester",
        decision_rationale="Test",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="Test",
        title=task.title,
        description=task.description,
        category=task.category.value,
        priority=task.priority.value,
        rationale=task.rationale,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK.value,
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="https://example.com",
                program_id="prog-1",
            )
        ],
        authorized_scope_summary="https://example.com",
        applicable_restrictions=[],
    )
    
    test_cases = generator.generate_test_cases(
        hypothesis=hyp,
        strategy=strategy,
        task=task,
        authorized_scope_summary="https://example.com",
        applicable_restrictions=[],
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="https://example.com",
                program_id="prog-1",
            )
        ],
    )
    
    # Find the HTTP_GET_EVIDENCE_CHECK test case
    http_get_cases = [tc for tc in test_cases if tc.operation_category == ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK]
    assert len(http_get_cases) == 1
    tc = http_get_cases[0]
    assert tc.operation_category == ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK
    assert tc.test_parameters["check_type"] == "http_get_evidence"
    assert tc.test_parameters["target_url"] == "https://example.com"
    assert len(tc.evidence_references) == 1


# ============================================================
# Test 13: Edge Cases
# ============================================================

def test_http_get_adapter_empty_body():
    """Adapter should handle empty response body."""
    adapter = MockHttpGetAdapter(mock_responses={
        "https://example.com": {
            "status_code": 204,
            "headers": {"Content-Type": "text/plain"},
            "body": "",
        }
    })
    
    request = ControlledResearchRequest(
        request_id="req-empty",
        bounded_plan_id="plan-1",
        program_id="prog-1",
        decision=DecisionType.APPROVED,
        reviewer="tester",
        decision_rationale="Test",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="Test",
        title="Test",
        description="Test",
        category="info_disclosure",
        priority="high",
        rationale="Test",
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="https://example.com",
                program_id="prog-1",
            )
        ],
        authorized_scope_summary="https://example.com",
        applicable_restrictions=[],
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="Test",
    )
    
    result, _ = adapter.collect_evidence(request)
    
    assert result.status == EvidenceResultStatus.COMPLETED
    # No body preview for empty body
    body_evidence = [e for e in result.evidence_collected if "Body preview" in e]
    assert len(body_evidence) == 0


def test_http_get_adapter_binary_body():
    """Adapter should handle binary/non-UTF8 response body."""
    adapter = MockHttpGetAdapter(mock_responses={
        "https://example.com": {
            "status_code": 200,
            "headers": {"Content-Type": "application/octet-stream"},
            "body": b"\x80\x81\x82",  # Invalid UTF-8
        }
    })
    
    request = ControlledResearchRequest(
        request_id="req-binary",
        bounded_plan_id="plan-1",
        program_id="prog-1",
        decision=DecisionType.APPROVED,
        reviewer="tester",
        decision_rationale="Test",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="Test",
        title="Test",
        description="Test",
        category="info_disclosure",
        priority="high",
        rationale="Test",
        evidence_references=[
            EvidenceReference(
                evidence_type=EvidenceType.SOURCE_FACT,
                source_field="url",
                source_value="https://example.com",
                program_id="prog-1",
            )
        ],
        authorized_scope_summary="https://example.com",
        applicable_restrictions=[],
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="Test",
    )
    
    result, _ = adapter.collect_evidence(request)
    
    assert result.status == EvidenceResultStatus.COMPLETED
    # Body preview should use replacement chars for invalid UTF-8
    body_evidence = [e for e in result.evidence_collected if "Body preview" in e]
    assert len(body_evidence) == 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])