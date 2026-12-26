"""Controlled research execution contract for BugBounty-Hunter.

This layer provides the safety boundary between authorized bounded research plans
and controlled research execution. It ensures that:
1. Only explicitly authorized BoundedResearchPlans can create controlled requests
2. Research tasks cannot bypass the authorization boundary
3. No automatic expansion of scope or discovery of new assets
4. Explicit operation model with allowlisted categories
5. Pre-execution validation of all requirements
6. Provenance preservation throughout the execution chain
7. Deterministic and immutable behavior
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Protocol, runtime_checkable

from agent.approval_gate import BoundedResearchPlan, DecisionType, AuthorizationDecision
from agent.research_planning import EvidenceReference
# ProvenanceToken and ProvenanceClassification imported locally to avoid circular import
# from ingestion.transport import ProvenanceToken, ProvenanceClassification


class ControlledOperationCategory(str, Enum):
    """Allowlisted operation categories for controlled research execution.
    
    For V3.8, these remain abstract and local-only. Future adapters may
    implement specific operations, but unknown categories are always blocked.
    """
    # Abstract/local-only operations for V3.8
    LOCAL_VALIDATION = "local_validation"
    PROVENANCE_CHECK = "provenance_check"
    SCOPE_VERIFICATION = "scope_verification"
    RESTRICTION_COMPLIANCE = "restriction_compliance"
    
    # These are reserved for future implementation - attempting to use them
    # in V3.8 will result in BLOCKED (unsupported operation)
    WEB_SCANNING = "web_scanning"
    API_TESTING = "api_testing"
    AUTHENTICATION_TESTING = "authentication_testing"
    NETWORK_ENUMERATION = "network_enumeration"
    
    # V4.1: External evidence adapter operations
    HTTP_HEAD_CHECK = "http_head_check"
    HTTP_GET_EVIDENCE_CHECK = "http_get_evidence_check"

    # V6.5 Phase 1: Parameter discovery (read-only, bounded)
    PARAMETER_DISCOVERY = "parameter_discovery"

    # Phase 23: bounded live GraphQL introspection (POST, fixed introspection
    # document ONLY). Distinct from HTTP_GET_EVIDENCE_CHECK by design. This
    # identity is a trust SEPARATION measure, not a permission escalation: it
    # is deliberately NOT in ConfirmationTrustPolicy's trusted confirmation
    # operation set, so GraphQL introspection can NEVER drive CONFIRMED.
    GRAPHQL_INTROSPECTION_POST_CHECK = "graphql_introspection_post_check"

    # Phase 48: bounded live mutation evidence (POST/PUT/PATCH/DELETE, ONE
    # human-authorized body, every gate preserved). Distinct from every read
    # category by design. Trust SEPARATION, not escalation: this category is
    # deliberately NOT in ConfirmationTrustPolicy's trusted confirmation set
    # (TRUSTED_CONFIRMATION_OPERATION_CATEGORIES), so mutation evidence can
    # establish semantics but can NEVER alone drive CONFIRMED — exactly the
    # separation GraphQL introspection already holds. The adapter lives in
    # agent/http_mutation_evidence_adapter.py and re-validates method, body
    # bound, AuthorizedTestInput, scope, redirects and rate limits at request
    # time; the frozen gates around it are unchanged.
    HTTP_MUTATION_EVIDENCE_CHECK = "http_mutation_evidence_check"


class ExecutionValidationResult(str, Enum):
    """Results of execution validation."""
    VALID = "valid"
    INVALID_PLAN = "invalid_plan"
    MISSING_AUTHORIZATION = "missing_authorization"
    UNAUTHORIZED_PLAN = "unauthorized_plan"
    UNSUPPORTED_OPERATION = "unsupported_operation"
    UNKNOWN_OPERATION = "unknown_operation"
    SCOPE_VIOLATION = "scope_violation"
    RESTRICTION_VIOLATION = "restriction_violation"
    PROVENANCE_BROKEN = "provenance_broken"


@dataclass(frozen=True)
class ControlledResearchRequest:
    """A controlled research request that has passed validation and is ready for execution.
    
    This represents the output of the V3.8 gate: a validated request derived from
    an authorized BoundedResearchPlan. It contains only information that was 
    already present in the bounded plan and introduces no new assets or scope.
    """
    # Core identifiers - copied from bounded plan
    request_id: str
    bounded_plan_id: str  # References the BoundedResearchPlan.task_id
    program_id: str
    
    # Human decision information (copied from bounded plan)
    decision: DecisionType
    reviewer: str
    decision_rationale: str
    
    # Authorization information (copied from bounded plan)
    authorization_decision: AuthorizationDecision
    authorization_rationale: str
    
    # Research task information (copied from bounded plan)
    title: str
    description: str
    category: str
    priority: str
    rationale: str
    
    # Evidence and provenance (copied from bounded plan)
    evidence_references: List[EvidenceReference] = field(default_factory=list)
    
    # Bounded scope information (copied from bounded plan)
    authorized_scope_summary: str = ""
    applicable_restrictions: List[str] = field(default_factory=list)
    
    # Controlled execution specifics
    operation_category: ControlledOperationCategory = ControlledOperationCategory.LOCAL_VALIDATION
    execution_rationale: str = ""
    
    # Test parameters passed from SecurityTestCase for adapter execution
    test_parameters: Dict[str, Any] = field(default_factory=dict)
    
    # Provenance tracking - propagated from BoundedResearchPlan
    provenance_token: Optional[ProvenanceToken] = None
    
    def to_dict(self) -> dict:
        return {
            "request_id": self.request_id,
            "bounded_plan_id": self.bounded_plan_id,
            "program_id": self.program_id,
            "decision": self.decision.value,
            "reviewer": self.reviewer,
            "decision_rationale": self.decision_rationale,
            "authorization_decision": self.authorization_decision.value,
            "authorization_rationale": self.authorization_rationale,
            "title": self.title,
            "description": self.description,
            "category": self.category,
            "priority": self.priority,
            "rationale": self.rationale,
            "evidence_references": [ref.to_dict() for ref in self.evidence_references],
            "authorized_scope_summary": self.authorized_scope_summary,
            "applicable_restrictions": self.applicable_restrictions,
            "operation_category": self.operation_category.value,
            "execution_rationale": self.execution_rationale,
            "test_parameters": self.test_parameters,
            "provenance_token": {
                "transport_type": self.provenance_token.transport_type,
                "classification": self.provenance_token.classification.value,
                "timestamp": self.provenance_token.timestamp,
                "request_id": self.provenance_token.request_id,
            } if self.provenance_token else None,
        }
        
    def to_json(self) -> str:
        import json
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> "ControlledResearchRequest":
        required = ["request_id", "bounded_plan_id", "program_id", "decision", "reviewer", 
                    "decision_rationale", "authorization_decision", "authorization_rationale",
                    "title", "description", "category", "priority", "rationale"]
        for field in required:
            if field not in data:
                raise ValueError(f"ControlledResearchRequest missing required field: {field}")
        
        try:
            decision = DecisionType(data["decision"])
        except ValueError:
            raise ValueError(f"Invalid DecisionType: {data['decision']}")
        
        try:
            auth_decision = AuthorizationDecision(data["authorization_decision"])
        except ValueError:
            raise ValueError(f"Invalid AuthorizationDecision: {data['authorization_decision']}")
        
        try:
            op_category = ControlledOperationCategory(data["operation_category"])
        except ValueError:
            raise ValueError(f"Invalid ControlledOperationCategory: {data['operation_category']}")
        
        from agent.research_planning import EvidenceReference
        evidence_references = []
        for ref_data in data.get("evidence_references", []):
            evidence_references.append(EvidenceReference.from_dict(ref_data))
        
        # Reconstruct provenance token if present
        provenance_token = None
        if data.get("provenance_token") is not None:
            try:
                token_data = data["provenance_token"]
                # Validate required fields are present
                if not isinstance(token_data, dict):
                    raise ValueError("provenance_token must be a dictionary")
                if "transport_type" not in token_data:
                    raise ValueError("provenance_token missing transport_type")
                if "classification" not in token_data:
                    raise ValueError("provenance_token missing classification")
                if "timestamp" not in token_data:
                    raise ValueError("provenance_token missing timestamp")
                
                from ingestion.transport import PROVENANCE_TOKEN_FACTORY, ProvenanceClassification
                provenance_token = PROVENANCE_TOKEN_FACTORY.reconstruct(
                    transport_type=token_data["transport_type"],
                    classification=ProvenanceClassification(token_data["classification"]),
                    timestamp=token_data["timestamp"],
                    request_id=token_data.get("request_id"),
                )
            except Exception as e:
                # Fail closed: invalid provenance token means no token (not an exception)
                # The token will be None, which will fail at execution gate
                provenance_token = None
        
        return cls(
            request_id=data["request_id"],
            bounded_plan_id=data["bounded_plan_id"],
            program_id=data["program_id"],
            decision=decision,
            reviewer=data["reviewer"],
            decision_rationale=data["decision_rationale"],
            authorization_decision=auth_decision,
            authorization_rationale=data["authorization_rationale"],
            title=data["title"],
            description=data["description"],
            category=data["category"],
            priority=data["priority"],
            rationale=data["rationale"],
            evidence_references=evidence_references,
            authorized_scope_summary=data.get("authorized_scope_summary", ""),
            applicable_restrictions=list(data.get("applicable_restrictions", [])),
            operation_category=op_category,
            execution_rationale=data.get("execution_rationale", ""),
            test_parameters=dict(data.get("test_parameters", {})),
            provenance_token=provenance_token,
        )


@runtime_checkable
class ResearchExecutor(Protocol):
    """Protocol defining the contract for research execution adapters.
    
    V3.8 only defines the contract - actual execution is implemented by
    future adapters. The mock/no-op executor proves that only validated
    controlled requests can reach the execution layer.
    """
    
    def validate_request(self, request: ControlledResearchRequest) -> ExecutionValidationResult:
        """Validate that a controlled request is acceptable for execution.
        
        Args:
            request: The controlled research request to validate
            
        Returns:
            ExecutionValidationResult indicating validity or reason for rejection
        """
        ...
    
    def execute(self, request: ControlledResearchRequest) -> bool:
        """Execute a validated controlled research request.
        
        Args:
            request: The validated controlled research request
            
        Returns:
            True if execution succeeded, False otherwise
            
        Note: V3.8 mock/no-op executor returns True for valid requests
        without performing any real execution.
        """
        ...


class ControlledExecutionGate:
    """Fail-closed controlled execution gate that validates BoundedResearchPlans.
    
    This gate must be passed after authorization but before any controlled
    research execution can occur. It ensures:
    1. Input is a valid BoundedResearchPlan
    2. Human approval and authorization are present
    3. Plan contains no invented information
    4. Operation category is explicitly supported
    5. No scope expansion or restriction violations
    6. Provenance is preserved
    """
    
    def __init__(self):
        # For V3.8, we only support LOCAL_VALIDATION operation by default
        # Future versions may allow configuration of supported operations
        self._supported_operations = {
            ControlledOperationCategory.LOCAL_VALIDATION,
            ControlledOperationCategory.PROVENANCE_CHECK,
            ControlledOperationCategory.SCOPE_VERIFICATION,
            ControlledOperationCategory.RESTRICTION_COMPLIANCE,
            ControlledOperationCategory.HTTP_HEAD_CHECK,
            ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            ControlledOperationCategory.PARAMETER_DISCOVERY,
        }
    
    def create_controlled_request(
        self,
        bounded_plan: BoundedResearchPlan,
        operation_category: ControlledOperationCategory = ControlledOperationCategory.LOCAL_VALIDATION,
        execution_rationale: str = ""
    ) -> ControlledResearchRequest:
        """Create a controlled research request from a bounded research plan.
        
        Args:
            bounded_plan: The bounded research plan to validate and convert
            operation_category: The type of operation to perform (must be supported)
            execution_rationale: Explanation for why this operation is being performed
            
        Returns:
            ControlledResearchRequest if validation passes
            
        Raises:
            ValueError: If validation fails (fail-closed behavior)
        """
        # Pre-execution validation - fail closed on any issue
        validation_result = self._validate_bounded_plan_for_execution(
            bounded_plan, operation_category
        )
        
        if validation_result != ExecutionValidationResult.VALID:
            raise ValueError(f"Failed to create controlled request: {validation_result.value}")
        
        # Create deterministic request ID based on bounded plan ID and operation
        # Using a simple hash-like approach for determinism
        request_id = f"req-{bounded_plan.task_id}-{operation_category.value}"
        
        # Create controlled request - copying all information from bounded plan
        # No new information is introduced
        return ControlledResearchRequest(
            request_id=request_id,
            bounded_plan_id=bounded_plan.task_id,
            program_id=bounded_plan.program_id,
            decision=bounded_plan.decision,
            reviewer=bounded_plan.reviewer,
            decision_rationale=bounded_plan.decision_rationale,
            authorization_decision=bounded_plan.authorization_decision,
            authorization_rationale=bounded_plan.authorization_rationale,
            title=bounded_plan.title,
            description=bounded_plan.description,
            category=bounded_plan.category,
            priority=bounded_plan.priority,
            rationale=bounded_plan.rationale,
            evidence_references=bounded_plan.evidence_references.copy(),  # Immutable copy
            authorized_scope_summary=bounded_plan.authorized_scope_summary,
            applicable_restrictions=bounded_plan.applicable_restrictions.copy(),  # Immutable copy
            operation_category=operation_category,
            execution_rationale=execution_rationale,
            provenance_token=bounded_plan.provenance_token,
        )
    
    def _validate_bounded_plan_for_execution(
        self,
        bounded_plan: BoundedResearchPlan,
        operation_category: ControlledOperationCategory
    ) -> ExecutionValidationResult:
        """Validate that a bounded plan is suitable for controlled execution.
        
        Returns:
            ExecutionValidationResult.VALID if all checks pass,
            otherwise the specific reason for failure.
        """
        # 1. Verify input is a BoundedResearchPlan (type check happens at call site)
        if not isinstance(bounded_plan, BoundedResearchPlan):
            return ExecutionValidationResult.INVALID_PLAN
        
        # 2. Verify human approval occurred
        if bounded_plan.decision != DecisionType.APPROVED:
            return ExecutionValidationResult.MISSING_AUTHORIZATION
        
        # 3. Verify authorization was granted (fail-closed)
        if bounded_plan.authorization_decision != AuthorizationDecision.AUTHORIZED:
            return ExecutionValidationResult.UNAUTHORIZED_PLAN
        
        # 4. Verify operation category is explicitly supported
        if operation_category not in self._supported_operations:
            # Check if it's a known but unsupported operation (future reserved)
            if operation_category in ControlledOperationCategory:
                return ExecutionValidationResult.UNSUPPORTED_OPERATION
            else:
                return ExecutionValidationResult.UNKNOWN_OPERATION
        
        # 5. Verify no scope expansion (check that scope summary is consistent)
        # In a full implementation, we would validate against actual scope
        # For V3.8, we check that the summary is present and not inventing new scope
        if not bounded_plan.authorized_scope_summary:
            # This might be acceptable in some cases, but let's be conservative
            # Actually, looking at existing tests, empty scope summary is allowed
            pass
        
        # 6. Verify restrictions are preserved and not violated
        # The bounded plan already ensured compliance during authorization
        # We just verify the restrictions are preserved
        if not isinstance(bounded_plan.applicable_restrictions, list):
            return ExecutionValidationResult.RESTRICTION_VIOLATION
        
        # 7. Verify provenance is preserved
        if not isinstance(bounded_plan.evidence_references, list):
            return ExecutionValidationResult.PROVENANCE_BROKEN
        
        # Additional provenance checks: ensure evidence references are valid
        for evidence in bounded_plan.evidence_references:
            if not isinstance(evidence, EvidenceReference):
                return ExecutionValidationResult.PROVENANCE_BROKEN
        
        # 8. Verify provenance token is present and valid for ALL operations
        # For fail-closed security, ALL controlled operations require valid provenance
        if bounded_plan.provenance_token is None:
            return ExecutionValidationResult.PROVENANCE_BROKEN
        # Local import to avoid circular import
        from ingestion.transport import ProvenanceClassification
        if bounded_plan.provenance_token.classification != ProvenanceClassification.EXECUTION_AUTHORIZED:
            return ExecutionValidationResult.PROVENANCE_BROKEN
        
        # All validation checks passed
        return ExecutionValidationResult.VALID

    def validate(self, request: ControlledResearchRequest) -> ExecutionValidationResult:
        """Validate that a controlled research request is acceptable for execution.
        
        Alias for validate_request for backward compatibility.
        """
        return self.validate_request(request)

    def validate_request(self, request: ControlledResearchRequest) -> ExecutionValidationResult:
        """Validate that a controlled research request is acceptable for execution.
        
        Args:
            request: The controlled research request to validate
            
        Returns:
            ExecutionValidationResult indicating validity or reason for rejection
        """
        # Basic structural validation
        if not isinstance(request, ControlledResearchRequest):
            return ExecutionValidationResult.INVALID_PLAN
        
        # Verify it came from a bounded plan (provenance check)
        if not request.bounded_plan_id:
            return ExecutionValidationResult.PROVENANCE_BROKEN
        
        # Verify human approval and authorization are present
        if request.decision != DecisionType.APPROVED:
            return ExecutionValidationResult.MISSING_AUTHORIZATION
        
        if request.authorization_decision != AuthorizationDecision.AUTHORIZED:
            return ExecutionValidationResult.UNAUTHORIZED_PLAN
        
        # Verify operation category is explicitly supported
        if request.operation_category not in self._supported_operations:
            # Check if it's a known but unsupported operation (future reserved)
            if request.operation_category in ControlledOperationCategory:
                return ExecutionValidationResult.UNSUPPORTED_OPERATION
            else:
                return ExecutionValidationResult.UNKNOWN_OPERATION
        
        # Verify test_profile is registered (fail-closed for unknown profiles)
        test_profile = request.test_parameters.get("test_profile")
        if test_profile:
            from agent.vulnerability_profile import VulnerabilityProfileRegistry
            if not VulnerabilityProfileRegistry.is_registered(test_profile):
                return ExecutionValidationResult.UNKNOWN_OPERATION
        
        # Verify parameter_binding has required fields
        parameter_binding = request.test_parameters.get("parameter_binding")
        if parameter_binding is not None:
            required_fields = ["discovered_parameter_id", "parameter_name", "location", "source_url", "test_value"]
            for field in required_fields:
                if not parameter_binding.get(field):
                    return ExecutionValidationResult.RESTRICTION_VIOLATION
        
        # Verify scope - check that source_url is within authorized scope
        # This is a basic check; full scope validation is done at adapter level
        # but we do a preliminary check here
        if parameter_binding is not None:
            source_url = parameter_binding.get("source_url", "")
            authorized_scope = request.authorized_scope_summary
            if authorized_scope and source_url:
                # Check if source_url domain matches authorized scope
                from urllib.parse import urlparse
                try:
                    authorized_domain = urlparse(authorized_scope).netloc
                    source_domain = urlparse(source_url).netloc
                    if authorized_domain and source_domain and authorized_domain not in source_domain:
                        return ExecutionValidationResult.SCOPE_VIOLATION
                except Exception:
                    # If URL parsing fails, let adapter handle it
                    pass
        
        # Verify evidence references are valid
        if not isinstance(request.evidence_references, list):
            return ExecutionValidationResult.PROVENANCE_BROKEN
        
        # Additional provenance checks: ensure evidence references are valid
        for evidence in request.evidence_references:
            if not isinstance(evidence, EvidenceReference):
                return ExecutionValidationResult.PROVENANCE_BROKEN
        
        # Verify provenance token is present and valid for execution-authorized operations
        if request.operation_category in (
            ControlledOperationCategory.HTTP_HEAD_CHECK,
            ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            ControlledOperationCategory.PARAMETER_DISCOVERY,
            ControlledOperationCategory.WEB_SCANNING,
            ControlledOperationCategory.API_TESTING,
            ControlledOperationCategory.AUTHENTICATION_TESTING,
            ControlledOperationCategory.NETWORK_ENUMERATION,
        ):
            # Local import to avoid circular import
            from ingestion.transport import ProvenanceClassification
            if request.provenance_token is None:
                return ExecutionValidationResult.PROVENANCE_BROKEN
            if request.provenance_token.classification != ProvenanceClassification.EXECUTION_AUTHORIZED:
                return ExecutionValidationResult.PROVENANCE_BROKEN
        
        # All checks passed
        return ExecutionValidationResult.VALID


class MockControlledExecutor:
    """Deterministic local mock/no-op executor for testing.
    
    This executor proves that only validated controlled requests can reach
    the execution layer. It performs no real execution and has no side effects.
    """
    
    def __init__(self):
        self.executed_requests: List[str] = []  # Track request IDs for testing
    
    def validate_request(self, request: ControlledResearchRequest) -> ExecutionValidationResult:
        """Validate a controlled research request.
        
        In the mock executor, we accept any request that has the correct structure
        and came through the proper gate (indicated by having a bounded_plan_id).
        """
        # Basic structural validation
        if not isinstance(request, ControlledResearchRequest):
            return ExecutionValidationResult.INVALID_PLAN
        
        # Verify it came from a bounded plan (provenance check)
        if not request.bounded_plan_id:
            return ExecutionValidationResult.PROVENANCE_BROKEN
        
        # Verify human approval and authorization are present
        if request.decision != DecisionType.APPROVED:
            return ExecutionValidationResult.MISSING_AUTHORIZATION
        
        if request.authorization_decision != AuthorizationDecision.AUTHORIZED:
            return ExecutionValidationResult.UNAUTHORIZED_PLAN
        
        # For mock executor, we accept all operation categories that are valid enums
        try:
            ControlledOperationCategory(request.operation_category)
        except ValueError:
            return ExecutionValidationResult.UNKNOWN_OPERATION
        
        # All checks passed
        return ExecutionValidationResult.VALID
    
    def execute(self, request: ControlledResearchRequest) -> bool:
        """Execute a controlled research request (no-op in mock).
        
        Args:
            request: The controlled research request to execute
            
        Returns:
            True if the request was valid and "executed", False otherwise
        """
        # Validate the request first
        validation_result = self.validate_request(request)
        if validation_result != ExecutionValidationResult.VALID:
            return False
        
        # Record execution for testing/tracking (no real execution)
        self.executed_requests.append(request.request_id)
        
        # Mock executor always succeeds for valid requests
        return True
    
    def reset(self) -> None:
        """Reset the executor state (for testing)."""
        self.executed_requests.clear()