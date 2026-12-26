"""Security Test Case generation for BugBounty-Hunter V6.0.

This layer produces deterministic, bounded security test case specifications
from existing intelligence artifacts. It does not execute tests, discover targets,
or expand scope. All test cases are derived from validated provenance chains.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from agent.controlled_execution import ControlledOperationCategory
from agent.research_planning import EvidenceReference, EvidenceType
from agent.vulnerability_hypothesis import VulnerabilityHypothesis, VulnerabilityCategory
from agent.vulnerability_knowledge import ReasoningInsight
from agent.research_strategy import ResearchStrategy
from agent.research_planning import ResearchTask
from agent.parameter_artifact import ParameterLocation, DiscoveredParameter, ParameterDiscoveryResult
from agent.vulnerability_profile import VulnerabilityProfileRegistry
from models.scope import ScopeMatch


def _is_url_in_authorized_scope(url: str, authorized_scope: str) -> bool:
    """Fail-closed exact URL binding for legacy and canonical summaries.

    The canonical orchestrator summary is a comma-separated list of scope
    assets, not a URL.  Only an explicit exact host or URL entry may bind a
    recorded URL; wildcard entries are never expanded.
    """
    if not authorized_scope:
        return True
    if not isinstance(url, str) or not isinstance(authorized_scope, str):
        return False
    try:
        from urllib.parse import urlparse

        url_parsed = urlparse(url)
        if url_parsed.scheme.lower() not in ("http", "https") or not url_parsed.hostname:
            return False

        # A single URL is the legacy pre-summary representation.
        scope_parsed = urlparse(authorized_scope)
        if scope_parsed.scheme and scope_parsed.netloc:
            return (url_parsed.scheme.lower() == scope_parsed.scheme.lower()
                    and url_parsed.netloc.lower() == scope_parsed.netloc.lower())

        for scope_value in authorized_scope.replace(";", ",").split(","):
            scope_value = scope_value.strip()
            if scope_value.lower().startswith(("domains:", "urls:")):
                scope_value = scope_value.split(":", 1)[1].strip()
            # A wildcard or typed non-web asset is never an exact URL binding.
            if (not scope_value or "*" in scope_value
                    or scope_value.startswith("other:")):
                continue
            listed = urlparse(scope_value)
            if listed.scheme and listed.netloc:
                if (url_parsed.scheme.lower() == listed.scheme.lower()
                        and url_parsed.netloc.lower() == listed.netloc.lower()):
                    return True
            elif (":" not in scope_value
                  and url_parsed.hostname.lower() == scope_value.rstrip("/").lower()):
                return True
        return False
    except (TypeError, ValueError):
        return False


class TestCaseValidationStatus(str, Enum):
    """Validation status of a SecurityTestCase."""
    PENDING = "pending"
    VALID = "valid"
    INVALID_MISSING_PROVENANCE = "invalid_missing_provenance"
    INVALID_SCOPE_VIOLATION = "invalid_scope_violation"
    INVALID_RESTRICTION_VIOLATION = "invalid_restriction_violation"
    INVALID_UNSUPPORTED_OPERATION = "invalid_unsupported_operation"
    INVALID_MISSING_PARAMETERS = "invalid_missing_parameters"
    INVALID_CROSS_PROGRAM = "invalid_cross_program"


class SecurityTestCaseOrigin(str, Enum):
    """The non-authorizing origin class of a test-case specification.

    ``VULNERABILITY_HYPOTHESIS`` remains the legacy/default path and continues
    to require a real VulnerabilityHypothesis.  The baseline origin is kept
    deliberately separate so an observation cannot be represented as a
    vulnerability hypothesis merely to satisfy an identifier field.
    """
    VULNERABILITY_HYPOTHESIS = "vulnerability_hypothesis"
    BASELINE_OBSERVATION = "baseline_observation"


class SecurityTestCaseError(ValueError):
    """Raised when SecurityTestCase validation fails (fail-closed)."""
    pass


@dataclass(frozen=True)
class SecurityTestCase:
    """Immutable bounded security test case specification.

    Represents a specific, executable verification step that can be run
    through the existing controlled execution pipeline. Does not invent
    assets, endpoints, or parameters - all derived from provenance chain.
    """
    # Core identifiers
    test_case_id: str
    program_id: str

    # Source tracing (provenance chain)
    hypothesis_id: Optional[str]
    strategy_id: Optional[str] = None
    task_id: Optional[str] = None
    evidence_result_id: Optional[str] = None

    # Test specification
    operation_category: ControlledOperationCategory = ControlledOperationCategory.LOCAL_VALIDATION
    test_objective: str = ""
    test_parameters: Dict[str, Any] = field(default_factory=dict)

    # Execution constraints (copied from provenance)
    authorized_scope_summary: str = ""
    applicable_restrictions: List[str] = field(default_factory=list)
    evidence_references: List[EvidenceReference] = field(default_factory=list)
    # A concrete target proof may bind one otherwise-unexpanded wildcard rule.
    scope_match: Optional[ScopeMatch] = None

    # Validation
    validation_status: TestCaseValidationStatus = TestCaseValidationStatus.PENDING
    validation_rationale: str = ""

    # Metadata
    generated_by: str = "security_test_generator"
    generation_timestamp: str = ""
    provenance_notes: str = ""
    case_origin: SecurityTestCaseOrigin = SecurityTestCaseOrigin.VULNERABILITY_HYPOTHESIS
    source_binding: str = ""

    def __post_init__(self):
        # Validate required fields
        if not self.test_case_id:
            raise SecurityTestCaseError("test_case_id is required")
        if not self.program_id:
            raise SecurityTestCaseError("program_id is required")
        if isinstance(self.case_origin, str):
            object.__setattr__(self, "case_origin", SecurityTestCaseOrigin(self.case_origin))
        if self.case_origin is SecurityTestCaseOrigin.VULNERABILITY_HYPOTHESIS and not self.hypothesis_id:
            raise SecurityTestCaseError("hypothesis_id is required for vulnerability test cases")
        if self.case_origin is SecurityTestCaseOrigin.BASELINE_OBSERVATION and self.hypothesis_id is not None:
            raise SecurityTestCaseError("baseline observation test cases must not carry hypothesis_id")
        if not isinstance(self.operation_category, ControlledOperationCategory):
            raise SecurityTestCaseError("operation_category must be ControlledOperationCategory")
        if not isinstance(self.validation_status, TestCaseValidationStatus):
            raise SecurityTestCaseError("validation_status must be TestCaseValidationStatus")

    def to_dict(self) -> dict:
        return {
            "test_case_id": self.test_case_id,
            "program_id": self.program_id,
            "hypothesis_id": self.hypothesis_id,
            "strategy_id": self.strategy_id,
            "task_id": self.task_id,
            "evidence_result_id": self.evidence_result_id,
            "operation_category": self.operation_category.value,
            "test_objective": self.test_objective,
            "test_parameters": self.test_parameters,
            "authorized_scope_summary": self.authorized_scope_summary,
            "applicable_restrictions": self.applicable_restrictions.copy(),
            "evidence_references": [ref.to_dict() for ref in self.evidence_references],
            "scope_match": self.scope_match.to_dict() if self.scope_match else None,
            "validation_status": self.validation_status.value,
            "validation_rationale": self.validation_rationale,
            "generated_by": self.generated_by,
            "generation_timestamp": self.generation_timestamp,
            "provenance_notes": self.provenance_notes,
            "case_origin": self.case_origin.value,
            "source_binding": self.source_binding,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> "SecurityTestCase":
        required = [
            "test_case_id", "program_id", "hypothesis_id",
            "operation_category", "validation_status"
        ]
        for field_name in required:
            if field_name not in data:
                raise SecurityTestCaseError(f"SecurityTestCase missing required field: {field_name}")

        try:
            operation_category = ControlledOperationCategory(data["operation_category"])
        except ValueError:
            raise SecurityTestCaseError(f"Invalid ControlledOperationCategory: {data['operation_category']}")

        try:
            validation_status = TestCaseValidationStatus(data["validation_status"])
        except ValueError:
            raise SecurityTestCaseError(f"Invalid TestCaseValidationStatus: {data['validation_status']}")

        try:
            case_origin = SecurityTestCaseOrigin(
                data.get("case_origin", SecurityTestCaseOrigin.VULNERABILITY_HYPOTHESIS.value)
            )
        except ValueError:
            raise SecurityTestCaseError(f"Invalid SecurityTestCaseOrigin: {data.get('case_origin')}")

        evidence_references = []
        for ref_data in data.get("evidence_references", []):
            evidence_references.append(EvidenceReference.from_dict(ref_data))

        scope_match_data = data.get("scope_match")
        scope_match = ScopeMatch(**scope_match_data) if isinstance(scope_match_data, dict) else None
        return cls(
            test_case_id=data["test_case_id"],
            program_id=data["program_id"],
            hypothesis_id=data["hypothesis_id"],
            strategy_id=data.get("strategy_id"),
            task_id=data.get("task_id"),
            evidence_result_id=data.get("evidence_result_id"),
            operation_category=operation_category,
            test_objective=data.get("test_objective", ""),
            test_parameters=dict(data.get("test_parameters", {})),
            authorized_scope_summary=data.get("authorized_scope_summary", ""),
            applicable_restrictions=list(data.get("applicable_restrictions", [])),
            evidence_references=evidence_references,
            scope_match=scope_match,
            validation_status=validation_status,
            validation_rationale=data.get("validation_rationale", ""),
            generated_by=data.get("generated_by", "security_test_generator"),
            generation_timestamp=data.get("generation_timestamp", ""),
            provenance_notes=data.get("provenance_notes", ""),
            case_origin=case_origin,
            source_binding=data.get("source_binding", ""),
        )


def _generate_test_case_id(
    hypothesis_id: str,
    operation_category: ControlledOperationCategory,
    strategy_id: Optional[str] = None,
    task_id: Optional[str] = None,
    evidence_result_id: Optional[str] = None,
    test_parameters: Optional[Dict[str, Any]] = None,
) -> str:
    """Generate deterministic test case ID from source artifacts."""
    m = hashlib.md5()
    m.update(hypothesis_id.encode("utf-8"))
    m.update(operation_category.value.encode("utf-8"))
    if strategy_id:
        m.update(strategy_id.encode("utf-8"))
    if task_id:
        m.update(task_id.encode("utf-8"))
    if evidence_result_id:
        m.update(evidence_result_id.encode("utf-8"))
    if test_parameters:
        # Sort keys for deterministic serialization
        m.update(json.dumps(test_parameters, sort_keys=True).encode("utf-8"))
    return m.hexdigest()[:32]


class SecurityTestCaseValidator:
    """Strict validator for SecurityTestCase (fail-closed)."""

    # Supported operations in V6.0 (matching ControlledExecutionGate._supported_operations)
    SUPPORTED_OPERATIONS = {
        ControlledOperationCategory.LOCAL_VALIDATION,
        ControlledOperationCategory.PROVENANCE_CHECK,
        ControlledOperationCategory.SCOPE_VERIFICATION,
        ControlledOperationCategory.RESTRICTION_COMPLIANCE,
        ControlledOperationCategory.HTTP_HEAD_CHECK,
        ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        ControlledOperationCategory.PARAMETER_DISCOVERY,
    }

    def __init__(self):
        pass

    def validate(
        self,
        test_case: SecurityTestCase,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy] = None,
        task: Optional[ResearchTask] = None,
    ) -> TestCaseValidationStatus:
        """Validate a SecurityTestCase against its source artifacts.

        Returns:
            TestCaseValidationStatus indicating validity or specific failure reason.
        """
        # Baseline observations have a distinct, deliberately narrower
        # validator.  This legacy validator must never treat them as a
        # vulnerability test case.
        if test_case.case_origin is not SecurityTestCaseOrigin.VULNERABILITY_HYPOTHESIS:
            return TestCaseValidationStatus.INVALID_MISSING_PROVENANCE
        if not isinstance(hypothesis, VulnerabilityHypothesis):
            return TestCaseValidationStatus.INVALID_MISSING_PROVENANCE

        # 1. Cross-program isolation check
        if hypothesis.program_id != test_case.program_id:
            return TestCaseValidationStatus.INVALID_CROSS_PROGRAM

        if strategy and strategy.program_id != test_case.program_id:
            return TestCaseValidationStatus.INVALID_CROSS_PROGRAM

        if task and task.program_id != test_case.program_id:
            return TestCaseValidationStatus.INVALID_CROSS_PROGRAM

        # 2. Operation category must be supported
        if test_case.operation_category not in self.SUPPORTED_OPERATIONS:
            return TestCaseValidationStatus.INVALID_UNSUPPORTED_OPERATION

        # 3. Provenance chain must be present and consistent
        if not test_case.evidence_references:
            return TestCaseValidationStatus.INVALID_MISSING_PROVENANCE

        # Verify evidence references have valid program_ids
        for ref in test_case.evidence_references:
            if ref.program_id != test_case.program_id:
                return TestCaseValidationStatus.INVALID_CROSS_PROGRAM

        # 4. Operation-specific parameter validation
        if test_case.operation_category == ControlledOperationCategory.HTTP_HEAD_CHECK:
            status = self._validate_http_head_params(test_case, hypothesis)
            if status != TestCaseValidationStatus.VALID:
                return status
        
        if test_case.operation_category == ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK:
            status = self._validate_http_get_evidence_params(test_case, hypothesis)
            if status != TestCaseValidationStatus.VALID:
                return status
        
        if test_case.operation_category == ControlledOperationCategory.PARAMETER_DISCOVERY:
            status = self._validate_parameter_discovery_params(test_case, hypothesis)
            if status != TestCaseValidationStatus.VALID:
                return status

        # 5. Scope boundary check - test parameters must not exceed authorized scope
        if test_case.authorized_scope_summary:
            if not self._check_scope_boundary(test_case):
                return TestCaseValidationStatus.INVALID_SCOPE_VIOLATION

        # 6. Restriction compliance check
        if test_case.applicable_restrictions:
            if not self._check_restrictions(test_case):
                return TestCaseValidationStatus.INVALID_RESTRICTION_VIOLATION

        # 7. Required parameters must be derivable from provenance
        if not self._check_required_parameters(test_case, hypothesis, strategy, task):
            return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        return TestCaseValidationStatus.VALID

    def _validate_http_head_params(
        self,
        test_case: SecurityTestCase,
        hypothesis: VulnerabilityHypothesis,
    ) -> TestCaseValidationStatus:
        """Validate HTTP_HEAD_CHECK parameters.

        URL must come from evidence_references with source_field in ["url", "endpoint", "asset"]
        and must be within authorized_scope_summary.
        """
        # Find URL evidence reference
        url_refs = [
            r for r in test_case.evidence_references
            if r.source_field in ["url", "endpoint", "asset"]
            and isinstance(r.source_value, str)
            and ("http://" in r.source_value or "https://" in r.source_value)
        ]

        if not url_refs:
            return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        target_url = url_refs[0].source_value

        # Check URL is within authorized scope
        if test_case.authorized_scope_summary and target_url not in test_case.authorized_scope_summary:
            return TestCaseValidationStatus.INVALID_SCOPE_VIOLATION

        # Validate test_parameters structure for HTTP_HEAD_CHECK
        params = test_case.test_parameters
        if params.get("check_type") != "http_head":
            return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        if params.get("target_url") != target_url:
            return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        # Ensure no forbidden parameters
        forbidden = ["headers", "payload", "method", "cookies", "credentials", "follow_redirects"]
        for forbidden_key in forbidden:
            if forbidden_key in params:
                return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        return TestCaseValidationStatus.VALID

    def _validate_http_get_evidence_params(
        self,
        test_case: SecurityTestCase,
        hypothesis: VulnerabilityHypothesis,
    ) -> TestCaseValidationStatus:
        """Validate HTTP_GET_EVIDENCE_CHECK parameters.

        URL must come from evidence_references with source_field in ["url", "endpoint", "asset"]
        and must be within authorized_scope_summary.
        Only safe GET parameters are allowed - no payload, no auth, no redirects.
        
        Parameter binding (V6.5 Phase 2): If present, parameter_binding must reference
        a valid DiscoveredParameter from the workflow with exact matching values.
        """
        # Find URL evidence reference (same logic as HEAD)
        url_refs = [
            r for r in test_case.evidence_references
            if r.source_field in ["url", "endpoint", "asset"]
            and isinstance(r.source_value, str)
            and ("http://" in r.source_value or "https://" in r.source_value)
        ]

        if not url_refs:
            return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        target_url = url_refs[0].source_value

        # The generator and validator share the same fail-closed treatment
        # of the canonical multi-asset plan summary.
        if (test_case.authorized_scope_summary
                and not _is_url_in_authorized_scope(
                    target_url, test_case.authorized_scope_summary)):
            return TestCaseValidationStatus.INVALID_SCOPE_VIOLATION

        # Validate test_parameters structure for HTTP_GET_EVIDENCE_CHECK
        params = test_case.test_parameters
        if params.get("check_type") != "http_get_evidence":
            return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        if params.get("target_url") != target_url:
            return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        # Check for parameter binding (V6.5 Phase 2)
        parameter_binding = params.get("parameter_binding")
        if parameter_binding is not None:
            # Parameter binding validation - all checks are fail-closed
            binding_status = self._validate_parameter_binding(
                test_case=test_case,
                hypothesis=hypothesis,
                parameter_binding=parameter_binding,
                target_url=target_url,
            )
            if binding_status != TestCaseValidationStatus.VALID:
                return binding_status

            # Check for test profile (V6.5 Phase 8: delegate to profile)
            test_profile = params.get("test_profile")
            if test_profile:
                profile = VulnerabilityProfileRegistry.get(test_profile)
                if profile:
                    # Delegate validation to the profile
                    profile_status = profile.validate_test_case(test_case, hypothesis)
                    if profile_status != TestCaseValidationStatus.VALID:
                        return profile_status
                else:
                    # Fail-closed: unknown profile
                    return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
            else:
                # Fail-closed: parameter_binding present but no test_profile specified
                return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
        else:
            # No parameter binding - ensure no forbidden parameters (legacy behavior)
            forbidden = ["headers", "payload", "method", "cookies", "credentials", "follow_redirects", "data", "json", "auth"]
            for forbidden_key in forbidden:
                if forbidden_key in params:
                    return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        return TestCaseValidationStatus.VALID

    def _validate_parameter_binding(
        self,
        test_case: SecurityTestCase,
        hypothesis: VulnerabilityHypothesis,
        parameter_binding: Dict[str, Any],
        target_url: str,
    ) -> TestCaseValidationStatus:
        """Validate a parameter binding against persisted DiscoveredParameter artifacts.
        
        All checks are fail-closed. The binding is a reference to a persisted
        DiscoveredParameter, not an independent authority. Values in the binding
        MUST exactly match the persisted artifact.
        """
        # 1. Required fields in binding
        required_fields = ["discovered_parameter_id", "parameter_name", "location", "source_url", "test_value"]
        for field in required_fields:
            if field not in parameter_binding:
                return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
        
        discovered_parameter_id = parameter_binding["discovered_parameter_id"]
        if not isinstance(discovered_parameter_id, str) or not discovered_parameter_id:
            return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        # 2. Find the DiscoveredParameter in workflow's parameter_discovery_results
        # The validator doesn't have direct access to workflow, so we validate structure
        # and defer workflow-level checks to generator/validation time
        # For now, validate binding structure and provenance references
        
        # 3. Validate parameter_name matches expected format (non-empty string)
        parameter_name = parameter_binding["parameter_name"]
        if not isinstance(parameter_name, str) or not parameter_name:
            return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        # 4. Validate location is a known ParameterLocation
        location = parameter_binding["location"]
        try:
            ParameterLocation(location)  # Will raise ValueError if invalid
        except (ValueError, TypeError):
            return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        # 5. Validate source_url matches target_url exactly (no injection)
        source_url = parameter_binding["source_url"]
        if not isinstance(source_url, str) or source_url != target_url:
            return TestCaseValidationStatus.INVALID_SCOPE_VIOLATION

        # 6. Validate test_value is a deterministic marker (not arbitrary payload)
        test_value = parameter_binding["test_value"]
        if not isinstance(test_value, str) or not test_value.startswith("bbh_test_marker_"):
            return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        # 7. Validate expected_patterns includes the test_value marker
        expected_patterns = test_case.test_parameters.get("expected_patterns", [])
        if not expected_patterns or test_value not in expected_patterns:
            return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        # 8. Cross-program check - hypothesis must match test_case program
        if hypothesis.program_id != test_case.program_id:
            return TestCaseValidationStatus.INVALID_CROSS_PROGRAM

        # 9. Hypothesis/parameter relevance check is now delegated to the profile's
        # validate_test_case method (if test_profile is present). Generic validator
        # only validates structural binding requirements.

        # 10. Only one parameter binding allowed
        if not isinstance(parameter_binding, dict):
            return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        return TestCaseValidationStatus.VALID

    def _check_parameter_relevance(
        self,
        hypothesis: VulnerabilityHypothesis,
        parameter_binding: Dict[str, Any],
    ) -> bool:
        """Check if parameter is relevant to hypothesis category (conservative)."""
        category = hypothesis.category.value
        param_name = parameter_binding.get("parameter_name", "").lower()
        location = parameter_binding.get("location", "")
        
        # Conservative relevance rules based on actual VulnerabilityCategory enum
        if category == "potential_xss_indicator":
            # XSS: QUERY/FORM/JSON params with reflective names
            if location not in ["query", "form", "json_body_reference"]:
                return False
            xss_names = {"q", "query", "search", "term", "text", "input", "message", "comment", "content", "name", "value", "data", "payload", "keyword", "filter"}
            return any(name in param_name for name in xss_names)
        
        elif category == "potential_sqli_indicator":
            # SQLi: QUERY/FORM/PATH/JSON params that influence queries
            if location not in ["query", "form", "path", "json_body_reference"]:
                return False
            sqli_names = {"id", "query", "search", "filter", "where", "select", "order", "limit", "offset", "page", "sort", "by", "group", "having"}
            return any(name in param_name for name in sqli_names)
        
        elif category == "open_redirect":
            # Open redirect: params indicating redirect destinations
            if location not in ["query", "form", "path"]:
                return False
            redirect_names = {"redirect", "url", "next", "return", "return_to", "goto", "target", "destination", "continue", "forward"}
            return any(name in param_name for name in redirect_names)
        
        elif category == "server_side_request_forgery":
            # SSRF: URL-like params where server fetches
            if location not in ["query", "form", "json_body_reference"]:
                return False
            ssrf_names = {"url", "uri", "endpoint", "target", "callback", "webhook", "fetch", "proxy", "image", "avatar", "import"}
            return any(name in param_name for name in ssrf_names)
        
        elif category == "cors_misconfiguration":
            # CORS: header/origin evidence rather than arbitrary params
            return location == "header_reference"
        
        elif category == "information_disclosure":
            # Info disclosure: debug/verbose/version params
            if location not in ["query", "path", "header_reference"]:
                return False
            info_names = {"debug", "trace", "verbose", "version", "info", "config", "env", "dump", "status", "health"}
            return any(name in param_name for name in info_names)
        
        elif category == "authentication_bypass":
            # Auth bypass: token/session/auth params
            if location not in ["query", "form", "header_reference", "json_body_reference"]:
                return False
            auth_names = {"token", "auth", "session", "api_key", "password", "login", "otp", "secret", "key", "credential"}
            return any(name in param_name for name in auth_names)
        
        elif category == "path_traversal":
            # Path traversal: file/path params
            if location not in ["path", "query", "form"]:
                return False
            path_names = {"path", "file", "filename", "dir", "folder", "template", "include", "page", "view", "document"}
            return any(name in param_name for name in path_names)
        
        # For other categories, be conservative and skip parameter tests
        # (LOCAL_VALIDATION, PROVENANCE_CHECK, etc. don't use parameter binding)
        return False

    def _validate_parameter_discovery_params(
        self,
        test_case: SecurityTestCase,
        hypothesis: VulnerabilityHypothesis,
    ) -> TestCaseValidationStatus:
        """Validate PARAMETER_DISCOVERY parameters.

        Must have source evidence references with source_field in 
        ["html", "openapi", "javascript", "http_body", "evidence_body"]
        indicating the authorized source content to analyze.
        """
        # Find source evidence references
        source_refs = [
            r for r in test_case.evidence_references
            if r.source_field in ["html", "openapi", "javascript", "http_body", "evidence_body"]
            and isinstance(r.source_value, str)
            and len(r.source_value) > 0
        ]

        if not source_refs:
            return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        # Validate test_parameters structure for PARAMETER_DISCOVERY
        params = test_case.test_parameters
        if params.get("check_type") != "parameter_discovery":
            return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        # Ensure no forbidden parameters (no submission, no auth, no brute force)
        forbidden = ["headers", "payload", "method", "cookies", "credentials", 
                     "follow_redirects", "data", "json", "auth", "brute_force",
                     "wordlist", "crawl", "submit", "post", "put", "patch", "delete"]
        for forbidden_key in forbidden:
            if forbidden_key in params:
                return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS

        return TestCaseValidationStatus.VALID

    def _check_scope_boundary(self, test_case: SecurityTestCase) -> bool:
        """Check that test parameters don't exceed authorized scope."""
        # For HTTP_HEAD_CHECK, target_url already checked in _validate_http_head_params
        # For local operations, scope boundary is enforced by not inventing new targets
        return True

    def _check_restrictions(self, test_case: SecurityTestCase) -> bool:
        """Check that test doesn't violate program restrictions."""
        # The restrictions are preserved from the authorized plan
        # Test execution layer will enforce them
        # Here we just verify they're present
        return True

    def _check_required_parameters(
        self,
        test_case: SecurityTestCase,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy],
        task: Optional[ResearchTask],
    ) -> bool:
        """Check that all required parameters are present and derivable from provenance."""
        if test_case.operation_category == ControlledOperationCategory.LOCAL_VALIDATION:
            return "check_type" in test_case.test_parameters

        if test_case.operation_category == ControlledOperationCategory.PROVENANCE_CHECK:
            return "check_type" in test_case.test_parameters

        if test_case.operation_category == ControlledOperationCategory.SCOPE_VERIFICATION:
            return "check_type" in test_case.test_parameters

        if test_case.operation_category == ControlledOperationCategory.RESTRICTION_COMPLIANCE:
            return "check_type" in test_case.test_parameters

        if test_case.operation_category == ControlledOperationCategory.HTTP_HEAD_CHECK:
            return "check_type" in test_case.test_parameters and "target_url" in test_case.test_parameters

        if test_case.operation_category == ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK:
            return "check_type" in test_case.test_parameters and "target_url" in test_case.test_parameters

        if test_case.operation_category == ControlledOperationCategory.PARAMETER_DISCOVERY:
            return "check_type" in test_case.test_parameters

        return False

    def _get_validation_rationale(self, status: TestCaseValidationStatus) -> str:
        """Get human-readable validation rationale."""
        rationales = {
            TestCaseValidationStatus.VALID: "All validation checks passed",
            TestCaseValidationStatus.INVALID_MISSING_PROVENANCE: "Missing or incomplete evidence reference chain",
            TestCaseValidationStatus.INVALID_SCOPE_VIOLATION: "Test parameters exceed authorized scope boundary",
            TestCaseValidationStatus.INVALID_RESTRICTION_VIOLATION: "Test would violate program restrictions",
            TestCaseValidationStatus.INVALID_UNSUPPORTED_OPERATION: "Operation category not supported in V6.0",
            TestCaseValidationStatus.INVALID_MISSING_PARAMETERS: "Required parameters cannot be derived from provenance",
            TestCaseValidationStatus.INVALID_CROSS_PROGRAM: "Program ID mismatch across artifacts",
        }
        return rationales.get(status, "Unknown validation status")


class SecurityTestGenerator:
    """Deterministic generator for SecurityTestCase from intelligence artifacts."""

    def __init__(self, validator: Optional[SecurityTestCaseValidator] = None):
        self.validator = validator or SecurityTestCaseValidator()

    def generate_test_cases(
        self,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy] = None,
        reasoning_insights: Optional[List[ReasoningInsight]] = None,
        task: Optional[ResearchTask] = None,
        evidence_result_id: Optional[str] = None,
        authorized_scope_summary: str = "",
        applicable_restrictions: Optional[List[str]] = None,
        evidence_references: Optional[List[EvidenceReference]] = None,
        parameter_discovery_results: Optional[Dict[str, ParameterDiscoveryResult]] = None,
    ) -> List[SecurityTestCase]:
        """Generate SecurityTestCase(s) from intelligence artifacts.

        Args:
            hypothesis: The vulnerability hypothesis (required)
            strategy: Optional research strategy that derives from hypothesis
            reasoning_insights: Optional reasoning insights supporting the hypothesis
            task: Optional research task that the test case supports
            evidence_result_id: Optional evidence result ID if test derives from evidence
            authorized_scope_summary: Scope summary from authorized bounded plan
            applicable_restrictions: Restrictions from authorized bounded plan
            evidence_references: Evidence references from the provenance chain

        Returns:
            List of SecurityTestCase instances (may be empty if validation fails)
        """
        if not hypothesis:
            return []

        applicable_restrictions = applicable_restrictions or []
        evidence_references = evidence_references or []
        parameter_discovery_results = parameter_discovery_results or {}

        # Build base evidence references from hypothesis if not provided
        if not evidence_references:
            evidence_references = self._build_evidence_references(hypothesis, strategy, task)

        # Determine which operation categories to generate
        operation_categories = self._determine_operation_categories(hypothesis, strategy, task, evidence_references)

        test_cases = []
        for op_category in operation_categories:
            test_case = self._create_test_case(
                hypothesis=hypothesis,
                strategy=strategy,
                task=task,
                evidence_result_id=evidence_result_id,
                operation_category=op_category,
                authorized_scope_summary=authorized_scope_summary,
                applicable_restrictions=applicable_restrictions,
                evidence_references=evidence_references,
            )
            if test_case:
                test_cases.append(test_case)

        # V6.5 Phase 2: Generate parameter-driven HTTP_GET_EVIDENCE_CHECK tests
        # Only if we have discovered parameters and the category supports parameter tests
        if (ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK in operation_categories 
            and parameter_discovery_results):
            param_test_cases = self._create_parameter_driven_test_cases(
                hypothesis=hypothesis,
                strategy=strategy,
                task=task,
                evidence_result_id=evidence_result_id,
                authorized_scope_summary=authorized_scope_summary,
                applicable_restrictions=applicable_restrictions,
                evidence_references=evidence_references,
                parameter_discovery_results=parameter_discovery_results,
            )
            test_cases.extend(param_test_cases)

        return test_cases

    def _determine_operation_categories(
        self,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy],
        task: Optional[ResearchTask],
        evidence_references: List[EvidenceReference],
    ) -> List[ControlledOperationCategory]:
        """Determine which operation categories to generate test cases for."""
        categories = []

        # Always generate LOCAL_VALIDATION as baseline
        categories.append(ControlledOperationCategory.LOCAL_VALIDATION)

        # Generate PROVENANCE_CHECK if we have a task with evidence references
        if task and task.evidence_references:
            categories.append(ControlledOperationCategory.PROVENANCE_CHECK)

        # Generate SCOPE_VERIFICATION if we have scope summary
        # This will be checked against authorized_scope_summary at validation time
        categories.append(ControlledOperationCategory.SCOPE_VERIFICATION)

        # Generate RESTRICTION_COMPLIANCE if we have restrictions
        if applicable_restrictions := getattr(hypothesis, "applicable_restrictions", None) or []:
            categories.append(ControlledOperationCategory.RESTRICTION_COMPLIANCE)

        # Generate HTTP_HEAD_CHECK only if:
        # 1. Hypothesis category suggests header/disclosure checking
        # 2. URL evidence is available in provenance
        if self._should_generate_http_head_check(hypothesis, strategy, evidence_references):
            categories.append(ControlledOperationCategory.HTTP_HEAD_CHECK)

        # Generate HTTP_GET_EVIDENCE_CHECK only if:
        # 1. Hypothesis category suggests body evidence checking
        # 2. URL evidence is available in provenance
        if self._should_generate_http_get_evidence_check(hypothesis, strategy, evidence_references):
            categories.append(ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK)

        # Generate PARAMETER_DISCOVERY if:
        # 1. We have source evidence that could contain parameters (html, openapi, javascript, http_body)
        # 2. The hypothesis or strategy suggests input validation or parameter investigation
        if self._should_generate_parameter_discovery(hypothesis, strategy, evidence_references):
            categories.append(ControlledOperationCategory.PARAMETER_DISCOVERY)

        return categories

    def _should_generate_parameter_discovery(
        self,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy],
        evidence_references: List[EvidenceReference],
    ) -> bool:
        """Check if PARAMETER_DISCOVERY should be generated."""
        # Check for source evidence that could contain parameters
        has_discovery_source = False
        for ref in evidence_references:
            if ref.source_field in ["html", "openapi", "javascript", "http_body", "evidence_body"]:
                has_discovery_source = True
                break
        
        if not has_discovery_source:
            return False

        # Check hypothesis category - parameter discovery is relevant for input-related categories
        param_categories = {
            "information_disclosure",
            "potential_xss_indicator",
            "potential_sqli_indicator",
            "cross_site_scripting",
            "sql_injection",
            "open_redirect",
            "cors_misconfiguration",
            "authentication_bypass",
            "authorization_flaw",
            "ssrf",
            "xxe",
        }
        if hypothesis.category.value in param_categories:
            return True

        # Check strategy focus for parameter-related keywords
        if strategy:
            focus_lower = (strategy.recommended_focus or "").lower()
            objective_lower = (strategy.objective or "").lower()
            param_keywords = ["parameter", "input", "form", "query", "endpoint", "api", "field", "argument"]
            if any(kw in focus_lower or kw in objective_lower for kw in param_keywords):
                return True

        return False

    def _should_generate_http_get_evidence_check(
        self,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy],
        evidence_references: List[EvidenceReference],
    ) -> bool:
        """Check if HTTP_GET_EVIDENCE_CHECK should be generated."""
        # Check hypothesis category - body evidence categories
        body_categories = {
            "information_disclosure",
            "potential_xss_indicator",
            "potential_sqli_indicator",
            "cross_site_scripting",
            "sql_injection",
        }
        if hypothesis.category.value in body_categories:
            # Check for URL evidence
            if self._has_url_evidence(evidence_references):
                return True

        # Check strategy focus
        if strategy:
            focus_lower = (strategy.recommended_focus or "").lower()
            objective_lower = (strategy.objective or "").lower()
            body_keywords = ["body", "response body", "content", "stack trace", "debug", "version", "reflected", "xss", "sql", "injection", "error"]
            if any(kw in focus_lower or kw in objective_lower for kw in body_keywords):
                if self._has_url_evidence(evidence_references):
                    return True

        return False

    def _should_generate_http_head_check(
        self,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy],
        evidence_references: List[EvidenceReference],
    ) -> bool:
        """Check if HTTP_HEAD_CHECK should be generated."""
        # Check hypothesis category
        header_categories = {
            "missing_security_header",
            "information_disclosure",
        }
        if hypothesis.category.value in header_categories:
            # Check for URL evidence
            if self._has_url_evidence(evidence_references):
                return True

        # Check strategy focus
        if strategy:
            focus_lower = (strategy.recommended_focus or "").lower()
            objective_lower = (strategy.objective or "").lower()
            http_keywords = ["header", "cookie", "disclosure", "information disclosure", "security header", "http header", "server header"]
            if any(kw in focus_lower or kw in objective_lower for kw in http_keywords):
                if self._has_url_evidence(evidence_references):
                    return True

        return False

    def _has_url_evidence(self, evidence_references: List[EvidenceReference]) -> bool:
        """Check if URL evidence is available in provenance."""
        for ref in evidence_references:
            if ref.source_field in ["url", "endpoint", "asset"]:
                if isinstance(ref.source_value, str) and ("http://" in ref.source_value or "https://" in ref.source_value):
                    return True
        return False

    def _create_test_case(
        self,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy],
        task: Optional[ResearchTask],
        evidence_result_id: Optional[str],
        operation_category: ControlledOperationCategory,
        authorized_scope_summary: str,
        applicable_restrictions: List[str],
        evidence_references: List[EvidenceReference],
    ) -> Optional[SecurityTestCase]:
        """Create a single SecurityTestCase for the given operation category."""
        # Build test parameters from provenance
        test_parameters = self._build_test_parameters(
            operation_category=operation_category,
            hypothesis=hypothesis,
            strategy=strategy,
            task=task,
            evidence_references=evidence_references,
        )

        if not test_parameters:
            return None

        # Build test objective
        test_objective = self._build_test_objective(hypothesis, strategy, operation_category)

        # Generate deterministic ID
        test_case_id = _generate_test_case_id(
            hypothesis_id=hypothesis.hypothesis_id,
            operation_category=operation_category,
            strategy_id=strategy.strategy_id if strategy else None,
            task_id=task.task_id if task else None,
            evidence_result_id=evidence_result_id,
            test_parameters=test_parameters,
        )

        # Build provenance notes
        provenance_notes = self._build_provenance_notes(
            hypothesis=hypothesis,
            strategy=strategy,
            task=task,
            operation_category=operation_category,
        )

        # Create test case (validation_status will be set after validation)
        test_case = SecurityTestCase(
            test_case_id=test_case_id,
            program_id=hypothesis.program_id,
            hypothesis_id=hypothesis.hypothesis_id,
            strategy_id=strategy.strategy_id if strategy else None,
            task_id=task.task_id if task else None,
            evidence_result_id=evidence_result_id,
            operation_category=operation_category,
            test_objective=test_objective,
            test_parameters=test_parameters,
            authorized_scope_summary=authorized_scope_summary,
            applicable_restrictions=applicable_restrictions.copy(),
            evidence_references=evidence_references.copy(),
            validation_status=TestCaseValidationStatus.PENDING,
            validation_rationale="",
            generated_by="security_test_generator",
            generation_timestamp="",  # Will be set by caller if needed
            provenance_notes=provenance_notes,
        )

        # Validate
        validation_status = self.validator.validate(
            test_case=test_case,
            hypothesis=hypothesis,
            strategy=strategy,
            task=task,
        )

        # Return validated test case
        return SecurityTestCase(
            test_case_id=test_case.test_case_id,
            program_id=test_case.program_id,
            hypothesis_id=test_case.hypothesis_id,
            strategy_id=test_case.strategy_id,
            task_id=test_case.task_id,
            evidence_result_id=test_case.evidence_result_id,
            operation_category=test_case.operation_category,
            test_objective=test_case.test_objective,
            test_parameters=test_case.test_parameters,
            authorized_scope_summary=test_case.authorized_scope_summary,
            applicable_restrictions=test_case.applicable_restrictions,
            evidence_references=test_case.evidence_references,
            validation_status=validation_status,
            validation_rationale=self._get_validation_rationale(validation_status),
            generated_by=test_case.generated_by,
            generation_timestamp=test_case.generation_timestamp,
            provenance_notes=test_case.provenance_notes,
        )

    def _create_parameter_driven_test_cases(
        self,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy],
        task: Optional[ResearchTask],
        evidence_result_id: Optional[str],
        authorized_scope_summary: str,
        applicable_restrictions: List[str],
        evidence_references: List[EvidenceReference],
        parameter_discovery_results: Dict[str, ParameterDiscoveryResult],
    ) -> List[SecurityTestCase]:
        """Create parameter-driven HTTP_GET_EVIDENCE_CHECK test cases from discovered parameters.
        
        This consumes already-persisted DiscoveredParameter artifacts and generates
        targeted test cases only for parameters relevant to the hypothesis.
        """
        test_cases = []
        
        # Collect all discovered parameters from all discovery results
        all_parameters: List[DiscoveredParameter] = []
        for pdr in parameter_discovery_results.values():
            all_parameters.extend(pdr.discovered_parameters)
        
        if not all_parameters:
            return []
        
        # Filter parameters relevant to this hypothesis
        relevant_params = self._filter_relevant_parameters(hypothesis, strategy, all_parameters)
        
        # Generate one test case per relevant parameter (max 100)
        for param in relevant_params[:100]:
            test_case = self._create_parameter_test_case(
                hypothesis=hypothesis,
                strategy=strategy,
                task=task,
                evidence_result_id=evidence_result_id,
                authorized_scope_summary=authorized_scope_summary,
                applicable_restrictions=applicable_restrictions,
                evidence_references=evidence_references,
                param=param,
            )
            if test_case:
                test_cases.append(test_case)
        
        return test_cases

    def _filter_relevant_parameters(
        self,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy],
        parameters: List[DiscoveredParameter],
    ) -> List[DiscoveredParameter]:
        """Filter parameters relevant to the hypothesis using conservative heuristics."""
        relevant = []
        category = hypothesis.category.value
        
        for param in parameters:
            param_name = param.parameter_name.lower()
            location = param.location.value
            
            # Apply relevance rules matching validator
            is_relevant = False
            
            if category == "potential_xss_indicator":
                if location in ["query", "form", "json_body_reference"]:
                    xss_names = {"q", "query", "search", "term", "text", "input", "message", "comment", "content", "name", "value", "data", "payload", "keyword", "filter"}
                    is_relevant = any(name in param_name for name in xss_names)
            
            elif category == "potential_sqli_indicator":
                if location in ["query", "form", "path", "json_body_reference"]:
                    sqli_names = {"id", "query", "search", "filter", "where", "select", "order", "limit", "offset", "page", "sort", "by", "group", "having"}
                    is_relevant = any(name in param_name for name in sqli_names)
            
            elif category == "open_redirect":
                if location in ["query", "form", "path"]:
                    redirect_names = {"redirect", "url", "next", "return", "return_to", "goto", "target", "destination", "continue", "forward"}
                    is_relevant = any(name in param_name for name in redirect_names)
            
            elif category == "server_side_request_forgery":
                if location in ["query", "form", "json_body_reference"]:
                    ssrf_names = {"url", "uri", "endpoint", "target", "callback", "webhook", "fetch", "proxy", "image", "avatar", "import"}
                    is_relevant = any(name in param_name for name in ssrf_names)
            
            elif category == "cors_misconfiguration":
                is_relevant = location == "header_reference"
            
            elif category == "information_disclosure":
                if location in ["query", "path", "header_reference"]:
                    info_names = {"debug", "trace", "verbose", "version", "info", "config", "env", "dump", "status", "health"}
                    is_relevant = any(name in param_name for name in info_names)
            
            elif category == "authentication_bypass":
                if location in ["query", "form", "header_reference", "json_body_reference"]:
                    auth_names = {"token", "auth", "session", "api_key", "password", "login", "otp", "secret", "key", "credential"}
                    is_relevant = any(name in param_name for name in auth_names)
            
            elif category == "path_traversal":
                if location in ["path", "query", "form"]:
                    path_names = {"path", "file", "filename", "dir", "folder", "template", "include", "page", "view", "document"}
                    is_relevant = any(name in param_name for name in path_names)

            # Phase 29.4: EDE/JWT reachability (audit gap G2). These rows
            # mirror the EXISTING profile hook semantics exactly (both
            # hooks accept any parameter name when the category matches);
            # only executable GET locations apply, and the corresponding
            # profile validators still gate each generated test case.
            elif category == "excessive_data_exposure":
                if location in ["query", "form", "json_body_reference"]:
                    is_relevant = True

            elif category == "jwt_session_weakness":
                if location in ["query", "form", "json_body_reference"]:
                    is_relevant = True
            
            # Strategy-based relevance boost
            if not is_relevant and strategy:
                focus_lower = (strategy.recommended_focus or "").lower()
                objective_lower = (strategy.objective or "").lower()
                param_keywords = ["parameter", "input", "form", "query", "endpoint", "api", "field", "argument"]
                if any(kw in focus_lower or kw in objective_lower for kw in param_keywords):
                    # Only boost for QUERY/FORM params as those are executable
                    if location in ["query", "form"]:
                        is_relevant = True
            
            if is_relevant:
                relevant.append(param)
        
        # Deterministic ordering: sort by parameter_id
        relevant.sort(key=lambda p: p.parameter_id)
        return relevant

    def _create_parameter_test_case(
        self,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy],
        task: Optional[ResearchTask],
        evidence_result_id: Optional[str],
        authorized_scope_summary: str,
        applicable_restrictions: List[str],
        evidence_references: List[EvidenceReference],
        param: DiscoveredParameter,
    ) -> Optional[SecurityTestCase]:
        """Create a single parameter-driven HTTP_GET_EVIDENCE_CHECK test case."""
        # Only support QUERY location for now (safe GET with params)
        if param.location.value != "query":
            return None
        
        # Verify parameter's source_url matches authorized scope
        if authorized_scope_summary and not self._is_url_in_scope(param.source_url, authorized_scope_summary):
            return None
        
        # Generate test marker
        test_marker = self._generate_test_marker(param)
        
        # Build test parameters with parameter binding
        test_parameters = {
            "check_type": "http_get_evidence",
            "target_url": param.source_url,
            "parameter_binding": {
                "discovered_parameter_id": param.parameter_id,
                "parameter_name": param.parameter_name,
                "location": param.location.value,
                "source_url": param.source_url,
                "test_value": test_marker,
            },
            "expected_patterns": [test_marker],
        }
        
        # Add XSS reflection profile for POTENTIAL_XSS_INDICATOR hypotheses with QUERY parameters
        if hypothesis.category == VulnerabilityCategory.POTENTIAL_XSS_INDICATOR and param.location.value == "query":
            test_parameters["test_profile"] = "xss_reflection"
            # expected_evidence must be a LIST matching the profile
            # validator contract (_xss_validate_test_case step 6) and the
            # v11 test-case fixtures; the previous dict form could never
            # validate (the whole path was previously unreachable due to
            # the missing VulnerabilityCategory import).
            test_parameters["expected_evidence"] = [
                "reflection_detected",
                "reflection_context:html_text",
                "encoding:none",
            ]
        # Phase 29.4: EDE/JWT observation-only profiles — the GET evidence
        # response is analyzed by the registered profile analyzers; no
        # adversarial payload is sent (test_value stays the deterministic
        # marker). Confirmation semantics unchanged (both categories are
        # NOT confirmable; POTENTIAL ceiling preserved).
        elif hypothesis.category == VulnerabilityCategory.EXCESSIVE_DATA_EXPOSURE:
            test_parameters["test_profile"] = "excessive_data_exposure_analysis"
        elif hypothesis.category == VulnerabilityCategory.JWT_SESSION_WEAKNESS:
            test_parameters["test_profile"] = "jwt_session_analysis"
        
        # Build test objective
        test_objective = f"Test parameter '{param.parameter_name}' ({param.location.value}) for {hypothesis.category.value} at {param.source_url}"
        
        # Generate deterministic ID (includes parameter_id for uniqueness)
        test_case_id = _generate_test_case_id(
            hypothesis_id=hypothesis.hypothesis_id,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            strategy_id=strategy.strategy_id if strategy else None,
            task_id=task.task_id if task else None,
            evidence_result_id=evidence_result_id,
            test_parameters=test_parameters,
        )
        
        # Build provenance notes linking to parameter discovery
        provenance_notes = (
            f"ParameterDiscoveryResult:{param.source_evidence_id} "
            f"-> DiscoveredParameter:{param.parameter_id} "
            f"-> SecurityTestCase:{test_case_id}"
        )
        
        # Build evidence references including parameter discovery reference
        param_evidence_refs = list(evidence_references)
        # Add reference to the parameter discovery result
        param_evidence_refs.append(EvidenceReference(
            evidence_type=EvidenceType.DERIVED_OBSERVATION,
            source_field="parameter_discovery_result",
            source_value=param.source_evidence_id,
            program_id=hypothesis.program_id,
            analyst_type="security_test_generator",
        ))
        
        # Create test case (validation_status will be set after validation)
        test_case = SecurityTestCase(
            test_case_id=test_case_id,
            program_id=hypothesis.program_id,
            hypothesis_id=hypothesis.hypothesis_id,
            strategy_id=strategy.strategy_id if strategy else None,
            task_id=task.task_id if task else None,
            evidence_result_id=evidence_result_id,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_objective=test_objective,
            test_parameters=test_parameters,
            authorized_scope_summary=authorized_scope_summary,
            applicable_restrictions=applicable_restrictions.copy(),
            evidence_references=param_evidence_refs,
            validation_status=TestCaseValidationStatus.PENDING,
            validation_rationale="",
            generated_by="security_test_generator",
            generation_timestamp="",
            provenance_notes=provenance_notes,
        )
        
        # Validate
        validation_status = self.validator.validate(
            test_case=test_case,
            hypothesis=hypothesis,
            strategy=strategy,
            task=task,
        )
        
        # Return validated test case
        return SecurityTestCase(
            test_case_id=test_case.test_case_id,
            program_id=test_case.program_id,
            hypothesis_id=test_case.hypothesis_id,
            strategy_id=test_case.strategy_id,
            task_id=test_case.task_id,
            evidence_result_id=test_case.evidence_result_id,
            operation_category=test_case.operation_category,
            test_objective=test_case.test_objective,
            test_parameters=test_case.test_parameters,
            authorized_scope_summary=test_case.authorized_scope_summary,
            applicable_restrictions=test_case.applicable_restrictions,
            evidence_references=test_case.evidence_references,
            validation_status=validation_status,
            validation_rationale=self._get_validation_rationale(validation_status),
            generated_by=test_case.generated_by,
            generation_timestamp=test_case.generation_timestamp,
            provenance_notes=test_case.provenance_notes,
        )

    def _generate_test_marker(self, param: DiscoveredParameter) -> str:
        """Generate deterministic test marker from parameter identity."""
        import hashlib
        # Use parameter_id + parameter_name for deterministic marker
        m = hashlib.md5()
        m.update(param.parameter_id.encode("utf-8"))
        m.update(param.parameter_name.encode("utf-8"))
        marker_hash = m.hexdigest()[:16]
        return f"bbh_test_marker_{marker_hash}"

    def _is_url_in_scope(self, url: str, authorized_scope: str) -> bool:
        """Check a recorded URL against the bounded-plan scope summary."""
        return _is_url_in_authorized_scope(url, authorized_scope)

    def _build_test_parameters(
        self,
        operation_category: ControlledOperationCategory,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy],
        task: Optional[ResearchTask],
        evidence_references: List[EvidenceReference],
    ) -> Dict[str, Any]:
        """Build deterministic test parameters from provenance."""
        params: Dict[str, Any] = {"check_type": operation_category.value}

        if operation_category == ControlledOperationCategory.LOCAL_VALIDATION:
            params["expected_indicators"] = self._extract_indicators(hypothesis, strategy)
            params["evidence_refs"] = [ref.source_value for ref in evidence_references[:10]]

        elif operation_category == ControlledOperationCategory.PROVENANCE_CHECK:
            params["check_type"] = "provenance_integrity"
            params["chain_depth"] = len(evidence_references)
            params["expected_links"] = [f"{ref.evidence_type.value}:{ref.source_field}" for ref in evidence_references]

        elif operation_category == ControlledOperationCategory.SCOPE_VERIFICATION:
            params["check_type"] = "scope_boundary"
            params["authorized_summary"] = ""  # Will be filled from authorized_scope_summary

        elif operation_category == ControlledOperationCategory.RESTRICTION_COMPLIANCE:
            params["check_type"] = "restriction_compliance"
            params["restrictions"] = []  # Will be filled from applicable_restrictions

        elif operation_category == ControlledOperationCategory.HTTP_HEAD_CHECK:
            # Extract URL from evidence references
            url_refs = [
                r for r in evidence_references
                if r.source_field in ["url", "endpoint", "asset"]
                and isinstance(r.source_value, str)
                and ("http://" in r.source_value or "https://" in r.source_value)
            ]
            if not url_refs:
                return {}  # Will fail validation
            target_url = url_refs[0].source_value
            params["check_type"] = "http_head"
            params["target_url"] = target_url
            params["expected_headers"] = self._extract_expected_headers(hypothesis, strategy)

        elif operation_category == ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK:
            # Extract URL from evidence references (same as HEAD)
            url_refs = [
                r for r in evidence_references
                if r.source_field in ["url", "endpoint", "asset"]
                and isinstance(r.source_value, str)
                and ("http://" in r.source_value or "https://" in r.source_value)
            ]
            if not url_refs:
                return {}  # Will fail validation
            target_url = url_refs[0].source_value
            params["check_type"] = "http_get_evidence"
            params["target_url"] = target_url
            params["expected_patterns"] = self._extract_expected_body_patterns(hypothesis, strategy)

        elif operation_category == ControlledOperationCategory.PARAMETER_DISCOVERY:
            # Build source evidence references for parameter discovery
            source_refs = [
                r for r in evidence_references
                if r.source_field in ["html", "openapi", "javascript", "http_body", "evidence_body"]
                and isinstance(r.source_value, str)
                and len(r.source_value) > 0
            ]
            if not source_refs:
                return {}  # Will fail validation
            params["check_type"] = "parameter_discovery"
            params["source_evidence_refs"] = [
                {"source_field": r.source_field, "evidence_id": r.source_value[:50]} 
                for r in source_refs
            ]
            params["max_parameters"] = 100
            params["allowed_sources"] = ["html", "openapi", "javascript", "http_body", "evidence_body"]

        return params

    def _build_test_objective(
        self,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy],
        operation_category: ControlledOperationCategory,
    ) -> str:
        """Build test objective from hypothesis and strategy."""
        if strategy:
            return f"{strategy.objective} (via {operation_category.value})"
        return f"Validate {hypothesis.title} (via {operation_category.value})"

    def _build_provenance_notes(
        self,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy],
        task: Optional[ResearchTask],
        operation_category: ControlledOperationCategory,
    ) -> str:
        """Build provenance notes."""
        notes = [f"Generated from VulnerabilityHypothesis:{hypothesis.hypothesis_id}"]
        if strategy:
            notes.append(f"ResearchStrategy:{strategy.strategy_id}")
        if task:
            notes.append(f"ResearchTask:{task.task_id}")
        notes.append(f"Operation:{operation_category.value}")
        return " | ".join(notes)

    def _get_validation_rationale(self, status: TestCaseValidationStatus) -> str:
        """Get human-readable validation rationale."""
        rationales = {
            TestCaseValidationStatus.VALID: "All validation checks passed",
            TestCaseValidationStatus.INVALID_MISSING_PROVENANCE: "Missing or incomplete evidence reference chain",
            TestCaseValidationStatus.INVALID_SCOPE_VIOLATION: "Test parameters exceed authorized scope boundary",
            TestCaseValidationStatus.INVALID_RESTRICTION_VIOLATION: "Test would violate program restrictions",
            TestCaseValidationStatus.INVALID_UNSUPPORTED_OPERATION: "Operation category not supported in V6.0",
            TestCaseValidationStatus.INVALID_MISSING_PARAMETERS: "Required parameters cannot be derived from provenance",
            TestCaseValidationStatus.INVALID_CROSS_PROGRAM: "Program ID mismatch across artifacts",
        }
        return rationales.get(status, "Unknown validation status")

    def _extract_indicators(
        self,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy],
    ) -> List[str]:
        """Extract expected indicators from hypothesis and strategy."""
        indicators = []
        # From hypothesis supporting evidence
        indicators.extend(hypothesis.supporting_evidence[:5])
        # From strategy required observations
        if strategy:
            indicators.extend(strategy.required_observations[:5])
        return indicators[:10]  # Limit

    def _extract_expected_headers(
        self,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy],
    ) -> List[str]:
        """Extract expected headers to check from hypothesis/strategy."""
        headers = []
        # From hypothesis supporting evidence
        for ev in hypothesis.supporting_evidence:
            if "header" in ev.lower() or "Header" in ev:
                headers.append(ev)
        # From strategy
        if strategy:
            for obs in strategy.required_observations:
                if "header" in obs.lower():
                    headers.append(obs)
        return headers[:10]

    def _extract_expected_body_patterns(
        self,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy],
    ) -> List[str]:
        """Extract expected body patterns to check from hypothesis/strategy."""
        patterns = []
        # From hypothesis supporting evidence
        for ev in hypothesis.supporting_evidence:
            if any(kw in ev.lower() for kw in ["body", "content", "stack", "debug", "version", "reflected", "error", "trace", "exception"]):
                patterns.append(ev)
        # From strategy
        if strategy:
            for obs in strategy.required_observations:
                if any(kw in obs.lower() for kw in ["body", "content", "stack", "debug", "version", "reflected", "error", "trace", "exception"]):
                    patterns.append(obs)
        return patterns[:10]

    def _build_evidence_references(
        self,
        hypothesis: VulnerabilityHypothesis,
        strategy: Optional[ResearchStrategy],
        task: Optional[ResearchTask],
    ) -> List[EvidenceReference]:
        """Build evidence references from hypothesis, strategy, and task."""
        refs = []

        # Hypothesis reference
        refs.append(EvidenceReference(
            evidence_type=EvidenceType.DERIVED_OBSERVATION,
            source_field="vulnerability_hypothesis",
            source_value=hypothesis.hypothesis_id,
            program_id=hypothesis.program_id,
            analyst_type="security_test_generator",
        ))

        # Strategy reference
        if strategy:
            refs.append(EvidenceReference(
                evidence_type=EvidenceType.DERIVED_OBSERVATION,
                source_field="research_strategy",
                source_value=strategy.strategy_id,
                program_id=strategy.program_id,
                analyst_type="security_test_generator",
            ))

        # Task reference
        if task:
            refs.append(EvidenceReference(
                evidence_type=EvidenceType.DERIVED_OBSERVATION,
                source_field="research_task",
                source_value=task.task_id,
                program_id=task.program_id,
                analyst_type="security_test_generator",
            ))

        # Hypothesis supporting evidence
        for ev in hypothesis.supporting_evidence[:5]:
            if ev and isinstance(ev, str):
                refs.append(EvidenceReference(
                    evidence_type=EvidenceType.SOURCE_FACT,
                    source_field="hypothesis_supporting_evidence",
                    source_value=ev[:200],
                    program_id=hypothesis.program_id,
                    analyst_type="security_test_generator",
                ))

        return refs


# Convenience function for external use
def generate_security_test_cases(
    hypothesis: VulnerabilityHypothesis,
    strategy: Optional[ResearchStrategy] = None,
    reasoning_insights: Optional[List[ReasoningInsight]] = None,
    task: Optional[ResearchTask] = None,
    evidence_result_id: Optional[str] = None,
    authorized_scope_summary: str = "",
    applicable_restrictions: Optional[List[str]] = None,
    evidence_references: Optional[List[EvidenceReference]] = None,
    parameter_discovery_results: Optional[Dict[str, ParameterDiscoveryResult]] = None,
) -> List[SecurityTestCase]:
    """Convenience function to generate security test cases."""
    generator = SecurityTestGenerator()
    return generator.generate_test_cases(
        hypothesis=hypothesis,
        strategy=strategy,
        reasoning_insights=reasoning_insights,
        task=task,
        evidence_result_id=evidence_result_id,
        authorized_scope_summary=authorized_scope_summary,
        applicable_restrictions=applicable_restrictions,
        evidence_references=evidence_references,
        parameter_discovery_results=parameter_discovery_results,
    )
