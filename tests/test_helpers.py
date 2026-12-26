"""Profile-agnostic test infrastructure for BugBounty-Hunter V6.5 Phase 9A.

Provides reusable fixtures and helpers for testing vulnerability profiles
without hardcoding XSS-specific logic. New profiles can use these
to ensure consistent test patterns.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Callable
from unittest.mock import MagicMock

from agent.controlled_execution import ControlledOperationCategory
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.evidence_intelligence import EvidenceInsight, create_evidence_insight
from agent.vulnerability_hypothesis import VulnerabilityHypothesis, VulnerabilityCategory
from agent.vulnerability_profile import VulnerabilityProfile, VulnerabilityProfileRegistry
from models.program import Program, Scope, Platform, ProgramStatus
from models.scope import ScopeAsset, AssetType, ScopeRestriction


@dataclass(frozen=True)
class ProfileTestConfig:
    """Configuration for a vulnerability profile test.
    
    Define profile-specific test expectations in a declarative way.
    """
    profile_id: str
    display_name: str
    supported_categories: List[VulnerabilityCategory]
    supported_operations: List[ControlledOperationCategory]
    
    # Expected evidence patterns for a test marker
    expected_evidence_for_marker: Callable[[str], List[str]]
    expected_patterns_for_marker: Callable[[str], List[str]]
    
    # Parameter relevance check
    relevant_parameter_names: Dict[VulnerabilityCategory, List[str]]
    relevant_locations: Dict[VulnerabilityCategory, List[str]]
    
    # Assessment expectations (for creating test EvidenceInsights)
    # Returns (should_support, should_contradict) for given metadata
    assessment_expectations: Callable[[Dict[str, Any]], tuple[bool, bool]]


def create_test_program(
    program_id: str = "test-program",
    in_scope_domains: Optional[List[str]] = None,
    out_of_scope_domains: Optional[List[str]] = None,
    restrictions: Optional[List[str]] = None,
) -> Program:
    """Create a test Program with minimal valid configuration."""
    return Program(
        program_id=program_id,
        name="Test Program",
        platform=Platform.OTHER,
        status=ProgramStatus.ACTIVE,
        scope=Scope(
            program_id=program_id,
            in_scope=[ScopeAsset(value=d, asset_type=AssetType.DOMAIN) for d in (in_scope_domains or ["example.com"])],
            out_of_scope=[ScopeAsset(value=d, asset_type=AssetType.DOMAIN) for d in (out_of_scope_domains or [])],
        ),
        restrictions=[ScopeRestriction(r) for r in (restrictions or [])],
    )


def create_test_hypothesis(
    hypothesis_id: str = "test-hypothesis",
    program_id: str = "test-program",
    category: VulnerabilityCategory = VulnerabilityCategory.POTENTIAL_XSS_INDICATOR,
    confidence: float = 0.7,
    **kwargs,
) -> VulnerabilityHypothesis:
    """Create a test VulnerabilityHypothesis."""
    return VulnerabilityHypothesis(
        hypothesis_id=hypothesis_id,
        program_id=program_id,
        category=category,
        confidence=confidence,
        title=kwargs.get("title", "Test Hypothesis"),
        description=kwargs.get("description", "Test hypothesis for unit testing"),
        **{k: v for k, v in kwargs.items() if k not in ("title", "description")},
    )


def create_test_evidence_result(
    result_id: str = "test-result",
    program_id: str = "test-program",
    status: EvidenceResultStatus = EvidenceResultStatus.COMPLETED,
    evidence_collected: Optional[List[str]] = None,
    operation_category: ControlledOperationCategory = ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
    evidence_references: Optional[List[Dict[str, Any]]] = None,
    applicable_restrictions: Optional[List[str]] = None,
) -> EvidenceResult:
    """Create a test EvidenceResult."""
    return EvidenceResult(
        result_id=result_id,
        controlled_request_id="test-request",
        bounded_plan_id="test-plan",
        program_id=program_id,
        operation_category=operation_category,
        execution_rationale="test",
        status=status,
        status_rationale="completed" if status == EvidenceResultStatus.COMPLETED else "test",
        evidence_collected=evidence_collected or [],
        decision="approved",
        reviewer="tester",
        decision_rationale="test",
        authorization_decision="authorized",
        authorization_rationale="in scope",
        evidence_references=evidence_references or [],
        applicable_restrictions=applicable_restrictions or [],
    )


def create_test_evidence_insight(
    result: Optional[EvidenceResult] = None,
    **overrides,
) -> EvidenceInsight:
    """Create a test EvidenceInsight from an EvidenceResult with optional overrides.
    
    Usage:
        insight = create_test_evidence_insight(
            result=my_result,
            extracted_metadata={"reflected": True, "context": "html_attribute", "encoding": "none"}
        )
    """
    if result is None:
        result = create_test_evidence_result()
    
    insight = create_evidence_insight(result)
    
    if overrides:
        # Create a new instance with overrides (frozen dataclass)
        return EvidenceInsight(
            program_id=overrides.get("program_id", insight.program_id),
            facts=overrides.get("facts", insight.facts),
            observations=overrides.get("observations", insight.observations),
            information_gaps=overrides.get("information_gaps", insight.information_gaps),
            restrictions=overrides.get("restrictions", insight.restrictions),
            evidence=overrides.get("evidence", insight.evidence),
            confidence=overrides.get("confidence", insight.confidence),
            evidence_result_id=overrides.get("evidence_result_id", insight.evidence_result_id),
            test_case_id=overrides.get("test_case_id", insight.test_case_id),
            hypothesis_id=overrides.get("hypothesis_id", insight.hypothesis_id),
            parameter_id=overrides.get("parameter_id", insight.parameter_id),
            parameter_name=overrides.get("parameter_name", insight.parameter_name),
            parameter_location=overrides.get("parameter_location", insight.parameter_location),
            source_url=overrides.get("source_url", insight.source_url),
            operation_category=overrides.get("operation_category", insight.operation_category),
            test_profile=overrides.get("test_profile", insight.test_profile),
            observation_type=overrides.get("observation_type", insight.observation_type),
            reflection_status=overrides.get("reflection_status", insight.reflection_status),
            reflection_context=overrides.get("reflection_context", insight.reflection_context),
            reflection_encoding=overrides.get("reflection_encoding", insight.reflection_encoding),
            marker=overrides.get("marker", insight.marker),
            observation_confidence=overrides.get("observation_confidence", insight.observation_confidence),
            assessment_status=overrides.get("assessment_status", insight.assessment_status),
            supporting_evidence=overrides.get("supporting_evidence", insight.supporting_evidence),
            contradicting_evidence=overrides.get("contradicting_evidence", insight.contradicting_evidence),
            remaining_uncertainty=overrides.get("remaining_uncertainty", insight.remaining_uncertainty),
            provenance=overrides.get("provenance", insight.provenance),
            extracted_metadata=overrides.get("extracted_metadata", insight.extracted_metadata),
        )
    
    return insight


class ProfileTestHarness:
    """Test harness for validating a VulnerabilityProfile implementation.
    
    Usage:
        harness = ProfileTestHarness(my_profile)
        harness.run_all_tests()
    """
    
    def __init__(self, profile: VulnerabilityProfile):
        self.profile = profile
        self.results: List[tuple[str, bool, str]] = []  # (test_name, passed, message)
    
    def run_all_tests(self) -> bool:
        """Run all profile validation tests. Returns True if all pass."""
        self.results = []
        
        # Core contract tests
        self._test_profile_has_required_fields()
        self._test_supported_categories_are_enum()
        self._test_supported_operations_are_enum()
        self._test_evidence_analyzer_callable()
        self._test_format_observation_callable()
        self._test_parse_observation_callable()
        self._test_validate_test_case_callable()
        self._test_build_expected_evidence_callable()
        self._test_build_expected_patterns_callable()
        self._test_extract_ai_context_callable()
        self._test_filter_relevant_insights_callable()
        self._test_check_parameter_relevance_callable()
        
        # Assessment callables (Phase 9A)
        self._test_assess_evidence_support_callable()
        self._test_assess_evidence_contradiction_callable()
        
        # Print results
        all_passed = True
        for name, passed, msg in self.results:
            status = "PASS" if passed else "FAIL"
            print(f"  {status}: {name} - {msg}")
            if not passed:
                all_passed = False
        
        print(f"\nProfile '{self.profile.profile_id}': {'ALL PASSED' if all_passed else 'SOME FAILED'}")
        return all_passed
    
    def _add_result(self, name: str, passed: bool, msg: str = ""):
        self.results.append((name, passed, msg))
    
    def _test_profile_has_required_fields(self):
        required = [
            "profile_id", "display_name", "supported_operation_categories",
            "supported_hypothesis_categories", "evidence_analyzer", "format_observation",
            "parse_observation", "validate_test_case", "build_expected_evidence",
            "build_expected_patterns", "extract_ai_context", "filter_relevant_insights",
            "check_parameter_relevance",
        ]
        for field in required:
            has_attr = hasattr(self.profile, field)
            self._add_result(f"has_field_{field}", has_attr, "" if has_attr else f"Missing required field: {field}")
    
    def _test_supported_categories_are_enum(self):
        valid = all(isinstance(c, VulnerabilityCategory) for c in self.profile.supported_hypothesis_categories)
        self._add_result("supported_categories_are_enum", valid, 
            "" if valid else "All supported_hypothesis_categories must be VulnerabilityCategory enum values")
    
    def _test_supported_operations_are_enum(self):
        valid = all(isinstance(c, ControlledOperationCategory) for c in self.profile.supported_operation_categories)
        self._add_result("supported_operations_are_enum", valid,
            "" if valid else "All supported_operation_categories must be ControlledOperationCategory enum values")
    
    def _test_evidence_analyzer_callable(self):
        self._add_result("evidence_analyzer_callable", callable(self.profile.evidence_analyzer),
            "" if callable(self.profile.evidence_analyzer) else "evidence_analyzer must be callable")
    
    def _test_format_observation_callable(self):
        self._add_result("format_observation_callable", callable(self.profile.format_observation),
            "" if callable(self.profile.format_observation) else "format_observation must be callable")
    
    def _test_parse_observation_callable(self):
        self._add_result("parse_observation_callable", callable(self.profile.parse_observation),
            "" if callable(self.profile.parse_observation) else "parse_observation must be callable")
    
    def _test_validate_test_case_callable(self):
        self._add_result("validate_test_case_callable", callable(self.profile.validate_test_case),
            "" if callable(self.profile.validate_test_case) else "validate_test_case must be callable")
    
    def _test_build_expected_evidence_callable(self):
        self._add_result("build_expected_evidence_callable", callable(self.profile.build_expected_evidence),
            "" if callable(self.profile.build_expected_evidence) else "build_expected_evidence must be callable")
    
    def _test_build_expected_patterns_callable(self):
        self._add_result("build_expected_patterns_callable", callable(self.profile.build_expected_patterns),
            "" if callable(self.profile.build_expected_patterns) else "build_expected_patterns must be callable")
    
    def _test_extract_ai_context_callable(self):
        self._add_result("extract_ai_context_callable", callable(self.profile.extract_ai_context),
            "" if callable(self.profile.extract_ai_context) else "extract_ai_context must be callable")
    
    def _test_filter_relevant_insights_callable(self):
        self._add_result("filter_relevant_insights_callable", callable(self.profile.filter_relevant_insights),
            "" if callable(self.profile.filter_relevant_insights) else "filter_relevant_insights must be callable")
    
    def _test_check_parameter_relevance_callable(self):
        self._add_result("check_parameter_relevance_callable", callable(self.profile.check_parameter_relevance),
            "" if callable(self.profile.check_parameter_relevance) else "check_parameter_relevance must be callable")
    
    def _test_assess_evidence_support_callable(self):
        self._add_result("assess_evidence_support_callable", callable(self.profile.assess_evidence_support),
            "" if callable(self.profile.assess_evidence_support) else "assess_evidence_support must be callable")
    
    def _test_assess_evidence_contradiction_callable(self):
        self._add_result("assess_evidence_contradiction_callable", callable(self.profile.assess_evidence_contradiction),
            "" if callable(self.profile.assess_evidence_contradiction) else "assess_evidence_contradiction must be callable")


def register_profile_for_test(profile: VulnerabilityProfile) -> None:
    """Register a profile in the global registry for testing.
    
    Use in test setup. Remember to clean up in teardown if needed.
    """
    VulnerabilityProfileRegistry.register(profile)


def unregister_profile_for_test(profile_id: str) -> None:
    """Unregister a profile from the global registry after testing."""
    VulnerabilityProfileRegistry.unregister(profile_id)


def assert_profile_in_registry(profile_id: str) -> VulnerabilityProfile:
    """Assert that a profile is registered and return it."""
    profile = VulnerabilityProfileRegistry.get(profile_id)
    if profile is None:
        raise AssertionError(f"Profile '{profile_id}' not found in registry")
    return profile


def assert_profile_not_in_registry(profile_id: str) -> None:
    """Assert that a profile is NOT registered."""
    if VulnerabilityProfileRegistry.is_registered(profile_id):
        raise AssertionError(f"Profile '{profile_id}' should not be in registry but is")


# Example test configurations for known profiles
XSS_REFLECTION_CONFIG = ProfileTestConfig(
    profile_id="xss_reflection",
    display_name="XSS Reflection Detection",
    supported_categories=[
        VulnerabilityCategory.POTENTIAL_XSS_INDICATOR,
        VulnerabilityCategory.CROSS_SITE_SCRIPTING,
    ],
    supported_operations=[ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK],
    expected_evidence_for_marker=lambda marker: [
        "reflection_detected",
        "reflection_context:html_attribute",
        "encoding:none",
    ],
    expected_patterns_for_marker=lambda marker: [marker],
    relevant_parameter_names={
        VulnerabilityCategory.POTENTIAL_XSS_INDICATOR: [
            "q", "query", "search", "term", "text", "input", "message", 
            "comment", "content", "name", "value", "data", "payload", "keyword", "filter"
        ],
    },
    relevant_locations={
        VulnerabilityCategory.POTENTIAL_XSS_INDICATOR: [
            "query", "form", "json_body_reference"
        ],
    },
    assessment_expectations=lambda metadata: (
        # supports
        metadata.get("reflected", False) and metadata.get("encoding") == "none" and 
        metadata.get("context") in ["html_text", "attribute", "script", "html_attribute", "script_context"],
        # contradicts
        not metadata.get("reflected", False) or
        (metadata.get("reflected", False) and metadata.get("encoding") in ["html_entity", "javascript_escaped"] and 
         metadata.get("context") in ["script_context", "script"]) or
        (metadata.get("reflected", False) and metadata.get("encoding") == "html_entity" and 
         metadata.get("context") in ["html_text", "html_attribute"])
    ),
)


# SQLi Error-Based Profile Test Configuration
SQLI_ERROR_BASED_CONFIG = ProfileTestConfig(
    profile_id="sqli_error_based",
    display_name="SQLi Error-Based Detection",
    supported_categories=[
        VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR,
    ],
    supported_operations=[ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK],
    expected_evidence_for_marker=lambda marker: [
        "indicator_detected",
        "indicator_family:mysql",
        "matched_category:syntax_error",
    ],
    expected_patterns_for_marker=lambda marker: [marker],
    relevant_parameter_names={
        VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR: [
            "id", "query", "search", "filter", "where", "select", 
            "order", "limit", "offset", "page", "sort", "by", "group", "having"
        ],
    },
    relevant_locations={
        VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR: [
            "query", "form", "path", "json_body_reference"
        ],
    },
    assessment_expectations=lambda metadata: (
        # supports - strong indicator with high confidence
        metadata.get("indicator_detected", False) and metadata.get("confidence", 0.0) >= 0.7,
        # contradicts - no indicator with high confidence, or baseline differs
        (not metadata.get("indicator_detected", False) and metadata.get("confidence", 0.0) >= 0.9) or
        metadata.get("baseline_comparison_result") == "differs_from_baseline"
    ),
)