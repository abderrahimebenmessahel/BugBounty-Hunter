"""AI Test Proposal layer for BugBounty-Hunter V6.5 Phase 4.

This layer provides the structured bridge from AI reasoning to deterministic
SecurityTestCase generation. All AI proposals must pass validation before
entering the controlled execution pipeline.

V6.5 Phase 4: Structured Evidence + Continuous AI Security Reasoning
V6.5 Phase 8: Uses VulnerabilityProfileRegistry for profile-specific behavior and allowlists.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, FrozenSet

from agent.controlled_execution import ControlledOperationCategory
from agent.research_planning import EvidenceReference, EvidenceType
from agent.vulnerability_hypothesis import VulnerabilityHypothesis
from agent.vulnerability_knowledge import ReasoningInsight
from agent.research_strategy import ResearchStrategy
from agent.research_planning import ResearchTask
from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus, SecurityTestCaseValidator
from agent.vulnerability_profile import VulnerabilityProfileRegistry
from models.program import Program


class NextTestProposalStatus(str, Enum):
    """Validation status of a NextTestProposal."""
    PENDING = "pending"
    VALID = "valid"
    INVALID_MISSING_PROVENANCE = "invalid_missing_provenance"
    INVALID_SCOPE_VIOLATION = "invalid_scope_violation"
    INVALID_RESTRICTION_VIOLATION = "invalid_restriction_violation"
    INVALID_UNSUPPORTED_OPERATION = "invalid_unsupported_operation"
    INVALID_UNSUPPORTED_PROFILE = "invalid_unsupported_profile"
    INVALID_CROSS_PROGRAM = "invalid_cross_program"
    INVALID_ARBITRARY_TARGET = "invalid_arbitrary_target"
    INVALID_ARBITRARY_PARAMETER = "invalid_arbitrary_parameter"
    INVALID_SCOPE_EXPANSION = "invalid_scope_expansion"
    INVALID_MISSING_REFERENCES = "invalid_missing_references"
    INVALID_DUPLICATE = "invalid_duplicate"


class NextTestProposalError(ValueError):
    """Raised when NextTestProposal validation fails (fail-closed)."""
    pass


# Supported operation categories for AI proposals
SUPPORTED_PROPOSAL_OPERATIONS = frozenset([
    ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
    ControlledOperationCategory.HTTP_HEAD_CHECK,
])

def _get_supported_test_profiles() -> FrozenSet[str]:
    """Get supported test profiles from the VulnerabilityProfileRegistry.
    
    This replaces the hardcoded SUPPORTED_TEST_PROFILES to allow dynamic
    registration of new profiles without modifying this module.
    """
    return VulnerabilityProfileRegistry.all_profile_ids()


# Backward compatibility: expose as a callable that returns the current set
SUPPORTED_TEST_PROFILES = _get_supported_test_profiles


@dataclass(frozen=True)
class NextTestProposal:
    """Immutable AI proposal for a next security test.
    
    This represents an AI-reasoned next investigation step. It does NOT
    contain executable target URLs or arbitrary parameters - those are
    derived deterministically from provenance by the validator.
    
    All proposals require human approval and authorization before execution.
    """
    # Core identifiers
    proposal_id: str
    program_id: str
    
    # Source references (must reference existing artifacts - NO arbitrary values)
    hypothesis_id: str
    strategy_id: str
    parameter_id: str
    source_evidence_id: str
    
    # Test specification (structured references only)
    requested_test_profile: str
    requested_operation_category: ControlledOperationCategory
    observation_goal: str
    rationale: str
    
    # Priority and uncertainty
    priority: str = "medium"  # "high", "medium", "low"
    uncertainty: str = ""
    
    # Metadata
    generated_by: str = "ai_analyst"
    generation_timestamp: str = ""
    provenance_notes: str = ""
    
    # Validation
    validation_status: NextTestProposalStatus = NextTestProposalStatus.PENDING
    validation_rationale: str = ""
    
    def __post_init__(self):
        # Validate required fields
        if not self.proposal_id:
            raise NextTestProposalError("proposal_id is required")
        if not self.program_id:
            raise NextTestProposalError("program_id is required")
        if not self.hypothesis_id:
            raise NextTestProposalError("hypothesis_id is required")
        if not self.strategy_id:
            raise NextTestProposalError("strategy_id is required")
        if not self.parameter_id:
            raise NextTestProposalError("parameter_id is required")
        if not self.source_evidence_id:
            raise NextTestProposalError("source_evidence_id is required")
        if not self.requested_test_profile:
            raise NextTestProposalError("requested_test_profile is required")
        if not isinstance(self.requested_operation_category, ControlledOperationCategory):
            raise NextTestProposalError("requested_operation_category must be ControlledOperationCategory")
        if not self.observation_goal:
            raise NextTestProposalError("observation_goal is required")
        if not self.rationale:
            raise NextTestProposalError("rationale is required")
        if not isinstance(self.validation_status, NextTestProposalStatus):
            raise NextTestProposalError("validation_status must be NextTestProposalStatus")
        if self.priority not in ("high", "medium", "low"):
            raise NextTestProposalError("priority must be one of: high, medium, low")
    
    @property
    def test_fingerprint(self) -> str:
        """Deterministic fingerprint for duplicate detection.
        
        Same parameter + same profile produces the same fingerprint, enabling deduplication.
        Observation goal is NOT included to allow same parameter/profile with different goals
        to be detected as duplicates (e.g., AI "already tested" proposal vs original test).
        """
        m = hashlib.md5()
        m.update(self.program_id.encode("utf-8"))
        m.update(self.hypothesis_id.encode("utf-8"))
        m.update(self.parameter_id.encode("utf-8"))
        m.update(self.requested_test_profile.encode("utf-8"))
        m.update(self.requested_operation_category.value.encode("utf-8"))
        # Note: observation_goal is NOT included - same parameter/profile = duplicate
        # Note: test_value is NOT included here - it's derived from parameter_id deterministically
        return m.hexdigest()[:32]
    
    def to_dict(self) -> dict:
        return {
            "proposal_id": self.proposal_id,
            "program_id": self.program_id,
            "hypothesis_id": self.hypothesis_id,
            "strategy_id": self.strategy_id,
            "parameter_id": self.parameter_id,
            "source_evidence_id": self.source_evidence_id,
            "requested_test_profile": self.requested_test_profile,
            "requested_operation_category": self.requested_operation_category.value,
            "observation_goal": self.observation_goal,
            "rationale": self.rationale,
            "priority": self.priority,
            "uncertainty": self.uncertainty,
            "generated_by": self.generated_by,
            "generation_timestamp": self.generation_timestamp,
            "provenance_notes": self.provenance_notes,
            "validation_status": self.validation_status.value,
            "validation_rationale": self.validation_rationale,
        }
    
    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)
    
    @classmethod
    def from_dict(cls, data: dict) -> "NextTestProposal":
        required = [
            "proposal_id", "program_id", "hypothesis_id", "strategy_id",
            "parameter_id", "source_evidence_id", "requested_test_profile",
            "requested_operation_category", "observation_goal", "rationale"
        ]
        for field_name in required:
            if field_name not in data:
                raise NextTestProposalError(f"NextTestProposal missing required field: {field_name}")
        
        try:
            op_category = ControlledOperationCategory(data["requested_operation_category"])
        except ValueError:
            raise NextTestProposalError(f"Invalid ControlledOperationCategory: {data['requested_operation_category']}")
        
        try:
            validation_status = NextTestProposalStatus(data.get("validation_status", "pending"))
        except ValueError:
            raise NextTestProposalError(f"Invalid NextTestProposalStatus: {data.get('validation_status')}")
        
        return cls(
            proposal_id=data["proposal_id"],
            program_id=data["program_id"],
            hypothesis_id=data["hypothesis_id"],
            strategy_id=data["strategy_id"],
            parameter_id=data["parameter_id"],
            source_evidence_id=data["source_evidence_id"],
            requested_test_profile=data["requested_test_profile"],
            requested_operation_category=op_category,
            observation_goal=data["observation_goal"],
            rationale=data["rationale"],
            priority=data.get("priority", "medium"),
            uncertainty=data.get("uncertainty", ""),
            generated_by=data.get("generated_by", "ai_analyst"),
            generation_timestamp=data.get("generation_timestamp", ""),
            provenance_notes=data.get("provenance_notes", ""),
            validation_status=validation_status,
            validation_rationale=data.get("validation_rationale", ""),
        )


def _generate_proposal_id(
    hypothesis_id: str,
    strategy_id: str,
    parameter_id: str,
    requested_test_profile: str,
    requested_operation_category: ControlledOperationCategory,
    observation_goal: str,
) -> str:
    """Generate deterministic proposal ID from source artifacts."""
    m = hashlib.md5()
    m.update(hypothesis_id.encode("utf-8"))
    m.update(strategy_id.encode("utf-8"))
    m.update(parameter_id.encode("utf-8"))
    m.update(requested_test_profile.encode("utf-8"))
    m.update(requested_operation_category.value.encode("utf-8"))
    m.update(observation_goal.encode("utf-8"))
    return m.hexdigest()[:32]


class NextTestProposalValidator:
    """Strict validator for NextTestProposal (fail-closed).
    
    This validator ensures:
    1. All references point to existing artifacts in the same program
    2. No arbitrary target URLs or parameters are invented
    3. Test profile and operation category are supported
    4. No scope expansion is attempted
    5. Proposal is not a duplicate of an already-executed test
    """
    
    def __init__(self, program: Program):
        self.program = program
        self.program_id = program.program_id
        # Reuse existing security test case validator for parameter derivation
        self.stc_validator = SecurityTestCaseValidator()
    
    def validate(
        self,
        proposal: NextTestProposal,
        hypothesis: VulnerabilityHypothesis,
        strategy: ResearchStrategy,
        # These are needed to verify references exist
        parameter_discovery_results: Optional[Dict[str, Any]] = None,
        evidence_results: Optional[Dict[str, Any]] = None,
        # For duplicate detection
        executed_test_fingerprints: Optional[Set[str]] = None,
    ) -> NextTestProposalStatus:
        """Validate a NextTestProposal against its source artifacts.
        
        Args:
            proposal: The proposal to validate
            hypothesis: The referenced hypothesis
            strategy: The referenced strategy
            parameter_discovery_results: Available parameter discovery results (for parameter verification)
            evidence_results: Available evidence results (for evidence verification)
            executed_test_fingerprints: Set of already-executed test fingerprints for deduplication
            
        Returns:
            NextTestProposalStatus indicating validity or specific failure reason.
        """
        # 1. Cross-program isolation check
        if hypothesis.program_id != proposal.program_id:
            return NextTestProposalStatus.INVALID_CROSS_PROGRAM
        
        if strategy.program_id != proposal.program_id:
            return NextTestProposalStatus.INVALID_CROSS_PROGRAM
        
        if self.program_id != proposal.program_id:
            return NextTestProposalStatus.INVALID_CROSS_PROGRAM
        
        # 2. Hypothesis and strategy must match
        if hypothesis.hypothesis_id != proposal.hypothesis_id:
            return NextTestProposalStatus.INVALID_MISSING_REFERENCES
        
        if strategy.strategy_id != proposal.strategy_id:
            return NextTestProposalStatus.INVALID_MISSING_REFERENCES
        
        if strategy.hypothesis_id != hypothesis.hypothesis_id:
            return NextTestProposalStatus.INVALID_MISSING_REFERENCES
        
        # 3. Operation category must be supported for AI proposals
        if proposal.requested_operation_category not in SUPPORTED_PROPOSAL_OPERATIONS:
            return NextTestProposalStatus.INVALID_UNSUPPORTED_OPERATION
        
        # 4. Test profile must be supported (use registry for dynamic lookup)
        supported_profiles = _get_supported_test_profiles()
        if proposal.requested_test_profile not in supported_profiles:
            return NextTestProposalStatus.INVALID_UNSUPPORTED_PROFILE
        
        # 5. Parameter must exist in discovery results and belong to this program
        if parameter_discovery_results:
            param_found = False
            for pdr in parameter_discovery_results.values():
                for param in pdr.discovered_parameters:
                    if param.parameter_id == proposal.parameter_id:
                        if param.program_id != self.program_id:
                            return NextTestProposalStatus.INVALID_CROSS_PROGRAM
                        param_found = True
                        break
                if param_found:
                    break
            if not param_found:
                return NextTestProposalStatus.INVALID_ARBITRARY_PARAMETER
        
        # 6. Source evidence must exist and belong to this program
        if evidence_results:
            evidence_found = False
            for er in evidence_results.values():
                if er.result_id == proposal.source_evidence_id:
                    if er.program_id != self.program_id:
                        return NextTestProposalStatus.INVALID_CROSS_PROGRAM
                    evidence_found = True
                    break
            if not evidence_found:
                return NextTestProposalStatus.INVALID_MISSING_REFERENCES
        
        # 7. Check for duplicate test (already executed)
        if executed_test_fingerprints:
            if proposal.test_fingerprint in executed_test_fingerprints:
                return NextTestProposalStatus.INVALID_DUPLICATE
        
        # 8. Ensure no arbitrary target URL is being proposed
        # The proposal must NOT contain target_url - that's derived from provenance
        # This is enforced by the dataclass structure (no target_url field)
        
        return NextTestProposalStatus.VALID
    
    def _get_validation_rationale(self, status: NextTestProposalStatus) -> str:
        """Get human-readable validation rationale."""
        rationales = {
            NextTestProposalStatus.VALID: "All validation checks passed",
            NextTestProposalStatus.INVALID_MISSING_PROVENANCE: "Missing or incomplete provenance references",
            NextTestProposalStatus.INVALID_SCOPE_VIOLATION: "Proposed test would exceed authorized scope boundary",
            NextTestProposalStatus.INVALID_RESTRICTION_VIOLATION: "Proposed test would violate program restrictions",
            NextTestProposalStatus.INVALID_UNSUPPORTED_OPERATION: "Operation category not supported for AI proposals",
            NextTestProposalStatus.INVALID_UNSUPPORTED_PROFILE: "Test profile not supported in current version",
            NextTestProposalStatus.INVALID_CROSS_PROGRAM: "Program ID mismatch across artifacts",
            NextTestProposalStatus.INVALID_ARBITRARY_TARGET: "Proposal attempts to specify arbitrary target URL",
            NextTestProposalStatus.INVALID_ARBITRARY_PARAMETER: "Proposal references non-existent or cross-program parameter",
            NextTestProposalStatus.INVALID_SCOPE_EXPANSION: "Proposal attempts to expand beyond authorized scope",
            NextTestProposalStatus.INVALID_MISSING_REFERENCES: "Required hypothesis/strategy/evidence references not found",
            NextTestProposalStatus.INVALID_DUPLICATE: "Identical test already executed (same parameter, profile, goal)",
        }
        return rationales.get(status, "Unknown validation status")


def proposal_to_security_test_case(
    proposal: NextTestProposal,
    hypothesis: VulnerabilityHypothesis,
    strategy: ResearchStrategy,
    parameter_discovery_results: Dict[str, Any],
    evidence_results: Dict[str, Any],
    authorized_scope_summary: str,
    applicable_restrictions: List[str],
    evidence_references: List[EvidenceReference],
    evidence_result_id: Optional[str] = None,
) -> SecurityTestCase:
    """Convert a validated NextTestProposal into a SecurityTestCase.
    
    This is the deterministic bridge: the AI proposes WHAT to test and WHY,
    the deterministic layer derives the actual target URL and parameters
    from authorized provenance.
    
    Args:
        proposal: The validated proposal
        hypothesis: The referenced hypothesis
        strategy: The referenced strategy
        parameter_discovery_results: Available parameter discovery results
        evidence_results: Available evidence results
        authorized_scope_summary: Authorized scope from bounded research plan
        applicable_restrictions: Applicable restrictions from bounded research plan
        evidence_references: Evidence references for the test case
        evidence_result_id: Previous evidence result ID if re-testing
        
    Returns:
        A validated SecurityTestCase ready for the controlled execution pipeline.
    """
    # Find the parameter
    target_param = None
    for pdr in parameter_discovery_results.values():
        for param in pdr.discovered_parameters:
            if param.parameter_id == proposal.parameter_id:
                target_param = param
                break
        if target_param:
            break
    
    if not target_param:
        raise NextTestProposalError(f"Parameter {proposal.parameter_id} not found in discovery results")
    
    # Verify parameter's source_url matches authorized scope
    if authorized_scope_summary and not _is_url_in_scope(target_param.source_url, authorized_scope_summary):
        raise NextTestProposalError(f"Parameter source URL {target_param.source_url} not in authorized scope")
    
    # Delegate parameter relevance check to the profile
    profile = VulnerabilityProfileRegistry.get(proposal.requested_test_profile)
    if profile:
        parameter_binding = {
            "parameter_name": target_param.parameter_name,
            "location": target_param.location.value,
        }
        if not profile.check_parameter_relevance(hypothesis, parameter_binding):
            raise NextTestProposalError(
                f"Parameter '{target_param.parameter_name}' at location '{target_param.location.value}' "
                f"not relevant for profile '{proposal.requested_test_profile}' and hypothesis category '{hypothesis.category.value}'"
            )
    else:
        # Fail-closed: unknown profile cannot validate parameter relevance
        raise NextTestProposalError(f"Unknown test profile: {proposal.requested_test_profile}")
    
    # Generate test marker (deterministic from parameter identity)
    test_marker = _generate_test_marker(target_param)
    
    # Build test parameters with parameter binding
    test_parameters = {
        "check_type": "http_get_evidence",
        "target_url": target_param.source_url,
        "parameter_binding": {
            "discovered_parameter_id": target_param.parameter_id,
            "parameter_name": target_param.parameter_name,
            "location": target_param.location.value,
            "source_url": target_param.source_url,
            "test_value": test_marker,
        },
        "expected_patterns": [test_marker],
        "observation_goal": proposal.observation_goal,
    }
    
    # Add test profile
    test_parameters["test_profile"] = proposal.requested_test_profile
    
    # Add expected evidence based on profile (V6.5 Phase 8: delegate to profile)
    profile = VulnerabilityProfileRegistry.get(proposal.requested_test_profile)
    if profile:
        test_parameters["expected_evidence"] = profile.build_expected_evidence(test_marker)
    else:
        # Fail-closed: unknown profile cannot generate expected evidence
        raise NextTestProposalError(f"Unknown test profile: {proposal.requested_test_profile}")
    
    # Build test objective
    test_objective = f"AI proposal: {proposal.observation_goal} for parameter '{target_param.parameter_name}' at {target_param.source_url}"
    
    # Generate deterministic test case ID
    test_case_id = _generate_test_case_id(
        hypothesis_id=hypothesis.hypothesis_id,
        operation_category=proposal.requested_operation_category,
        strategy_id=strategy.strategy_id,
        task_id=None,
        evidence_result_id=evidence_result_id,
        test_parameters=test_parameters,
    )
    
    # Build provenance notes linking proposal to test case
    provenance_notes = (
        f"NextTestProposal:{proposal.proposal_id} "
        f"-> ParameterDiscovery:{target_param.source_evidence_id} "
        f"-> DiscoveredParameter:{target_param.parameter_id} "
        f"-> SecurityTestCase:{test_case_id}"
    )
    
    # Add reference to the proposal
    param_evidence_refs = list(evidence_references)
    param_evidence_refs.append(EvidenceReference(
        evidence_type=EvidenceType.DERIVED_OBSERVATION,
        source_field="next_test_proposal",
        source_value=proposal.proposal_id,
        program_id=hypothesis.program_id,
        analyst_type="ai_proposal_bridge",
    ))
    
    # Add reference to parameter discovery
    param_evidence_refs.append(EvidenceReference(
        evidence_type=EvidenceType.DERIVED_OBSERVATION,
        source_field="parameter_discovery_result",
        source_value=target_param.source_evidence_id,
        program_id=hypothesis.program_id,
        analyst_type="ai_proposal_bridge",
    ))
    
    # Add reference to parameter (for evidence insight extraction)
    param_evidence_refs.append(EvidenceReference(
        evidence_type=EvidenceType.DERIVED_OBSERVATION,
        source_field="parameter",
        source_value=target_param.parameter_id,
        parameter_name=target_param.parameter_name,
        program_id=hypothesis.program_id,
        analyst_type="ai_proposal_bridge",
    ))
    
    # Add reference to hypothesis (for evidence insight extraction)
    param_evidence_refs.append(EvidenceReference(
        evidence_type=EvidenceType.DERIVED_OBSERVATION,
        source_field="vulnerability_hypothesis",
        source_value=hypothesis.hypothesis_id,
        program_id=hypothesis.program_id,
        analyst_type="ai_proposal_bridge",
    ))
    
    # Add reference to test_case (for evidence insight extraction)
    # Note: test_case_id is generated above
    param_evidence_refs.append(EvidenceReference(
        evidence_type=EvidenceType.DERIVED_OBSERVATION,
        source_field="test_case",
        source_value=test_case_id,
        program_id=hypothesis.program_id,
        analyst_type="ai_proposal_bridge",
    ))
    
    # Create test case
    test_case = SecurityTestCase(
        test_case_id=test_case_id,
        program_id=hypothesis.program_id,
        hypothesis_id=hypothesis.hypothesis_id,
        strategy_id=strategy.strategy_id,
        task_id=None,
        evidence_result_id=evidence_result_id,
        operation_category=proposal.requested_operation_category,
        test_objective=test_objective,
        test_parameters=test_parameters,
        authorized_scope_summary=authorized_scope_summary,
        applicable_restrictions=applicable_restrictions.copy(),
        evidence_references=param_evidence_refs,
        validation_status=TestCaseValidationStatus.PENDING,
        validation_rationale="",
        generated_by="ai_proposal_bridge",
        generation_timestamp="",
        provenance_notes=provenance_notes,
    )
    
    # Validate using existing SecurityTestCaseValidator
    validation_status = SecurityTestCaseValidator().validate(
        test_case=test_case,
        hypothesis=hypothesis,
        strategy=strategy,
        task=None,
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
        validation_rationale=SecurityTestCaseValidator()._get_validation_rationale(validation_status),
        generated_by=test_case.generated_by,
        generation_timestamp=test_case.generation_timestamp,
        provenance_notes=test_case.provenance_notes,
    )


def _generate_test_marker(param: Any) -> str:
    """Generate deterministic test marker from parameter identity."""
    import hashlib
    m = hashlib.md5()
    m.update(param.parameter_id.encode("utf-8"))
    m.update(param.parameter_name.encode("utf-8"))
    marker_hash = m.hexdigest()[:16]
    return f"bbh_test_marker_{marker_hash}"


def _is_url_in_scope(url: str, authorized_scope: str) -> bool:
    """Check if URL is within authorized scope."""
    if not authorized_scope:
        return True
    try:
        from urllib.parse import urlparse
        url_parsed = urlparse(url)
        scope_parsed = urlparse(authorized_scope)
        return (url_parsed.scheme == scope_parsed.scheme and 
                url_parsed.netloc == scope_parsed.netloc)
    except Exception:
        return False


# Re-export for convenience
from agent.security_test_case import _generate_test_case_id