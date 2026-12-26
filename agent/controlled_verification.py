"""Controlled Verification Execution layer for BugBounty-Hunter V5.2.

This layer creates verification requests from approved verification plans and
produces verification results through deterministic, local-only processing.
It does not perform exploitation, scanning, fuzzing, or automatic vulnerability
confirmation. All verification requires human execution and judgment.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional

from agent.verification_intelligence import VerificationPlan, VerificationStatus
from agent.vulnerability_intelligence import VulnerabilityCandidate
from agent.controlled_evidence import EvidenceResult
from agent.evidence_intelligence import EvidenceInsight


class VerificationRequestStatus(str, Enum):
    """Status of a verification request."""
    PENDING = "pending"          # Request created, awaiting execution
    IN_PROGRESS = "in_progress"  # Request is being executed
    # Note: We do not have COMPLETED or BLOCKED for requests because
    # requests are immutable. The outcome is captured in the VerificationResult.


class VerificationResultStatus(str, Enum):
    """Status of a verification result."""
    PENDING = "pending"          # Verification has not been attempted
    IN_PROGRESS = "in_progress"  # Verification is underway
    COMPLETED = "completed"      # Verification steps were performed (evidence observed)
    BLOCKED = "blocked"          # Verification was blocked (e.g., missing evidence, authorization)


@dataclass(frozen=True)
class VerificationRequest:
    """Immutable request for verifying a vulnerability candidate.
    
    This request is generated from an approved VerificationPlan and contains
    all the information needed to perform verification. It does not perform
    verification itself; it is executed by the ControlledVerificationEngine.
    """
    # Core identifiers
    request_id: str
    verification_plan_id: str
    candidate_id: str
    program_id: str
    
    # Verification details (copied from plan)
    objective: str
    required_evidence: List[str] = field(default_factory=list)
    
    # Provenance and authorization
    provenance_references: List[str] = field(default_factory=list)
    authorization_context: str = ""  # e.g., "Authorized via existing workflow authorization"
    
    # Request status
    status: VerificationRequestStatus = VerificationRequestStatus.PENDING


@dataclass(frozen=True)
class VerificationResult:
    """Immutable result of a verification attempt.
    
    This represents the output of executing a VerificationRequest through the
    ControlledVerificationEngine. It preserves provenance and contains only
    information that was observed during the verification attempt or derived
    from it. It does not claim vulnerability confirmation.
    """
    # Core identifiers
    result_id: str
    request_id: str
    
    # Verification outcome
    status: VerificationResultStatus
    observed_evidence: List[str] = field(default_factory=list)
    conclusion: str = ""  # Never claims confirmation - leaves interpretation to human
    
    # Provenance preservation
    provenance_references: List[str] = field(default_factory=list)
    human_review_required: bool = True  # Always requires human review


class ControlledVerificationEngine:
    """Engine for creating verification requests and producing verification results.
    
    This engine operates deterministically and locally. It does not perform
    any real verification; it simulates the verification process to produce
    results that require human review.
    """
    
    def __init__(self):
        # In a more sophisticated implementation, we might have configuration
        # for what constitutes "approved" or how to handle authorization.
        # For V5.2, we assume that a VerificationPlan in PENDING state is
        # ready for verification request creation.
        pass
    
    def create_request(
        self,
        plan: VerificationPlan
    ) -> VerificationRequest:
        """Create a verification request from a verification plan.
        
        Args:
            plan: The verification plan to create a request from
            
        Returns:
            VerificationRequest if the plan is in a state that allows request creation
            
        Raises:
            ValueError: If the plan is not in PENDING state or missing required information
        """
        # We only accept plans that are pending (ready to be executed)
        if plan.status != VerificationStatus.PENDING:
            raise ValueError(f"Cannot create request from plan in status {plan.status}")
        
        # Generate deterministic request ID
        request_id = self._generate_id(
            plan.plan_id,
            plan.candidate_id,
            plan.program_id
        )
        
        # Create request - copying all relevant information from the plan
        # We include the plan's own ID in the provenance to show the request was created from this plan
        return VerificationRequest(
            request_id=request_id,
            verification_plan_id=plan.plan_id,
            candidate_id=plan.candidate_id,
            program_id=plan.program_id,
            objective=plan.objective,
            required_evidence=plan.required_evidence.copy(),  # Immutable copy
            provenance_references=[f"VerificationPlan:{plan.plan_id}"] + plan.provenance_references.copy(),  # Immutable copy
            authorization_context="Authorized via existing workflow authorization",  # Simplified
            status=VerificationRequestStatus.PENDING
        )
    
    def execute_request(
        self,
        request: VerificationRequest
    ) -> VerificationResult:
        """Execute a verification request to produce a verification result.
        
        Args:
            request: The verification request to execute
            
        Returns:
            VerificationResult containing the outcome and preserved provenance
            
        Note: This implementation performs local-only, deterministic checks for
        known verification scenarios. For simplicity in V5.2, we simulate the
        verification process and always require human review.
        """
        # We only execute requests that are pending
        if request.status != VerificationRequestStatus.PENDING:
            # In a mutable system, we might transition the request to EXECUTING.
            # Since requests are immutable, we treat non-PENDING as invalid for execution.
            raise ValueError(f"Cannot execute request in status {request.status}")
        
        # Perform deterministic, local-only verification simulation
        # For V5.2, we do not perform any real verification. Instead, we
        # simulate the process and produce a result that requires human review.
        
        # Generate deterministic result ID
        result_id = self._generate_id(
            request.request_id,
            request.verification_plan_id
        )
        
        # Simulate verification: we observe no evidence because we are not
        # performing any real checks. In a real implementation, this would
        # involve checking the target against the required_evidence.
        observed_evidence: List[str] = []
        
        # Conclusion must not claim vulnerability confirmation
        # Include the objective in the conclusion for traceability, but still no automatic confirmation
        conclusion = (
            f"Objective: {request.objective}. "
            "No automated verification performed. "
            "Human review required to examine the required evidence and "
            "determine the presence or absence of the potential vulnerability."
        )
        
        # Provenance: reference the request and its sources
        provenance_references = [
            f"VerificationRequest:{request.request_id}",
            f"VerificationPlan:{request.verification_plan_id}",
            f"VulnerabilityCandidate:{request.candidate_id}"
        ]
        
        # We consider the verification steps to have been "completed" in the sense
        # that we ran our simulation, but we observed no evidence and require
        # human review. We set status to COMPLETED to indicate the verification
        # process (our simulation) finished, not that we confirmed anything.
        return VerificationResult(
            result_id=result_id,
            request_id=request.request_id,
            status=VerificationResultStatus.COMPLETED,
            observed_evidence=observed_evidence,
            conclusion=conclusion,
            provenance_references=provenance_references,
            human_review_required=True
        )
    
    def _generate_id(self, *args) -> str:
        """Generate a deterministic ID from the provided arguments."""
        m = hashlib.md5()
        for arg in args:
            if arg is not None:
                if isinstance(arg, list):
                    m.update(str(sorted(arg)).encode('utf-8'))
                else:
                    m.update(str(arg).encode('utf-8'))
        return m.hexdigest()


# Convenience function for external use
def create_and_execute_verification(
    plan: VerificationPlan
) -> VerificationResult:
    """Convenience function to create and execute a verification request.
    
    Args:
        plan: The verification plan to verify
        
    Returns:
        VerificationResult from executing the verification request
    """
    engine = ControlledVerificationEngine()
    request = engine.create_request(plan)
    return engine.execute_request(request)