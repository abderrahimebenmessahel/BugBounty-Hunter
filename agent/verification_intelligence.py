"""Verification Intelligence layer for BugBounty-Hunter V5.1.

This layer creates verification plans for vulnerability candidates based on
existing evidence and analysis. It does not perform exploitation, scanning,
or automatic vulnerability confirmation. All plans require human execution
and verification.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional

from agent.vulnerability_intelligence import VulnerabilityCandidate, VulnerabilityCategory
from agent.controlled_evidence import EvidenceResult
from agent.evidence_intelligence import EvidenceInsight


class VerificationStatus(str, Enum):
    """Status of a verification plan."""
    PENDING = "pending"          # Plan created, awaiting execution
    IN_PROGRESS = "in_progress"  # Verification underway
    COMPLETED = "completed"      # Verification finished (human judged)
    BLOCKED = "blocked"          # Plan blocked due to missing evidence or other issues


@dataclass(frozen=True)
class VerificationPlan:
    """Immutable plan for verifying a vulnerability candidate.
    
    This plan outlines how to verify a specific VulnerabilityCandidate using
    available evidence and program scope. It does not perform verification
    itself; it is executed by a human researcher.
    """
    # Core identifiers
    plan_id: str
    candidate_id: str
    program_id: str
    
    # Verification details
    objective: str
    verification_questions: List[str] = field(default_factory=list)
    required_evidence: List[str] = field(default_factory=list)
    success_conditions: List[str] = field(default_factory=list)
    failure_conditions: List[str] = field(default_factory=list)
    
    # Status and provenance
    status: VerificationStatus = VerificationStatus.PENDING
    provenance_references: List[str] = field(default_factory=list)


class VerificationIntelligence:
    """Generates verification plans from vulnerability candidates and evidence.
    
    This layer analyzes VulnerabilityCandidate, EvidenceResult, and EvidenceInsight
    to produce a VerificationPlan. It does not invent verification steps;
    plans are strictly based on the available data.
    """
    
    def __init__(self):
        pass
    
    def generate_plan(
        self,
        candidate: VulnerabilityCandidate,
        evidence_result: Optional[EvidenceResult] = None,
        evidence_insight: Optional[EvidenceInsight] = None
    ) -> VerificationPlan:
        """Generate a verification plan for the given vulnerability candidate.
        
        Args:
            candidate: The vulnerability candidate to verify
            evidence_result: Result from controlled evidence collection
            evidence_insight: Insight derived from evidence result
            
        Returns:
            VerificationPlan for the candidate
        """
        # Generate deterministic plan ID based on inputs
        plan_id = self._generate_id(
            candidate.candidate_id,
            evidence_result.result_id if evidence_result else None,
            evidence_insight.insight_id if hasattr(evidence_insight, 'insight_id') and evidence_insight else None
        )
        
        # Generate verification details based on candidate category and available evidence
        objective, questions, required_evidence, success_conditions, failure_conditions = \
            self._generate_verification_details(candidate, evidence_result, evidence_insight)
        
        # Provenance: reference the candidate and evidence sources
        provenance_references = self._generate_provenance_references(candidate, evidence_result, evidence_insight)
        
        return VerificationPlan(
            plan_id=plan_id,
            candidate_id=candidate.candidate_id,
            program_id=candidate.program_id,
            objective=objective,
            verification_questions=questions,
            required_evidence=required_evidence,
            success_conditions=success_conditions,
            failure_conditions=failure_conditions,
            status=VerificationStatus.PENDING,
            provenance_references=provenance_references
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
    
    def _generate_verification_details(
        self,
        candidate: VulnerabilityCandidate,
        evidence_result: Optional[EvidenceResult],
        evidence_insight: Optional[EvidenceInsight]
    ) -> tuple[str, List[str], List[str], List[str], List[str]]:
        """Generate verification plan details based on candidate and evidence."""
        
        # Start with base objective
        objective = f"Verify the potential {candidate.category.value.replace('_', ' ')} for program {candidate.program_id}"
        
        # Initialize lists
        questions = []
        required_evidence = []
        success_conditions = []
        failure_conditions = []
        
        # Add candidate-specific verification steps
        if candidate.category == VulnerabilityCategory.INFORMATION_DISCLOSURE:
            objective = f"Verify information disclosure for program {candidate.program_id}"
            questions = [
                "Is the disclosed information sensitive or useful for attackers?",
                "Does the disclosed information reveal internal systems, versions, or configurations?",
                "Can an attacker leverage this information to craft further attacks?"
            ]
            required_evidence = [
                "Clear evidence of the disclosed information (e.g., server header, error message)"
            ]
            success_conditions = [
                "The information is confirmed to be present and accessible",
                "The information is deemed sensitive or useful for attackers"
            ]
            failure_conditions = [
                "The information is not present or not accessible",
                "The information is deemed non-sensitive (e.g., generic server banner)"
            ]
            # Add evidence from candidate if available
            if candidate.supporting_evidence:
                required_evidence.extend(candidate.supporting_evidence[:2])  # Limit to avoid too many
        
        elif candidate.category == VulnerabilityCategory.MISSING_SECURITY_HEADER:
            objective = f"Verify missing security header for program {candidate.program_id}"
            questions = [
                "Is the security header actually missing from HTTP responses?",
                "Are there any conditions under which the header appears?",
                "Does the absence of this header create a exploitable vulnerability?"
            ]
            required_evidence = [
                "HTTP response headers showing the absence of the specific security header"
            ]
            success_conditions = [
                "The security header is confirmed to be missing from HTTP responses",
                "The absence creates a security risk (e.g., missing X-Frame-Options allows clickjacking)"
            ]
            failure_conditions = [
                "The security header is present in HTTP responses",
                "The absence does not create a security risk in this context"
            ]
        
        else:
            # Generic verification for other categories
            questions = [
                "Is the potential vulnerability present and reproducible?",
                "What is the actual impact and exploitability of the issue?",
                "Does the issue exist within the authorized scope?"
            ]
            required_evidence = [
                "Clear evidence supporting the potential vulnerability claim"
            ]
            success_conditions = [
                "The vulnerability is confirmed to exist and is reproducible",
                "The vulnerability has non-trivial impact within scope"
            ]
            failure_conditions = [
                "The vulnerability cannot be reproduced or does not exist",
                "The vulnerability is deemed a false positive or low risk"
            ]
        
        # If we have evidence_result, we can reference specific evidence
        if evidence_result:
            # Add evidence result ID to provenance (handled in _generate_provenance_references)
            # Optionally, we could add specific evidence items to required_evidence
            # But we keep it generic to avoid over-specification
            pass
        
        # If we have evidence_insight, we can use its facts
        if evidence_insight:
            # We might add the insight's facts as supporting context
            # But we don't modify the core verification questions
            pass
        
        return objective, questions, required_evidence, success_conditions, failure_conditions
    
    def _generate_provenance_references(
        self,
        candidate: VulnerabilityCandidate,
        evidence_result: Optional[EvidenceResult],
        evidence_insight: Optional[EvidenceInsight]
    ) -> List[str]:
        """Generate provenance references string list."""
        refs = []
        
        # Reference the candidate
        refs.append(f"VulnerabilityCandidate:{candidate.candidate_id}")
        
        # Reference evidence_result if available
        if evidence_result:
            refs.append(f"EvidenceResult:{evidence_result.result_id}")
        
        # Reference evidence_insight if available (note: EvidenceInsight doesn't have insight_id in V4.2, but we try)
        if evidence_insight:
            # Try to get insight_id if it exists (it might not in current EvidenceInsight)
            insight_id = getattr(evidence_insight, 'insight_id', None)
            if insight_id:
                refs.append(f"EvidenceInsight:{insight_id}")
            else:
                # Fallback to program_id and some hash of facts? We'll just use program_id and a note.
                refs.append(f"EvidenceInsight:program-{evidence_insight.program_id}")
        
        return refs


# Convenience function for external use
def create_verification_plan(
    candidate: VulnerabilityCandidate,
    evidence_result: Optional[EvidenceResult] = None,
    evidence_insight: Optional[EvidenceInsight] = None
) -> VerificationPlan:
    """Convenience function to create a verification plan.
    
    Args:
        candidate: The vulnerability candidate to verify
        evidence_result: Result from controlled evidence collection
        evidence_insight: Insight derived from evidence result
        
    Returns:
        VerificationPlan for the candidate
    """
    intel = VerificationIntelligence()
    return intel.generate_plan(
        candidate=candidate,
        evidence_result=evidence_result,
        evidence_insight=evidence_insight
    )