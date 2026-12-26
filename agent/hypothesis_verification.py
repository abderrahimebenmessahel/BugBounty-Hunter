"""Hypothesis Verification Orchestration layer for BugBounty-Hunter V5.6.

This layer connects vulnerability hypotheses with verification results to determine
whether a hypothesis is supported, refuted, or lacks sufficient evidence. It does
not perform exploitation, scanning, or automatic vulnerability confirmation.
All results require human review.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Set, Tuple, Optional

from agent.controlled_evidence import EvidenceResult
from agent.evidence_intelligence import EvidenceInsight
from agent.analyst import AnalysisResult
from agent.vulnerability_intelligence import VulnerabilityCandidate, VulnerabilityCategory
from agent.vulnerability_pattern_intelligence import PatternMatch
from agent.evidence_correlation import CorrelatedFinding
from agent.vulnerability_hypothesis import VulnerabilityHypothesis
from agent.controlled_verification import VerificationResult, VerificationResultStatus
from models.program import Program


class HypothesisVerificationStatus(str, Enum):
    """Status of hypothesis verification.
    
    These represent the verification outcome for a hypothesis based on
    available verification evidence. They do not confirm or refute vulnerabilities
    absolutely - they only indicate what the available evidence suggests.
    """
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"  # Not enough evidence to decide
    SUPPORTED = "supported"                          # Available evidence supports hypothesis
    REFUTED = "refuted"                              # Available evidence refutes hypothesis
    BLOCKED = "blocked"                              # Verification blocked (auth, scope, etc.)


@dataclass(frozen=True)
class HypothesisVerificationResult:
    """Immutable result of hypothesis verification.
    
    This represents the output of V5.6: the result of executing a 
    HypothesisVerificationEngine on a VulnerabilityHypothesis and 
    VerificationResult objects. It preserves complete provenance and 
    contains only information that was already present in the inputs 
    or derived deterministically from them.
    """
    # Core identifiers
    result_id: str
    hypothesis_id: str
    program_id: str
    
    # Verification outcome
    status: HypothesisVerificationStatus
    rationale: str = ""  # Explanation of the verification outcome
    
    # Evidence tracking
    supporting_observations: List[str] = field(default_factory=list)  # Observations that support hypothesis
    refuting_observations: List[str] = field(default_factory=list)    # Observations that refute hypothesis
    missing_evidence: List[str] = field(default_factory=list)         # Expected evidence that was not found
    verification_result_references: List[str] = field(default_factory=list)  # References to verification results used
    
    # Provenance preservation
    provenance_notes: str = ""  # Human-readable note about sources and verification process
    
    # Always requires human review - never auto-confirms vulnerability
    requires_human_review: bool = True


class HypothesisVerificationEngine:
    """Orchestration layer for verifying vulnerability hypotheses.
    
    This layer accepts vulnerability hypotheses and verification results
    to determine verification status based on available evidence.
    It does not invent observations or evidence.
    """
    
    def __init__(self):
        # In V5.6, we implement a rule-based verification orchestrator.
        pass
    
    def verify_hypothesis(
        self,
        hypothesis: VulnerabilityHypothesis,
        verification_results: List[VerificationResult]
        ) -> HypothesisVerificationResult:
        """Verify a vulnerability hypothesis using available verification results.
        
        Args:
            hypothesis: The vulnerability hypothesis to verify
            verification_results: List of verification results to consider
            
        Returns:
            HypothesisVerificationResult with verification status and rationale
        """
        # Normalize inputs
        verification_results = verification_results or []
        
        # Filter verification results to only those relevant to this hypothesis
        relevant_results = self._filter_relevant_verification_results(
            hypothesis, verification_results
        )
        
        # Check for blocked verification results
        blocked_results = [vr for vr in relevant_results 
                          if vr.status == VerificationResultStatus.BLOCKED]
        if blocked_results:
            # If any relevant verification is blocked, hypothesis verification is blocked
            return self._create_blocked_result(
                hypothesis, blocked_results, "Verification blocked due to authorization or scope restrictions"
            )
        
        # Extract supporting and refuting observations from relevant completed verification results
        supporting_obs: Set[str] = set()
        refuting_obs: Set[str] = set()
        missing_evidence: Set[str] = set()
        
        # Get expected evidence from hypothesis (derived from its rationale and title)
        expected_evidence = self._derive_expected_evidence(hypothesis)
        
        for vr in relevant_results:
            if vr.status == VerificationResultStatus.COMPLETED:
                # Process observed evidence
                for obs in vr.observed_evidence:
                    if self._is_supporting_observation(obs, hypothesis):
                        supporting_obs.add(obs)
                    elif self._is_refuting_observation(obs, hypothesis):
                        refuting_obs.add(obs)
                
                # Track missing evidence (expected evidence not found in observations)
                for exp in expected_evidence:
                    if exp not in vr.observed_evidence:
                        missing_evidence.add(exp)
            
            # Add verification result reference
            if vr.result_id:
                # We'll store the reference as "VerificationResult:<result_id>" for consistency
                pass  # We'll add this later when building the result
        
        # Determine verification status based on observations
        # Special case: if no relevant verification results were found at all
        if not relevant_results:
            status = HypothesisVerificationStatus.INSUFFICIENT_EVIDENCE
            rationale = "No verification evidence available"
        else:
            status, rationale = self._determine_verification_status(
                supporting_obs, refuting_obs, missing_evidence, expected_evidence
            )
        
        # Build provenance notes
        provenance_notes = self._build_provenance_notes(
            hypothesis, relevant_results, supporting_obs, refuting_obs
        )
        
        # Generate deterministic result ID
        result_id = self._generate_id(
            hypothesis.hypothesis_id,
            tuple(sorted(vr.result_id for vr in relevant_results if vr.result_id)),
            status.value
        )
        
        # Build verification result references list
        verification_result_refs = [
            f"VerificationResult:{vr.result_id}" 
            for vr in relevant_results 
            if vr.result_id
        ]
        
        return HypothesisVerificationResult(
            result_id=result_id,
            hypothesis_id=hypothesis.hypothesis_id,
            program_id=hypothesis.program_id,
            status=status,
            rationale=rationale,
            supporting_observations=list(sorted(supporting_obs)),
            refuting_observations=list(sorted(refuting_obs)),
            missing_evidence=list(sorted(missing_evidence)),
            verification_result_references=verification_result_refs,
            provenance_notes=provenance_notes,
            requires_human_review=True
        )
    
    def _filter_relevant_verification_results(
        self,
        hypothesis: VulnerabilityHypothesis,
        verification_results: List[VerificationResult]
    ) -> List[VerificationResult]:
        """Filter verification results to only those relevant to the hypothesis.
        
        Relevance is determined by:
        1. Being traceable to the hypothesis through provenance chain:
           hypothesis -> candidate reference -> verification plan -> verification request -> verification result
        Since we don't have direct links, we use heuristic matching based on
        candidate IDs found in hypothesis.candidate_references and 
        verification result provenance references.
        """
        relevant = []
        
        # Extract candidate IDs from hypothesis
        hypothesis_candidate_ids = set()
        for ref in hypothesis.candidate_references:
            if ref.startswith("VulnerabilityCandidate:"):
                candidate_id = ref.split(":", 1)[1]
                hypothesis_candidate_ids.add(candidate_id)
        
        for vr in verification_results:
            # Check if verification result is traceable to hypothesis candidates
            # by looking for candidate references in its provenance
            candidate_traceable = False
            for ref in vr.provenance_references:
                # Look for candidate references in the verification result's provenance
                if ref.startswith("VulnerabilityCandidate:"):
                    candidate_id = ref.split(":", 1)[1]
                    if candidate_id in hypothesis_candidate_ids:
                        candidate_traceable = True
                        break
            
            # Include if traceable to hypothesis candidates
            # (We're being conservative and not checking program_id separately
            # since it should be implied by the candidate connection)
            if candidate_traceable:
                relevant.append(vr)
        
        return relevant
    
    def _derive_expected_evidence(self, hypothesis: VulnerabilityHypothesis) -> List[str]:
        """Derive expected evidence strings from hypothesis for verification.
        
        Based on the hypothesis category, title, and description, we create
        simple patterns that would support or refute the hypothesis.
        """
        expected = []
        
        # Extract keywords from title and description
        text = f"{hypothesis.title} {hypothesis.description}".lower()
        
        # Category-specific expected evidence
        if hypothesis.category == VulnerabilityCategory.MISSING_SECURITY_HEADER:
            # Look for mentions of specific headers being missing/present
            if "header" in text:
                # Extract potential header names from description (simplistic)
                # In reality, we'd parse the description better, but for V5.6 we use simple heuristics
                expected.extend([
                    "header present",
                    "header detected",
                    "header found",
                    "missing header",
                    "absent header"
                ])
        
        elif hypothesis.category == VulnerabilityCategory.INFORMATION_DISCLOSURE:
            if "server" in text or "version" in text or "disclosure" in text:
                expected.extend([
                    "server version disclosed",
                    "information exposed",
                    "sensitive data revealed",
                    "no sensitive information",
                    "information not disclosed"
                ])
        
        else:
            # Generic expected evidence for other categories
            expected.extend([
                "vulnerability confirmed",
                "vulnerability detected",
                "issue reproduced",
                "no vulnerability found",
                "issue not reproduced",
                "false positive"
            ])
        
        # Also add any explicit success/failure conditions from hypothesis rationale if parseable
        rationale_lower = hypothesis.rationale.lower()
        if "confirmed" in rationale_lower or "present" in rationale_lower:
            expected.append("confirmed present")
        if "absent" in rationale_lower or "missing" in rationale_lower:
            expected.append("confirmed absent")
            
        return list(set(expected))  # Deduplicate
    
    def _is_supporting_observation(self, observation: str, hypothesis: VulnerabilityHypothesis) -> bool:
        """Determine if an observation supports the hypothesis.
        
        Uses simple keyword matching based on hypothesis category and content.
        This is intentionally simplistic for V5.6 - in a real implementation,
        this would be more sophisticated and tied to verification plan success conditions.
        """
        obs_lower = observation.lower()
        title_lower = hypothesis.title.lower()
        desc_lower = hypothesis.description.lower()
        
        # Category-specific logic
        if hypothesis.category == VulnerabilityCategory.MISSING_SECURITY_HEADER:
            # Supporting: observations indicating header is missing
            if any(word in obs_lower for word in ["missing", "absent", "not present", "not found"]):
                # And specifically about a security header
                if any(word in obs_lower for word in ["header", "x-frame-options", "csp", "hsts", "x-content-type-options"]):
                    return True
            # Also support if observation says header is not detected
            if "not detected" in obs_lower and any(word in obs_lower for word in ["header", "x-frame-options", "csp", "hsts", "x-content-type-options"]):
                return True
        
        elif hypothesis.category == VulnerabilityCategory.INFORMATION_DISCLOSURE:
            # Supporting: observations indicating information disclosure
            if any(word in obs_lower for word in ["disclosed", "exposed", "revealed", "leaked"]):
                if any(word in obs_lower for word in ["server", "version", "header", "information", "data"]):
                    return True
        
        else:
            # Generic: observations indicating vulnerability presence
            if any(word in obs_lower for word in ["confirmed", "detected", "found", "present", "reproduced"]):
                if any(word in obs_lower for word in ["vulnerability", "issue", "problem", "risk"]):
                    return True
        
        return False

    def _is_refuting_observation(self, observation: str, hypothesis: VulnerabilityHypothesis) -> bool:
        """Determine if an observation refutes the hypothesis.
        
        Uses simple keyword matching based on hypothesis category and content.
        """
        obs_lower = observation.lower()
        title_lower = hypothesis.title.lower()
        desc_lower = hypothesis.description.lower()
        
        # Category-specific logic
        if hypothesis.category == VulnerabilityCategory.MISSING_SECURITY_HEADER:
            # Refuting: observations indicating header is present
            if any(word in obs_lower for word in ["present", "detected", "found", "enabled"]):
                if any(word in obs_lower for word in ["header", "x-frame-options", "csp", "hsts", "x-content-type-options"]):
                    return True
            # Also refute if observation says header is detected
            if "detected" in obs_lower and any(word in obs_lower for word in ["header", "x-frame-options", "csp", "hsts", "x-content-type-options"]):
                return True
        elif hypothesis.category == VulnerabilityCategory.INFORMATION_DISCLOSURE:
            # Refuting: observations indicating no information disclosure
            if any(word in obs_lower for word in ["not disclosed", "no exposure", "not exposed", "secure", "safe"]):
                if any(word in obs_lower for word in ["information", "data", "server", "version"]):
                    return True
        else:
            # Generic: observations indicating vulnerability absence
            if any(word in obs_lower for word in ["not found", "not detected", "absent", "missing", "false positive", "not reproduced"]):
                if any(word in obs_lower for word in ["vulnerability", "issue", "problem", "risk"]):
                    return True
        
        return False

    def _determine_verification_status(
        self,
        supporting_obs: Set[str],
        refuting_obs: Set[str],
        missing_evidence: Set[str],
        expected_evidence: List[str]
        ) -> Tuple[HypothesisVerificationStatus, str]:
        """Determine verification status based on observations.
        
        Decision logic:
        - If any refuting observations -> REFUTED
        - Else if any supporting observations -> SUPPORTED
        - Else -> INSUFFICIENT_EVIDENCE
        """
        rationale_parts = []
        
        if refuting_obs:
            status = HypothesisVerificationStatus.REFUTED
            rationale_parts.append(
                f"Refuting evidence found: {len(refuting_obs)} observation(s) contradict the hypothesis"
            )
        elif supporting_obs:
            status = HypothesisVerificationStatus.SUPPORTED
            rationale_parts.append(
                f"Supporting evidence found: {len(supporting_obs)} observation(s) support the hypothesis"
            )
        else:
            status = HypothesisVerificationStatus.INSUFFICIENT_EVIDENCE
            if expected_evidence:
                rationale_parts.append(
                    f"No conclusive evidence found; expected evidence like {expected_evidence[:3]} not observed"
                )
            else:
                rationale_parts.append("No verification evidence available to support or refute hypothesis")
        
        # Add missing evidence info if relevant
        if missing_evidence and status != HypothesisVerificationStatus.REFUTED:
            rationale_parts.append(
                f"Expected evidence not observed: {len(missing_evidence)} item(s) missing"
            )
        
        rationale = " ".join(rationale_parts)
        return status, rationale
    
    def _create_blocked_result(
        self,
        hypothesis: VulnerabilityHypothesis,
        blocked_results: List[VerificationResult],
        rationale: str
    ) -> HypothesisVerificationResult:
        """Create a BLOCKED verification result."""
        # Generate deterministic result ID
        result_id = self._generate_id(
            hypothesis.hypothesis_id,
            tuple(sorted(vr.result_id for vr in blocked_results if vr.result_id)),
            HypothesisVerificationStatus.BLOCKED.value
        )
        
        # Build verification result references
        verification_result_refs = [
            f"VerificationResult:{vr.result_id}" 
            for vr in blocked_results 
            if vr.result_id
        ]
        
        # Build provenance notes
        provenance_notes = f"Hypothesis verification blocked due to: {rationale}"
        if hypothesis.provenance_notes:
            provenance_notes = f"Candidate provenance: {hypothesis.provenance_notes}. {provenance_notes}"
        
        return HypothesisVerificationResult(
            result_id=result_id,
            hypothesis_id=hypothesis.hypothesis_id,
            program_id=hypothesis.program_id,
            status=HypothesisVerificationStatus.BLOCKED,
            rationale=rationale,
            supporting_observations=[],
            refuting_observations=[],
            missing_evidence=[],
            verification_result_references=verification_result_refs,
            provenance_notes=provenance_notes,
            requires_human_review=True
        )
    
    def _build_provenance_notes(
        self,
        hypothesis: VulnerabilityHypothesis,
        relevant_results: List[VerificationResult],
        supporting_obs: Set[str],
        refuting_obs: Set[str]
    ) -> str:
        """Build provenance notes for the verification result."""
        notes = []
        
        # Add hypothesis provenance
        if hypothesis.provenance_notes:
            notes.append(f"Hypothesis provenance: {hypothesis.provenance_notes}")
        
        notes.append(f"Verification based on {len(hypothesis.candidate_references)} candidate reference(s)")
        
        if hypothesis.pattern_references:
            notes.append(f"Includes {len(hypothesis.pattern_references)} pattern match reference(s)")
        
        if hypothesis.correlated_finding_references:
            notes.append(f"Includes {len(hypothesis.correlated_finding_references)} correlated finding reference(s)")
        
        notes.append(f"Considered {len(relevant_results)} relevant verification result(s)")
        
        if supporting_obs:
            notes.append(f"Found {len(supporting_obs)} supporting observation(s)")
        
        if refuting_obs:
            notes.append(f"Found {len(refuting_obs)} refuting observation(s)")
        
        # Add verification result IDs to provenance
        if relevant_results:
            vr_refs = [f"VerificationResult:{vr.result_id}" for vr in relevant_results if vr.result_id]
            if vr_refs:
                notes.append(f"Verification result references: {', '.join(vr_refs)}")
        
        return " ".join(notes)
    
    def _generate_id(self, *args) -> str:
        """Generate a deterministic ID from the provided arguments."""
        m = hashlib.md5()
        for arg in args:
            if arg is not None:
                if isinstance(arg, list):
                    # Sort lists for deterministic ordering
                    m.update(str(sorted(arg)).encode('utf-8'))
                else:
                    m.update(str(arg).encode('utf-8'))
        return m.hexdigest()


# Convenience function for external use
def verify_hypothesis(
    hypothesis: VulnerabilityHypothesis,
    verification_results: List[VerificationResult] = None
) -> HypothesisVerificationResult:
    """Convenience function to verify a vulnerability hypothesis.
    
    Args:
        hypothesis: The vulnerability hypothesis to verify
        verification_results: List of verification results to consider
        
    Returns:
        HypothesisVerificationResult with verification status and rationale
    """
    engine = HypothesisVerificationEngine()
    return engine.verify_hypothesis(hypothesis, verification_results or [])