"""Research Strategy Intelligence layer for BugBounty-Hunter V5.8.

This layer transforms Vulnerability Hypothesis + Reasoning Insights + 
Existing Evidence Context into structured Research Strategy guidance for researchers.
It determines the most useful next research objective and provides structured strategy 
guidance. The existing Research Planning layer converts it later into bounded research tasks.

This layer does NOT execute operations, scan, exploit, fuzz, discover targets, or 
bypass any existing approval/authorization boundary.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Set, Tuple, Optional, Any

from agent.controlled_evidence import EvidenceResult
from agent.evidence_intelligence import EvidenceInsight
from agent.analyst import AnalysisResult
from agent.vulnerability_intelligence import VulnerabilityCandidate, VulnerabilityCategory
from agent.vulnerability_pattern_intelligence import PatternMatch
from agent.evidence_correlation import CorrelatedFinding
from agent.vulnerability_hypothesis import VulnerabilityHypothesis, PriorityLevel
from agent.vulnerability_knowledge import ReasoningInsight
from models.program import Program


@dataclass(frozen=True)
class ResearchStrategy:
    """Immutable research strategy suggesting what should be investigated next.
    
    Provides structured guidance on research objectives based on existing hypothesis,
    reasoning, and evidence. Does not confirm vulnerabilities or suggest exploitation.
    All strategies require human execution.
    """
    # Core identifiers
    strategy_id: str
    hypothesis_id: str
    program_id: str
    
    # Strategy details
    objective: str  # WHAT should be investigated (not HOW to exploit)
    priority: PriorityLevel  # Verification effort priority (HIGH/MEDIUM/LOW)
    recommended_focus: str  # Specific area to investigate (based on existing context)
    reasoning: str  # Explanation of why this strategy is recommended
    
    # Research guidance
    required_observations: List[str] = field(default_factory=list)  # Facts/observations needed
    missing_information: List[str] = field(default_factory=list)   # Information gaps
    
    # Provenance tracking
    supporting_references: List[str] = field(default_factory=list)  # References to source objects
    provenance_notes: str = ""  # Human-readable note about sources and strategy formation
    
    # Constraints
    requires_human_execution: bool = True  # Always true - strategies require human execution

    def __post_init__(self):
        if not isinstance(self.requires_human_execution, bool) or not self.requires_human_execution:
            raise ValueError("requires_human_execution must be True")
        if not isinstance(self.priority, PriorityLevel):
            raise ValueError("priority must be a PriorityLevel enum value")

    def to_dict(self) -> dict:
        return {
            "strategy_id": self.strategy_id,
            "hypothesis_id": self.hypothesis_id,
            "program_id": self.program_id,
            "objective": self.objective,
            "priority": self.priority.value,
            "recommended_focus": self.recommended_focus,
            "reasoning": self.reasoning,
            "required_observations": self.required_observations.copy(),
            "missing_information": self.missing_information.copy(),
            "supporting_references": self.supporting_references.copy(),
            "provenance_notes": self.provenance_notes,
            "requires_human_execution": self.requires_human_execution,
        }

    def to_json(self) -> str:
        import json
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> "ResearchStrategy":
        required = ["strategy_id", "hypothesis_id", "program_id", "objective", "priority", "recommended_focus", "reasoning"]
        for field in required:
            if field not in data:
                raise ValueError(f"ResearchStrategy missing required field: {field}")
        
        try:
            priority = PriorityLevel(data["priority"])
        except ValueError:
            raise ValueError(f"Invalid PriorityLevel: {data['priority']}")
        
        return cls(
            strategy_id=data["strategy_id"],
            hypothesis_id=data["hypothesis_id"],
            program_id=data["program_id"],
            objective=data["objective"],
            priority=priority,
            recommended_focus=data["recommended_focus"],
            reasoning=data["reasoning"],
            required_observations=list(data.get("required_observations", [])),
            missing_information=list(data.get("missing_information", [])),
            supporting_references=list(data.get("supporting_references", [])),
            provenance_notes=data.get("provenance_notes", ""),
            requires_human_execution=data.get("requires_human_execution", True),
        )


class ResearchStrategyIntelligence:
    """Intelligence layer for generating research strategies from vulnerability hypotheses.
    
    This layer accepts a VulnerabilityHypothesis and related artifacts (reasoning insights,
    evidence insights, correlated findings) to generate structured research strategies
    that guide researchers on what to investigate next.
    """

    def __init__(self):
        # Stateless engine like other intelligence layers
        pass

    def generate_strategies(
        self,
        program: Program,
        vulnerability_hypothesis: Optional[VulnerabilityHypothesis] = None,
        reasoning_insight: Optional[ReasoningInsight] = None,
        evidence_insight: Optional[EvidenceInsight] = None,
        correlated_finding: Optional[CorrelatedFinding] = None
    ) -> List[ResearchStrategy]:
        """Generate research strategies centered around a vulnerability hypothesis.
        
        Args:
            program: The bug bounty program being researched
            vulnerability_hypothesis: The central hypothesis to build strategy around
            reasoning_insight: Reasoning insights related to the hypothesis
            evidence_insight: Evidence insights related to the hypothesis
            correlated_finding: Correlated findings related to the hypothesis
            
        Returns:
            List of ResearchStrategy instances (may be empty)
        """
        # Validate inputs
        if vulnerability_hypothesis is None:
            return []
            
        # Validate that hypothesis belongs to the supplied program
        if vulnerability_hypothesis.program_id != program.program_id:
            return []
            
        # Collect only explicitly related artifacts
        related_reasoning_insights = []
        related_evidence_insights = []
        related_correlated_findings = []
        
        # Check reasoning insight relationship
        if reasoning_insight is not None:
            if self._is_related_to_hypothesis(reasoning_insight, vulnerability_hypothesis):
                related_reasoning_insights.append(reasoning_insight)
                
        # Check evidence insight relationship
        if evidence_insight is not None:
            if self._is_related_to_hypothesis(evidence_insight, vulnerability_hypothesis):
                related_evidence_insights.append(evidence_insight)
                
        # Check correlated finding relationship
        if correlated_finding is not None:
            if self._is_related_to_hypothesis(correlated_finding, vulnerability_hypothesis):
                related_correlated_findings.append(correlated_finding)
        
        # If no valid hypothesis or insufficient related information, return empty list
        if not self._has_sufficient_information_for_strategy(
            vulnerability_hypothesis, 
            related_reasoning_insights,
            related_evidence_insights,
            related_correlated_findings
        ):
            return []
            
        # Generate strategy from the hypothesis and related artifacts
        strategy = self._create_research_strategy(
            program=program,
            hypothesis=vulnerability_hypothesis,
            reasoning_insights=related_reasoning_insights,
            evidence_insights=related_evidence_insights,
            correlated_findings=related_correlated_findings
        )
        
        return [strategy] if strategy else []

    def _is_related_to_hypothesis(self, artifact: Any, hypothesis: VulnerabilityHypothesis) -> bool:
        """Check if an artifact is demonstrably related to the hypothesis.
        
        Relationship validation must fail closed. Artifacts from different programs
        must never be merged. Artifacts that cannot be explicitly associated with 
        the hypothesis or its supported provenance/category/context must be ignored.
        """
        # Check program_id match
        if hasattr(artifact, 'program_id'):
            if artifact.program_id != hypothesis.program_id:
                return False
                
        # Check for explicit provenance relationship
        # Look for references to the hypothesis in the artifact's provenance or source tracking
        artifact_str = str(artifact).lower()
        hypothesis_id_str = hypothesis.hypothesis_id.lower()
        
        # Check if artifact references the hypothesis ID
        if hypothesis_id_str in artifact_str:
            return True
            
        # Check source references for hypothesis ID
        if hasattr(artifact, 'source_references'):
            for ref in artifact.source_references:
                if hypothesis.hypothesis_id in ref:
                    return True
                if self._source_reference_relates_to_hypothesis(ref, hypothesis):
                    return True
                    
        # Check supporting references for hypothesis ID
        if hasattr(artifact, 'supporting_references'):
            for ref in artifact.supporting_references:
                if hypothesis.hypothesis_id in ref:
                    return True
                    
        # Check candidate/pattern/finding references for connections
        # For reasoning insights, check if they reference the hypothesis through their sources
        # Check candidate/pattern/finding references for connections
        # For reasoning insights, check if they reference the hypothesis through their sources
        if isinstance(artifact, ReasoningInsight):
            # Reasoning insights are generated from evidence objects, check if those objects
            # are related to the hypothesis
            if hasattr(artifact, 'source_references'):
                for source_ref in artifact.source_references:
                    # Source references might point to evidence that supports the hypothesis
                    if self._source_reference_relates_to_hypothesis(source_ref, hypothesis):
                        return True
        elif isinstance(artifact, EvidenceInsight):
            # Evidence insights are derived from evidence results
            if hasattr(artifact, 'evidence') and hasattr(hypothesis, 'supporting_evidence'):
                # Check if evidence insight's evidence overlaps with hypothesis supporting evidence
                hypothesis_evidence_set = set(hypothesis.supporting_evidence)
                insight_evidence_set = set(getattr(artifact, 'evidence', []))
                if hypothesis_evidence_set & insight_evidence_set:  # Non-empty intersection
                    return True
        elif isinstance(artifact, CorrelatedFinding):
            # Correlated findings have category and supporting evidence
            if hasattr(artifact, 'category') and hasattr(hypothesis, 'category'):
                if artifact.category == hypothesis.category:
                    # Check evidence overlap
                    hypothesis_evidence_set = set(hypothesis.supporting_evidence)
                    finding_evidence_set = set(getattr(artifact, 'supporting_evidence', []))
                    if hypothesis_evidence_set & finding_evidence_set:  # Non-empty intersection
                        return True
                            
        # Check if artifact supports the hypothesis through other means
        # For now, if it's from the same program and we can't disprove relation, we'll be conservative
        # and require explicit linkage per the fail-closed requirement
        return False

    def _source_reference_relates_to_hypothesis(self, source_ref: str, hypothesis: VulnerabilityHypothesis) -> bool:
        """Check if a source reference relates to the hypothesis."""
        # Check if source reference points to the hypothesis itself
        if f"VulnerabilityHypothesis:{hypothesis.hypothesis_id}" in source_ref:
            return True
            
        # Check if source reference points to candidates that are part of the hypothesis
        if hasattr(hypothesis, 'candidate_references'):
            for candidate_ref in hypothesis.candidate_references:
                if candidate_ref in source_ref:
                    return True
                    
        # Check if source reference points to pattern matches that are part of the hypothesis
        if hasattr(hypothesis, 'pattern_references'):
            for pattern_ref in hypothesis.pattern_references:
                if pattern_ref in source_ref:
                    return True
                    
        # Check if source reference points to correlated findings that are part of the hypothesis
        if hasattr(hypothesis, 'correlated_finding_references'):
            for correlated_ref in hypothesis.correlated_finding_references:
                if correlated_ref in source_ref:
                    return True
                    
        return False

    def _has_sufficient_information_for_strategy(
        self,
        hypothesis: VulnerabilityHypothesis,
        reasoning_insights: List[ReasoningInsight],
        evidence_insights: List[EvidenceInsight],
        correlated_findings: List[CorrelatedFinding]
    ) -> bool:
        """Determine if there's sufficient meaningful information to generate a strategy."""
        # Must have at least the hypothesis
        if hypothesis is None:
            return False
            
        # Check if we have meaningful information beyond just the hypothesis
        # A strategy should provide guidance beyond what's already known
        has_reasoning = len(reasoning_insights) > 0
        has_evidence_insights = len(evidence_insights) > 0
        has_correlated_findings = len(correlated_findings) > 0
        
        # Check if hypothesis has supporting evidence or references
        has_supporting_evidence = len(hypothesis.supporting_evidence) > 0
        has_candidate_refs = len(hypothesis.candidate_references) > 0
        has_pattern_refs = len(hypothesis.pattern_references) > 0
        has_correlated_refs = len(hypothesis.correlated_finding_references) > 0
        
        # We need some combination of hypothesis content and related artifacts
        # to generate meaningful guidance
        hypothesis_has_content = (
            has_supporting_evidence or 
            has_candidate_refs or 
            has_pattern_refs or 
            has_correlated_refs or
            bool(hypothesis.rationale.strip())
        )
        
        related_artifacts_exist = has_reasoning or has_evidence_insights or has_correlated_findings
        
        # Generate strategy if we have hypothesis content and (related artifacts or hypothesis has gaps)
        if hypothesis_has_content:
            # Check if there are gaps that research could address
            if self._identifies_meaningful_gaps(hypothesis, reasoning_insights, evidence_insights, correlated_findings):
                return True
            # Or if we have related artifacts that provide context for research
            if related_artifacts_exist:
                return True
                
        return False

    def _identifies_meaningful_gaps(
        self,
        hypothesis: VulnerabilityHypothesis,
        reasoning_insights: List[ReasoningInsight],
        evidence_insights: List[EvidenceInsight],
        correlated_findings: List[CorrelatedFinding]
    ) -> bool:
        """Identify if there are meaningful gaps that research could address."""
        # Check reasoning insights for missing information
        for insight in reasoning_insights:
            if hasattr(insight, 'missing_information') and insight.missing_information:
                return True
                
        # Check hypothesis for limited supporting evidence
        if len(hypothesis.supporting_evidence) < 2:  # Arbitrary threshold for "limited"
            return True
            
        # Check if hypothesis confidence is not maximal (research could increase confidence)
        if hypothesis.confidence < 0.9:  # Research could help increase confidence
            return True
            
        return False

    def _create_research_strategy(
        self,
        program: Program,
        hypothesis: VulnerabilityHypothesis,
        reasoning_insights: List[ReasoningInsight],
        evidence_insights: List[EvidenceInsight],
        correlated_findings: List[CorrelatedFinding]
    ) -> Optional[ResearchStrategy]:
        """Create a research strategy from the hypothesis and related artifacts."""
        # Generate deterministic strategy ID
        strategy_id = self._generate_strategy_id(
            program.program_id,
            hypothesis.hypothesis_id,
            reasoning_insights,
            evidence_insights,
            correlated_findings
        )
        
        # Determine objective: WHAT should be investigated
        objective = self._determine_objective(hypothesis, reasoning_insights, evidence_insights, correlated_findings)
        
        # Calculate priority based on hypothesis priority, evidence strength, etc.
        priority = self._calculate_priority(hypothesis, reasoning_insights, evidence_insights, correlated_findings)
        
        # Determine recommended focus area
        recommended_focus = self._determine_recommended_focus(hypothesis, reasoning_insights, evidence_insights, correlated_findings)
        
        # Generate reasoning explanation
        reasoning = self._generate_reasoning(hypothesis, reasoning_insights, evidence_insights, correlated_findings)
        
        # Determine required observations
        required_observations = self._determine_required_observations(hypothesis, reasoning_insights, evidence_insights, correlated_findings)
        
        # Determine missing information
        missing_information = self._determine_missing_information(hypothesis, reasoning_insights, evidence_insights, correlated_findings)
        
        # Build supporting references (provenance)
        supporting_references = self._build_supporting_references(hypothesis, reasoning_insights, evidence_insights, correlated_findings)
        
        # Build provenance notes
        provenance_notes = self._build_provenance_notes(hypothesis, reasoning_insights, evidence_insights, correlated_findings)
        
        return ResearchStrategy(
            strategy_id=strategy_id,
            hypothesis_id=hypothesis.hypothesis_id,
            program_id=program.program_id,
            objective=objective,
            priority=priority,
            recommended_focus=recommended_focus,
            reasoning=reasoning,
            required_observations=required_observations,
            missing_information=missing_information,
            supporting_references=supporting_references,
            provenance_notes=provenance_notes,
            requires_human_execution=True  # Always true
        )

    def _generate_strategy_id(
        self,
        program_id: str,
        hypothesis_id: str,
        reasoning_insights: List[ReasoningInsight],
        evidence_insights: List[EvidenceInsight],
        correlated_findings: List[CorrelatedFinding]
    ) -> str:
        """Generate a deterministic ID for the research strategy."""
        m = hashlib.md5()
        # Update with core identifiers
        m.update(program_id.encode('utf-8'))
        m.update(hypothesis_id.encode('utf-8'))
        
        # Update with sorted reasoning insight IDs
        reasoning_ids = sorted([insight.insight_id for insight in reasoning_insights])
        m.update(str(reasoning_ids).encode('utf-8'))
        
        # Update with sorted evidence insight IDs (using stable content-derived digest)
        evidence_ids = sorted([self._evidence_insight_digest(insight) for insight in evidence_insights])
        m.update(str(evidence_ids).encode('utf-8'))
        
        # Update with sorted correlated finding IDs
        correlated_ids = sorted([finding.finding_id for finding in correlated_findings])
        m.update(str(correlated_ids).encode('utf-8'))
        
        return m.hexdigest()

    def _evidence_insight_digest(self, insight: EvidenceInsight) -> str:
        """Return a stable digest for an EvidenceInsight based on its content.

        EvidenceInsight lacks a stable insight_id, so we compute a deterministic
        MD5 hash of its sorted field values.
        """
        # Use the insight's to_dict method to get a serializable representation
        insight_dict = insight.to_dict()
        # Sort keys to ensure deterministic JSON string
        json_str = json.dumps(insight_dict, sort_keys=True)
        return hashlib.md5(json_str.encode('utf-8')).hexdigest()

    def _determine_objective(
        self,
        hypothesis: VulnerabilityHypothesis,
        reasoning_insights: List[ReasoningInsight],
        evidence_insights: List[EvidenceInsight],
        correlated_findings: List[CorrelatedFinding]
    ) -> str:
        """Determine the research objective: WHAT should be investigated."""
        # Start with hypothesis title/description
        base_objective = f"Investigate {hypothesis.title.lower()}"
        
        # Refine based on reasoning insights
        if reasoning_insights:
            # Use the most confident reasoning insight to refine objective
            best_reasoning = max(reasoning_insights, key=lambda i: i.confidence) if reasoning_insights else None
            if best_reasoning and best_reasoning.explanation:
                # Extract key concept from reasoning explanation
                explanation_lower = best_reasoning.explanation.lower()
                if "authorization" in explanation_lower:
                    base_objective = "Investigate authorization boundary enforcement"
                elif "information disclosure" in explanation_lower or "exposure" in explanation_lower:
                    base_objective = "Investigate information disclosure vectors"
                elif "authentication" in explanation_lower:
                    base_objective = "Investigate authentication mechanism strength"
                elif "input validation" in explanation_lower or "injection" in explanation_lower:
                    base_objective = "Investigate input validation and sanitization"
                elif "configuration" in explanation_lower:
                    base_objective = "Investigate configuration security"
                    
        # Further refine based on evidence patterns
        # Look for specific technologies or vectors mentioned in supporting evidence
        evidence_text = " ".join(hypothesis.supporting_evidence).lower()
        if "header" in evidence_text:
            base_objective = "Investigate HTTP header security"
        elif "cookie" in evidence_text:
            base_objective = "Investigate cookie handling and security"
        elif "token" in evidence_text:
            base_objective = "Investigate token validation and management"
        elif "permission" in evidence_text or "access" in evidence_text:
            base_objective = "Investigate access control mechanisms"
            
        return base_objective

    def _calculate_priority(
        self,
        hypothesis: VulnerabilityHypothesis,
        reasoning_insights: List[ReasoningInsight],
        evidence_insights: List[EvidenceInsight],
        correlated_findings: List[CorrelatedFinding]
    ) -> PriorityLevel:
        """Calculate priority based on hypothesis priority, evidence strength, and research potential."""
        # Start with hypothesis priority as base
        base_priority_score = {
            PriorityLevel.LOW: 1,
            PriorityLevel.MEDIUM: 2,
            PriorityLevel.HIGH: 3
        }[hypothesis.priority]
        
        # Adjust based on reasoning confidence
        reasoning_confidence_boost = 0
        if reasoning_insights:
            avg_reasoning_confidence = sum(i.confidence for i in reasoning_insights) / len(reasoning_insights)
            reasoning_confidence_boost = avg_reasoning_confidence * 2  # Scale to 0-2 range
            
        # Adjust based on evidence strength (hypothesis confidence)
        evidence_confidence_boost = hypothesis.confidence * 2  # Scale to 0-2 range
        
        # Adjust based on correlated findings (more correlation = higher priority)
        correlation_boost = len(correlated_findings) * 0.5  # 0.5 per correlated finding
        
        # Adjust based on missing information (more gaps = higher priority to resolve)
        missing_info_boost = 0
        for insight in reasoning_insights:
            if hasattr(insight, 'missing_information'):
                missing_info_boost += len(insight.missing_information) * 0.25
                
        # Calculate final score
        final_score = base_priority_score + reasoning_confidence_boost + evidence_confidence_boost + correlation_boost + missing_info_boost
        
        # Map back to priority levels (keeping same scale as hypothesis priority for consistency)
        # Normalize to roughly 1-3 range like the original priority levels
        normalized_score = min(3.0, max(1.0, final_score))
        
        if normalized_score >= 2.5:
            return PriorityLevel.HIGH
        elif normalized_score >= 1.8:
            return PriorityLevel.MEDIUM
        else:
            return PriorityLevel.LOW

    def _determine_recommended_focus(
        self,
        hypothesis: VulnerabilityHypothesis,
        reasoning_insights: List[ReasoningInsight],
        evidence_insights: List[EvidenceInsight],
        correlated_findings: List[CorrelatedFinding]
    ) -> str:
        """Determine the specific area to investigate (based on existing context)."""
        # Start with hypothesis category
        category_focus = {
            VulnerabilityCategory.MISSING_SECURITY_HEADER: "HTTP security headers",
            VulnerabilityCategory.INFORMATION_DISCLOSURE: "information disclosure vectors",
            VulnerabilityCategory.POTENTIAL_XSS_INDICATOR: "cross-site scripting (XSS) vectors",
            VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR: "SQL injection vectors"
        }.get(hypothesis.category, "security controls")
        
        # Refine based on evidence patterns in hypothesis supporting evidence
        evidence_text = " ".join(hypothesis.supporting_evidence).lower()
        if "header" in evidence_text:
            return "HTTP header security"
        elif "cookie" in evidence_text:
            return "cookie handling and session management"
        elif "token" in evidence_text:
            return "token validation and authentication"
        elif "permission" in evidence_text or "access" in evidence_text:
            return "access control policies and permissions"
        elif "input" in evidence_text or "parameter" in evidence_text or "form" in evidence_text:
            return "input validation and parameter handling"
        elif "config" in evidence_text or "setting" in evidence_text:
            return "configuration management"
        elif "cert" in evidence_text or "ssl" in evidence_text or "tls" in evidence_text:
            return "cryptographic configuration and certificate handling"
        elif "log" in evidence_text or "audit" in evidence_text:
            return "logging and monitoring controls"
        elif "error" in evidence_text or "exception" in evidence_text:
            return "error handling and information leakage"
            
        # Refine based on reasoning insights
        for insight in reasoning_insights:
            if hasattr(insight, 'explanation'):
                explanation_lower = insight.explanation.lower()
                if "header" in explanation_lower:
                    return "HTTP header security"
                elif "cookie" in explanation_lower:
                    return "cookie handling and session management"
                elif "token" in explanation_lower:
                    return "token validation and authentication"
                elif "permission" in explanation_lower or "access control" in explanation_lower:
                    return "access control policies and permissions"
                elif "input" in explanation_lower or "validation" in explanation_lower:
                    return "input validation and parameter handling"
                elif "config" in explanation_lower or "setting" in explanation_lower:
                    return "configuration management"
                    
        return category_focus

    def _generate_reasoning(
        self,
        hypothesis: VulnerabilityHypothesis,
        reasoning_insights: List[ReasoningInsight],
        evidence_insights: List[EvidenceInsight],
        correlated_findings: List[CorrelatedFinding]
    ) -> str:
        """Generate explanation of why this strategy is recommended."""
        parts = []
        
        # Start with hypothesis basis
        parts.append(f"Based on vulnerability hypothesis '{hypothesis.title}' (ID: {hypothesis.hypothesis_id[:8]}...)")
        
        # Add hypothesis confidence and rationale
        if hypothesis.rationale:
            parts.append(f"Rationale: {hypothesis.rationale}")
        parts.append(f"Hypothesis confidence: {hypothesis.confidence:.2f}")
        
        # Add supporting evidence count
        if hypothesis.supporting_evidence:
            parts.append(f"Supported by {len(hypothesis.supporting_evidence)} evidence string(s)")
            
        # Add reasoning details
        if reasoning_insights:
            parts.append(f"Informed by {len(reasoning_insights)} reasoning insight(s)")
            # Add details from highest confidence reasoning insight
            best_reasoning = max(reasoning_insights, key=lambda i: i.confidence)
            if best_reasoning.explanation:
                parts.append(f"Key reasoning: {best_reasoning.explanation}")
                
        # Add evidence insights
        if evidence_insights:
            parts.append(f"Considering {len(evidence_insights)} evidence insight(s)")
            
        # Add correlated findings
        if correlated_findings:
            parts.append(f"Corroborated by {len(correlated_findings)} correlated finding(s)")
            
        # Add research value statement
        parts.append("Research recommended to reduce uncertainty and gather missing information.")
        
        return ". ".join(parts) + "."

    def _determine_required_observations(
        self,
        hypothesis: VulnerabilityHypothesis,
        reasoning_insights: List[ReasoningInsight],
        evidence_insights: List[EvidenceInsight],
        correlated_findings: List[CorrelatedFinding]
    ) -> List[str]:
        """Determine what observations are needed to strengthen, weaken, confirm, or refute the hypothesis."""
        observations = set()  # Use set to avoid duplicates
        
        # Extract from reasoning insights' missing information
        for insight in reasoning_insights:
            if hasattr(insight, 'missing_information'):
                for missing in insight.missing_information:
                    # Convert missing information to observation needed
                    obs = self._convert_missing_information_to_observation(missing)
                    if obs:
                        observations.add(obs)
                        
        # Extract from hypothesis missing information (if we had such a field)
        # Since hypothesis doesn't have missing_information field, we'll infer from confidence
        if hypothesis.confidence < 0.8:
            observations.add("Direct verification of the hypothesized vulnerability condition")
            observations.add("Evidence of exploitability under authorized conditions")
            
        # Add observations based on hypothesis category
        category_observations = {
            VulnerabilityCategory.MISSING_SECURITY_HEADER: [
                "Presence or absence of specific security headers in HTTP responses",
                "Consistency of header values across different endpoints"
            ],
            VulnerabilityCategory.INFORMATION_DISCLOSURE: [
                "Type and sensitivity of information disclosed",
                "Conditions under which disclosure occurs"
            ],
            VulnerabilityCategory.POTENTIAL_XSS_INDICATOR: [
                "Input validation coverage and bypass techniques",
                "Output encoding and sanitization effectiveness"
            ],
            VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR: [
                "Input validation coverage and bypass techniques",
                "Database error handling and query construction behavior"
            ]
        }
        
        if hypothesis.category in category_observations:
            for obs in category_observations[hypothesis.category]:
                observations.add(obs)
                
        # Add general observations based on evidence patterns
        evidence_text = " ".join(hypothesis.supporting_evidence).lower()
        if "header" in evidence_text:
            observations.add("HTTP header values and presence")
        if "cookie" in evidence_text:
            observations.add("Cookie attributes and security flags")
        if "token" in evidence_text:
            observations.add("Token validation and signature verification")
        if "permission" in evidence_text or "access" in evidence_text:
            observations.add("Access control decisions and permission checks")
            
        return sorted(list(observations))

    def _convert_missing_information_to_observation(self, missing_info: str) -> Optional[str]:
        """Convert missing information statement to an observation needed."""
        if not missing_info or not isinstance(missing_info, str):
            return None
            
        missing_lower = missing_info.lower().strip()
        
        # Common transformations
        if "verify" in missing_lower or "confirm" in missing_lower:
            # Extract what needs to be verified/confirmed
            if "header" in missing_lower:
                return "HTTP header presence and values"
            elif "token" in missing_lower:
                return "Token validity and signature"
            elif "permission" in missing_lower:
                return "Access control permissions"
            else:
                return "Existence and validity of the hypothesized condition"
                
        elif "check" in missing_lower or "test" in missing_lower:
            if "header" in missing_lower:
                return "HTTP header testing"
            elif "authorization" in missing_lower:
                return "Authorization boundary testing"
            else:
                return "Functional testing of the hypothesized vector"
                
        elif "analyze" in missing_lower or "examine" in missing_lower:
            if "configuration" in missing_lower:
                return "Configuration file analysis"
            elif "code" in missing_lower:
                return "Code review for security issues"
            else:
                return "Analysis of the suspected component"
                
        # Default: return the missing information as-is if it looks like an observation
        if len(missing_info) > 10 and len(missing_info) < 200:  # Reasonable length
            # Check if it's already observation-like
            obs_indicators = ["presence", "absence", "value", "strength", "weakness", "level", "amount", "type"]
            if any(indicator in missing_lower for indicator in obs_indicators):
                return missing_info.strip()
                
        return None

    def _determine_missing_information(
        self,
        hypothesis: VulnerabilityHypothesis,
        reasoning_insights: List[ReasoningInsight],
        evidence_insights: List[EvidenceInsight],
        correlated_findings: List[CorrelatedFinding]
    ) -> List[str]:
        """Determine what information is missing to strengthen the hypothesis."""
        missing = set()  # Use set to avoid duplicates
        
        # Extract from reasoning insights
        for insight in reasoning_insights:
            if hasattr(insight, 'missing_information'):
                for missing_info in insight.missing_information:
                    missing.add(missing_info.strip())
                    
        # Add missing information based on hypothesis gaps
        if not hypothesis.supporting_evidence:
            missing.add("Direct evidence supporting the hypothesized vulnerability")
            
        if hypothesis.confidence < 0.5:
            missing.add("Corroborating evidence from multiple independent sources")
            
        # Add category-specific missing information
        category_missing = {
            VulnerabilityCategory.MISSING_SECURITY_HEADER: [
                "Specific missing security headers and their recommended values",
                "Attack vectors enabled by missing headers"
            ],
            VulnerabilityCategory.INFORMATION_DISCLOSURE: [
                "Exact nature and sensitivity of disclosed information",
                "Conditions and triggers for information disclosure"
            ],
            VulnerabilityCategory.POTENTIAL_XSS_INDICATOR: [
                "Specific input vectors that lack proper output encoding",
                "Payloads that demonstrate XSS vulnerability"
            ],
            VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR: [
                "Specific input vectors that lack proper input validation",
                "Payloads that demonstrate SQL injection vulnerability"
            ]
        }
        
        if hypothesis.category in category_missing:
            for missing_info in category_missing[hypothesis.category]:
                missing.add(missing_info)
                
        return sorted(list(missing))

    def _build_supporting_references(
        self,
        hypothesis: VulnerabilityHypothesis,
        reasoning_insights: List[ReasoningInsight],
        evidence_insights: List[EvidenceInsight],
        correlated_findings: List[CorrelatedFinding]
    ) -> List[str]:
        """Build supporting references showing provenance."""
        references = []
        
        # Add hypothesis reference
        references.append(f"VulnerabilityHypothesis:{hypothesis.hypothesis_id}")
        
        # Add reasoning insight references
        for insight in reasoning_insights:
            references.append(f"ReasoningInsight:{insight.insight_id}")
            
        # Add evidence insight references
        for insight in evidence_insights:
            references.append(f"EvidenceInsight:{self._evidence_insight_digest(insight)}")
            
        # Add correlated finding references
        for finding in correlated_findings:
            references.append(f"CorrelatedFinding:{finding.finding_id}")
            
        return references

    def _build_provenance_notes(
        self,
        hypothesis: VulnerabilityHypothesis,
        reasoning_insights: List[ReasoningInsight],
        evidence_insights: List[EvidenceInsight],
        correlated_findings: List[CorrelatedFinding]
    ) -> str:
        """Build provenance notes for the research strategy."""
        notes = []
        
        if hypothesis.provenance_notes:
            notes.append(f"Hypothesis provenance: {hypothesis.provenance_notes}")
            
        notes.append(f"Strategy generated for hypothesis {hypothesis.hypothesis_id}")
        
        if reasoning_insights:
            notes.append(f"Informed by {len(reasoning_insights)} reasoning insight(s)")
            
        if evidence_insights:
            notes.append(f"Considering {len(evidence_insights)} evidence insight(s)")
            
        if correlated_findings:
            notes.append(f"Corroborated by {len(correlated_findings)} correlated finding(s)")
            
        notes.append("Research strategy requires human execution and verification.")
        
        return " ".join(notes)


# Convenience function for external use
def generate_research_strategy(
    program: Program,
    vulnerability_hypothesis: Optional[VulnerabilityHypothesis] = None,
    reasoning_insight: Optional[ReasoningInsight] = None,
    evidence_insight: Optional[EvidenceInsight] = None,
    correlated_finding: Optional[CorrelatedFinding] = None
) -> List[ResearchStrategy]:
    """Convenience function to generate research strategy from hypothesis and related artifacts.
    
    Args:
        program: The bug bounty program being researched
        vulnerability_hypothesis: The central hypothesis to build strategy around
        reasoning_insight: Reasoning insights related to the hypothesis
        evidence_insight: Evidence insights related to the hypothesis
        correlated_finding: Correlated findings related to the hypothesis
        
    Returns:
        List of ResearchStrategy instances (may be empty)
    """
    engine = ResearchStrategyIntelligence()
    return engine.generate_strategies(
        program=program,
        vulnerability_hypothesis=vulnerability_hypothesis,
        reasoning_insight=reasoning_insight,
        evidence_insight=evidence_insight,
        correlated_finding=correlated_finding
    )