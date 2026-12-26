"""AI Evidence Reasoning Analyst for BugBounty-Hunter V6.5 Phase 4.

This analyst consumes structured evidence and produces NextTestProposal for
targeted re-planning. All AI output passes through strict validation.
V6.5 Phase 8: Uses VulnerabilityProfileRegistry for profile-specific filtering and context extraction.
"""

from __future__ import annotations

import json
import sys
from typing import Any, List, Optional

from agent.ai_validation import AIOutputValidator, validate_ai_analysis
from agent.analyst import Analyst, AnalysisResult
from agent.ai_proposal import NextTestProposal, NextTestProposalValidator
from agent.base import ProviderBase, ProviderResponse
from agent.vulnerability_profile import VulnerabilityProfileRegistry
from agent.controlled_execution import ControlledOperationCategory
from models.program import Program


class EvidenceReasoningResult:
    """Result of AI evidence reasoning.
    
    Contains the NextTestProposal and validation metadata.
    """
    def __init__(
        self,
        proposal: Optional[NextTestProposal] = None,
        raw_response: Optional[str] = None,
        validation_error: Optional[str] = None,
        fallback_used: bool = False,
    ):
        self.proposal = proposal
        self.raw_response = raw_response
        self.validation_error = validation_error
        self.fallback_used = fallback_used
    
    def is_valid(self) -> bool:
        return self.proposal is not None and self.proposal.validation_status.value == "valid"
    
    def to_dict(self) -> dict:
        return {
            "proposal": self.proposal.to_dict() if self.proposal else None,
            "raw_response": self.raw_response,
            "validation_error": self.validation_error,
            "fallback_used": self.fallback_used,
        }


class EvidenceReasoningAnalyst(Analyst):
    """Analyst that reasons over structured evidence to propose next tests.
    
    This is the AI reasoning component of the V6.5 Phase 4 feedback loop.
    It receives structured evidence, hypotheses, assessments, and parameters
    and produces a NextTestProposal for deterministic validation.
    """
    
    def __init__(
        self,
        provider: ProviderBase,
        analyst_type: str = "evidence-reasoning",
        model: str = "",
        fallback_analyst: Optional[Analyst] = None,
    ) -> None:
        self.provider = provider
        self.analyst_type = analyst_type
        self.model = model or provider.model
        self.fallback_analyst = fallback_analyst
    
    def analyze(self, program: Program) -> AnalysisResult:
        """Not used for evidence reasoning - use reason_over_evidence instead."""
        # Fallback to simple analysis
        return AnalysisResult(
            program_id=program.program_id,
            facts="Evidence reasoning analyst - use reason_over_evidence method",
            observations="N/A",
            information_gaps="N/A",
            restrictions="N/A",
            areas_of_interest="N/A",
            confidence=0.0,
            evidence=[],
            analyst_type=self.analyst_type,
            model=self.model,
        )
    
    def reason_over_evidence(
        self,
        program: Program,
        evidence_insights: List[Any],
        hypotheses: List[Any],
        vulnerability_assessments: List[Any],
        discovered_parameters: List[Any],
        security_test_cases: List[Any],
        parameter_discovery_results: List[Any],
        strategies: List[Any] = None,
    ) -> EvidenceReasoningResult:
        """Reason over structured evidence and propose next test.
        
        Args:
            program: The bug bounty program
            evidence_insights: List of EvidenceInsight with structured metadata
            hypotheses: List of VulnerabilityHypothesis
            vulnerability_assessments: List of VulnerabilityAssessment
            discovered_parameters: List of DiscoveredParameter
            security_test_cases: List of SecurityTestCase (already executed)
            parameter_discovery_results: List of ParameterDiscoveryResult
            strategies: List of ResearchStrategy (optional)
            
        Returns:
            EvidenceReasoningResult with proposal or fallback
        """
        # Build structured context for AI
        context = self._build_context(
            program=program,
            evidence_insights=evidence_insights,
            hypotheses=hypotheses,
            vulnerability_assessments=vulnerability_assessments,
            discovered_parameters=discovered_parameters,
            security_test_cases=security_test_cases,
            parameter_discovery_results=parameter_discovery_results,
            strategies=strategies,
        )
        
        # Construct prompt
        prompt = self._build_prompt(context)
        
        # Run AI with validation
        print(f"DEBUG: Calling validate_ai_analysis with provider={self.provider}, model={self.model}", file=sys.stderr)
        validation_result = validate_ai_analysis(
            provider=self.provider,
            program=program,
            analyst_type=self.analyst_type,
            model=self.model,
            prompt=prompt,
            temperature=0.2,
            max_tokens=4096,
            fallback_analyst=self.fallback_analyst,
        )
        print(f"DEBUG: Validation result: fallback_used={validation_result.fallback_used}, fallback_reason={validation_result.fallback_reason}", file=sys.stderr)
        if validation_result.analysis_result:
            print(f"DEBUG: Analysis result observations: {validation_result.analysis_result.observations[:200]}", file=sys.stderr)
        
        if validation_result.fallback_used:
            return EvidenceReasoningResult(
                fallback_used=True,
                validation_error=validation_result.fallback_reason,
            )
        
        # Parse the validated AI output into NextTestProposal
        try:
            ai_data = validation_result.analysis_result  # This is an AnalysisResult
            # The AI output should contain NextTestProposal fields in the AnalysisResult
            # We need to extract and convert
            proposal = self._parse_proposal_from_analysis(ai_data, program)
            return EvidenceReasoningResult(
                proposal=proposal,
                raw_response=json.dumps(ai_data.to_dict()),
            )
        except Exception as e:
            return EvidenceReasoningResult(
                validation_error=f"Failed to parse AI proposal: {e}",
                fallback_used=True,
            )
    
    def _build_context(
        self,
        program: Program,
        evidence_insights: List[Any],
        hypotheses: List[Any],
        vulnerability_assessments: List[Any],
        discovered_parameters: List[Any],
        security_test_cases: List[Any],
        parameter_discovery_results: List[Any],
        strategies: List[Any] = None,
    ) -> dict:
        """Build structured context for AI reasoning."""
        # V6.5 Phase 8: Use VulnerabilityProfileRegistry for profile-specific filtering and context extraction
        # V6.5 Phase 9A: No fallbacks - delegate entirely to registered profiles
        reflection_observations = []
        
        # Group insights by test_profile and delegate to appropriate profiles
        for ei in evidence_insights:
            test_profile = getattr(ei, 'test_profile', None)
            if test_profile:
                profile = VulnerabilityProfileRegistry.get(test_profile)
                if profile:
                    # Delegate filtering to the profile
                    relevant_insights = profile.filter_relevant_insights([ei])
                    for relevant_ei in relevant_insights:
                        # Delegate AI context extraction to the profile
                        ai_context = profile.extract_ai_context(relevant_ei)
                        if ai_context:
                            reflection_observations.append(ai_context)
                # If profile not registered, skip this insight (fail-closed)
                # No legacy XSS fallback - unknown profiles are not processed
            # If no test_profile, skip this insight (fail-closed)
            # No legacy XSS fallback - all insights must have a registered profile
        
        # Extract hypotheses info
        hypothesis_info = []
        for h in hypotheses:
            hypothesis_info.append({
                "hypothesis_id": h.hypothesis_id,
                "category": h.category.value,
                "title": h.title,
                "confidence": h.confidence,
                "priority": h.priority.value,
            })
        
        # Extract strategies info
        strategy_info = []
        for s in strategies:
            strategy_info.append({
                "strategy_id": s.strategy_id,
                "hypothesis_id": s.hypothesis_id,
                "program_id": s.program_id,
                "objective": s.objective,
                "priority": s.priority.value,
            })
        
        # Extract assessments info
        assessment_info = []
        for a in vulnerability_assessments:
            assessment_info.append({
                "assessment_id": a.assessment_id,
                "hypothesis_id": a.hypothesis_id,
                "status": a.status.value,
                "rationale": a.rationale,
            })
        
        # Extract parameter info
        parameter_info = []
        for p in discovered_parameters:
            parameter_info.append({
                "parameter_id": p.parameter_id,
                "parameter_name": p.parameter_name,
                "location": p.location.value,
                "source_url": p.source_url,
                "source_evidence_id": p.source_evidence_id,
            })
        
        # Extract already tested cases
        tested_fingerprints = set()
        for tc in security_test_cases:
            if tc.test_parameters.get("parameter_binding"):
                pb = tc.test_parameters["parameter_binding"]
                fp = f"{tc.hypothesis_id}:{pb.get('parameter_name')}:{tc.test_parameters.get('test_profile')}"
                tested_fingerprints.add(fp)
        
        return {
            "program_id": program.program_id,
            "program_name": program.name,
            "scope_summary": str(program.scope.in_scope) if program.scope else "",
            "reflection_observations": reflection_observations,
            "hypotheses": hypothesis_info,
            "strategies": strategy_info,
            "assessments": assessment_info,
            "discovered_parameters": parameter_info,
            "already_tested_fingerprints": list(tested_fingerprints),
        }
    
    def _build_prompt(self, context: dict) -> str:
        """Build the AI prompt with structured evidence."""
        return f"""
You are a security researcher analyzing bug bounty findings. Reason about the structured evidence and propose the next targeted investigation.

PROGRAM:
- ID: {context['program_id']}
- Name: {context['program_name']}
- Scope: {context['scope_summary']}

STRUCTURED REFLECTION OBSERVATIONS:
{json.dumps(context['reflection_observations'], indent=2)}

VULNERABILITY HYPOTHESES:
{json.dumps(context['hypotheses'], indent=2)}

RESEARCH STRATEGIES:
{json.dumps(context.get('strategies', []), indent=2)}

VULNERABILITY ASSESSMENTS:
{json.dumps(context['assessments'], indent=2)}

DISCOVERED PARAMETERS:
{json.dumps(context['discovered_parameters'], indent=2)}

ALREADY TESTED (do not propose duplicates):
{json.dumps(context['already_tested_fingerprints'], indent=2)}

SUPPORTED TEST PROFILES:
{json.dumps(list(VulnerabilityProfileRegistry.all_profile_ids()), indent=2)}

SUPPORTED OPERATION CATEGORIES:
{json.dumps([op.value for op in [
    ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
    ControlledOperationCategory.HTTP_HEAD_CHECK,
]], indent=2)}

REASONING TASK:
Based on the above, identify the most promising next investigation. Consider:
1. What did we learn from the structured observations?
2. Which parameter/profile combination is most interesting?
3. What uncertainty remains?
4. What bounded test would provide NEW information?

Propose ONE next test with the following JSON structure:
{{
    "hypothesis_id": "exact hypothesis ID from above",
    "strategy_id": "exact strategy ID (if available, else empty)",
    "parameter_id": "exact parameter ID from discovered_parameters",
    "source_evidence_id": "exact evidence result ID from observation",
    "requested_test_profile": "one of the SUPPORTED TEST PROFILES above",
    "requested_operation_category": "one of the SUPPORTED OPERATION CATEGORIES above",
    "observation_goal": "specific goal for this investigation",
    "rationale": "detailed reasoning for this proposal",
    "priority": "high|medium|low",
    "uncertainty": "what remains unknown"
}}

RULES:
- NEVER invent target URLs, parameters, or endpoints
- ONLY reference IDs from the provided context
- ONLY use supported test_profile from SUPPORTED TEST PROFILES list
- ONLY use supported operation_category from SUPPORTED OPERATION CATEGORIES list
- The proposal will be validated deterministically against provenance
- If no useful next test exists, return empty proposal with rationale
""".strip()
    
    def _parse_proposal_from_analysis(
        self,
        analysis_result: AnalysisResult,
        program: Program
    ) -> NextTestProposal:
        """Parse NextTestProposal from validated AnalysisResult.
        
        The AI's AnalysisResult contains the proposal data in its fields.
        """
        # The AI output validation returns an AnalysisResult with the AI's JSON content
        # We need to extract the proposal fields from the AI's response
        # For now, use a simpler approach: the AI returns JSON in observations field
        # This is a workaround since AnalysisResult doesn't have proposal fields
        
        print(f"DEBUG: Parsing proposal from observations: {analysis_result.observations[:200]}", file=sys.stderr)
        
        # Try to parse from observations (where AI would put structured output)
        try:
            proposal_data = json.loads(analysis_result.observations)
        except json.JSONDecodeError as e:
            # Try facts field
            print(f"DEBUG: Failed to parse observations: {e}, trying facts", file=sys.stderr)
            try:
                proposal_data = json.loads(analysis_result.facts)
            except json.JSONDecodeError as e2:
                print(f"DEBUG: Failed to parse facts: {e2}", file=sys.stderr)
                raise ValueError("AI output does not contain valid JSON proposal")
        
        print(f"DEBUG: Parsed proposal_data: {proposal_data}", file=sys.stderr)
        
        # Validate required fields
        required = [
            "hypothesis_id", "strategy_id", "parameter_id", "source_evidence_id",
            "requested_test_profile", "requested_operation_category",
            "observation_goal", "rationale"
        ]
        for field in required:
            if field not in proposal_data:
                raise ValueError(f"Proposal missing required field: {field}")
        
        # Generate deterministic proposal ID
        from agent.ai_proposal import _generate_proposal_id
        from agent.controlled_execution import ControlledOperationCategory
        
        proposal_id = _generate_proposal_id(
            hypothesis_id=proposal_data["hypothesis_id"],
            strategy_id=proposal_data["strategy_id"],
            parameter_id=proposal_data["parameter_id"],
            requested_test_profile=proposal_data["requested_test_profile"],
            requested_operation_category=ControlledOperationCategory(proposal_data["requested_operation_category"]),
            observation_goal=proposal_data["observation_goal"],
        )
        
        return NextTestProposal(
            proposal_id=proposal_id,
            program_id=program.program_id,
            hypothesis_id=proposal_data["hypothesis_id"],
            strategy_id=proposal_data["strategy_id"],
            parameter_id=proposal_data["parameter_id"],
            source_evidence_id=proposal_data["source_evidence_id"],
            requested_test_profile=proposal_data["requested_test_profile"],
            requested_operation_category=ControlledOperationCategory(proposal_data["requested_operation_category"]),
            observation_goal=proposal_data["observation_goal"],
            rationale=proposal_data["rationale"],
            priority=proposal_data.get("priority", "medium"),
            uncertainty=proposal_data.get("uncertainty", ""),
            generated_by=self.analyst_type,
            generation_timestamp="",
        )


def create_evidence_reasoning_analyst(
    provider: ProviderBase,
    fallback_analyst: Optional[Analyst] = None,
) -> EvidenceReasoningAnalyst:
    """Factory function to create an EvidenceReasoningAnalyst."""
    return EvidenceReasoningAnalyst(
        provider=provider,
        analyst_type="evidence-reasoning",
        model=provider.model,
        fallback_analyst=fallback_analyst,
    )