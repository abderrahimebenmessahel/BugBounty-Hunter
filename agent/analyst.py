"""AI analyst abstraction for BugBounty-Hunter.

This phase provides only the interface and a deterministic stub implementation.
No actual LLM or network calls are made.
"""

from __future__ import annotations

import abc
import json
import os
from typing import Any, List, Optional

from models.program import Program, ProgramStatus

from .base import ProviderBase, AnalysisResult
from .ai_validation import validate_ai_analysis, AIOutputValidator, ValidationResult


class Analyst(abc.ABC):
    """Abstract base for AI analysts.

    Concrete implementations (e.g., GLM analyst) should implement the analyze
    method. The stub implementation is provided for testing and V1/V2 work.
    """

    @abc.abstractmethod
    def analyze(self, program: Program) -> AnalysisResult:
        """Analyze the given program and return structured observations.

        Must be implemented by subclasses. The stub implementation returns
        deterministic, clearly-stubbed results.
        """
        ...


class StubAnalyst(Analyst):
    """Deterministic stub analyst for testing and V1/V2 work.

    The stub clearly identifies itself via analyst_type and model fields.
    It returns simple, hard-coded observations based on simple checks of the
    program (like whether it has a scope, bounty, etc.) but the exact values
    are not important; the point is to have a predictable output for tests.
    """

    def __init__(self, name: str = "stub", model_name: str = "stub-analyst-v1") -> None:
        self.analyst_type = name
        self.model = model_name

    def analyze(self, program: Program) -> AnalysisResult:
        # Very simple heuristic observations, but deterministic.
        opp = (
            "High opportunity" if program.reward.has_bounty and program.status == ProgramStatus.ACTIVE else
            "Moderate opportunity" if program.reward.has_bounty else
            "Low opportunity"
        )
        scope_obs = (
            "Scope defined with assets" if program.scope and program.scope.in_scope else
            "No scope defined"
        )
        restriction_obs = (
            "Restrictions present" if (program.restrictions or (program.scope and program.scope.restrictions)) else
            "No restrictions documented"
        )
        reward_obs = (
            f"Bounty rewards: {program.reward.min_reward}-{program.reward.max_reward} {program.reward.currency}"
            if program.reward.has_bounty and program.reward.min_reward is not None and program.reward.max_reward is not None
            else "Bounty structure incomplete or absent"
        )
        # Confidence based on completeness of data (stub heuristic)
        confidence = 0.0
        if program.scope:
            confidence += 0.3
        if program.reward.has_bounty:
            confidence += 0.3
        if program.restrictions or (program.scope and program.scope.restrictions):
            confidence += 0.2
        # clamp
        confidence = min(1.0, confidence)
        evidence = [
            f"program_id={program.program_id}",
            f"status={program.status.value}",
            f"has_bounty={program.reward.has_bounty}",
        ]

        # Construct the new AnalysisResult fields
        facts = f"Program ID: {program.program_id}, Name: {program.name}, Status: {program.status.value}, Has Bounty: {program.reward.has_bounty}"
        observations = opp
        information_gaps = "Detailed asset list and reward structure not fully specified."
        areas_of_interest = "Scope assets and reward details need further investigation."

        return AnalysisResult(
            program_id=program.program_id,
            facts=facts,
            observations=observations,
            information_gaps=information_gaps,
            restrictions=restriction_obs,
            areas_of_interest=areas_of_interest,
            confidence=confidence,
            evidence=evidence,
            analyst_type=self.analyst_type,
            model=self.model,
        )


class LLMAnalyst(Analyst):
    """Analyst that uses a language model provider to generate analysis.

    The provider is expected to return a JSON string that can be parsed into
    an AnalysisResult. All AI output passes through a strict validation gate
    (V6.3) before entering the trusted pipeline.
    """

    def __init__(
        self,
        provider: ProviderBase,
        analyst_type: str = "llm",
        model: str = "",
        fallback_analyst: Optional[Any] = None,
    ) -> None:
        self.provider = provider
        self.analyst_type = analyst_type
        self.model = model or provider.model
        self.fallback_analyst = fallback_analyst

    def analyze(self, program: Program) -> AnalysisResult:
        # Construct a simple prompt from the program
        prompt = f"""
Analyze the following bug bounty program and return a JSON object with the following fields:
- program_id: string
- facts: string
- observations: string
- information_gaps: string
- restrictions: string
- areas_of_interest: string
- confidence: float between 0.0 and 1.0
- evidence: list of strings
- analyst_type: string
- model: string

Program ID: {program.program_id}
Program Name: {program.name}
Status: {program.status.value}
Has Bounty: {program.reward.has_bounty}
Min Reward: {program.reward.min_reward}
Max Reward: {program.reward.max_reward}
Currency: {program.reward.currency}
Scope: {program.scope.in_scope if program.scope else None}
Restrictions: {program.restrictions}
        """.strip()

        # Run AI analysis with full validation gate (V6.3)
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

        if validation_result.fallback_used:
            # Log fallback but return the fallback result
            import logging
            logging.getLogger(__name__).info(
                f"LLMAnalyst fallback used for {program.program_id}: {validation_result.fallback_reason}"
            )
            return validation_result.analysis_result

        # Return validated AI result
        return validation_result.analysis_result


class ScopeIntelligenceAnalyst(LLMAnalyst):
    """Analyst focused on scope intelligence.

    Reuses LLMAnalyst infrastructure but builds a scope-focused prompt.
    """

    def __init__(
        self,
        provider: ProviderBase,
        analyst_type: str = "scope-analyst",
        model: str = "",
        fallback_analyst: Optional[Any] = None,
    ) -> None:
        super().__init__(provider, analyst_type, model, fallback_analyst)

    def analyze(self, program: Program) -> AnalysisResult:
        # Build scope details string for the prompt
        scope_details = self._build_scope_details(program)
        # Construct the scope-focused prompt
        prompt = f"""
Analyze the scope of the following bug bounty program and return a JSON object with the following fields:
- program_id: string
- facts: string
- observations: string
- information_gaps: string
- restrictions: string
- areas_of_interest: string
- confidence: float between 0.0 and 1.0
- evidence: list of strings
- analyst_type: string
- model: string

Program ID: {program.program_id}
Program Name: {program.name}
Status: {program.status.value}
Has Bounty: {program.reward.has_bounty}
Min Reward: {program.reward.min_reward}
Max Reward: {program.reward.max_reward}
Currency: {program.reward.currency}
{scope_details}
        """.strip()

        # Run AI analysis with full validation gate (V6.3)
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

        if validation_result.fallback_used:
            import logging
            logging.getLogger(__name__).info(
                f"ScopeIntelligenceAnalyst fallback used for {program.program_id}: {validation_result.fallback_reason}"
            )
            return validation_result.analysis_result

        return validation_result.analysis_result

    def _build_scope_details(self, program: Program) -> str:
        """Build a string representation of the program's scope for the prompt."""
        if not program.scope:
            return "Scope Details:\nScope: None"

        lines = ["Scope Details:"]

        # In-scope assets
        in_scope_assets = []
        if program.scope.in_scope:
            for asset in program.scope.in_scope:
                in_scope_assets.append(f"- {asset.value} ({asset.asset_type.value})")
        else:
            in_scope_assets = ["None"]
        lines.append("In-Scope Assets:")
        lines.extend(in_scope_assets)

        # Out-of-scope assets
        out_of_scope_assets = []
        if program.scope.out_of_scope:
            for asset in program.scope.out_of_scope:
                out_of_scope_assets.append(f"- {asset.value} ({asset.asset_type.value})")
        else:
            out_of_scope_assets = ["None"]
        lines.append("Out-of-Scope Assets:")
        lines.extend(out_of_scope_assets)

        # Scope restrictions
        scope_restrictions = []
        if program.scope.restrictions:
            for r in program.scope.restrictions:
                scope_restrictions.append(f"- {r.value}")
        else:
            scope_restrictions = ["None"]
        lines.append("Scope Restrictions:")
        lines.extend(scope_restrictions)

        # Program restrictions
        program_restrictions = []
        if program.restrictions:
            for r in program.restrictions:
                program_restrictions.append(f"- {r}")
        else:
            program_restrictions = ["None"]
        lines.append("Program Restrictions:")
        lines.extend(program_restrictions)

        return "\n".join(lines)