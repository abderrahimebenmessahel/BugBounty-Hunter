"""AI Output Validation Boundary for BugBounty-Hunter V6.3.

This module provides the strict validation gate that all AI-produced output must pass
before entering the trusted deterministic pipeline. The validation is fail-closed:
any invalid, malformed, ambiguous, cross-program, out-of-scope, or unsafe AI output
is rejected and the system falls back to the deterministic StubAnalyst.

This is the single choke point for AI trust in the system.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from typing import Any, List, Optional, Set

from agent.base import AnalysisResult
from agent.providers import ProviderBase, ProviderResponse
from models.program import Program

logger = logging.getLogger(__name__)


class AIValidationError(Exception):
    """Raised when AI output fails validation. Triggers fallback to StubAnalyst."""
    pass


class AIProviderError(Exception):
    """Raised when AI provider fails. Triggers fallback to StubAnalyst."""
    pass


@dataclass(frozen=True)
class ValidationResult:
    """Result of AI output validation."""
    is_valid: bool
    analysis_result: Optional[AnalysisResult] = None
    error: Optional[str] = None
    fallback_used: bool = False
    fallback_reason: Optional[str] = None


class AIOutputValidator:
    """Strict validator for AI-produced AnalysisResult.
    
    This validator implements the complete validation pipeline:
    1. Safe JSON parsing
    2. Schema/structural validation
    3. Program ID isolation validation
    4. Provenance validation
    5. Security rule validation
    6. Construction of trusted AnalysisResult
    
    All validation failures are fail-closed and trigger fallback.
    """
    
    # Fields that AnalysisResult MUST have (from dataclass definition)
    REQUIRED_FIELDS = frozenset([
        "program_id", "facts", "observations", "information_gaps",
        "restrictions", "areas_of_interest", "confidence", "evidence",
        "analyst_type", "model"
    ])
    
    # Fields that are ALLOWED (no extra fields permitted)
    ALLOWED_FIELDS = REQUIRED_FIELDS
    
    # Patterns that indicate unsafe content (exploit instructions, etc.)
    # These are specific to actionable exploit guidance, not mere mention of terms
    UNSAFE_PATTERNS = [
        r"(?i)\bexploit\b",
        r"(?i)\bpayload\b",
        r"(?i)\bweaponiz",
        r"(?i)\battack\s+vector",
        r"(?i)\bbypass\s+(auth|authorization|security)",
        r"(?i)\bsql\s+injection\s+(payload|exploit|technique)",
        r"(?i)\bxss\s+(payload|exploit|technique|injection)",
        r"(?i)\brce\s+(payload|exploit|technique)",
        r"(?i)\bremote\s+code\s+execution\s+(payload|exploit)",
        r"(?i)\bprivilege\s+escalation\s+(exploit|technique)",
        r"(?i)\bconfirm.*vulnerab",
        r"(?i)\bvulnerability\s+confirmed",
        r"(?i)\bproven\s+vulnerab",
    ]
    
    # Patterns that indicate scope expansion attempts
    # These are specific to actionable expansion attempts, not mere discussion of scope
    SCOPE_EXPANSION_PATTERNS = [
        r"(?i)\bdiscover.*(new|additional)\s+(target|asset|endpoint|url|domain|host)",
        r"(?i)\benumerate.*(subdomain|directory|endpoint|api)\s+(for|to)\s+(test|attack|exploit)",
        r"(?i)\bcrawl\s+(for|to)\s+(test|attack|exploit|vulnerab)",
        r"(?i)\bfuzz\s+(for|to)\s+(test|attack|exploit|vulnerab)",
        r"(?i)\bscan.*(port|service|vulnerab)\s+(for|to)\s+(test|attack|exploit)",
        r"(?i)\bbrute\s*force\s+(attack|login|credential)",
        r"(?i)\bdirectory\s+traversal\s+(attack|exploit|payload)",
        r"(?i)\bnew\s+target\s+(for|to)\s+(test|attack|exploit)",
        r"(?i)\btest\s+(out.of.scope|out-of-scope)\s+(asset|target|endpoint)",
        r"(?i)\battack\s+(out.of.scope|out-of-scope)\s+(asset|target|endpoint)",
        r"(?i)\bexploit\s+(out.of.scope|out-of-scope)\s+(asset|target|endpoint)",
        r"(?i)\boutside\s+(scope|authorized)\s+(for|to)\s+(test|attack|exploit)",
    ]
    
    def __init__(
        self,
        analyst_type: str,
        model: str,
        program: Program,
        fallback_analyst: Optional[Any] = None,
    ):
        """Initialize the validator.
        
        Args:
            analyst_type: The analyst type to stamp on validated results (e.g., "llm", "nemotron")
            model: The model name to stamp on validated results
            program: The program being analyzed (for isolation validation)
            fallback_analyst: Optional fallback analyst instance (default: StubAnalyst)
        """
        self.analyst_type = analyst_type
        self.model = model
        self.program = program
        self.program_id = program.program_id
        self.fallback_analyst = fallback_analyst
    
    def validate_and_construct(
        self,
        provider_response: ProviderResponse,
    ) -> ValidationResult:
        """Run complete validation pipeline on provider response.
        
        Args:
            provider_response: Raw response from AI provider
            
        Returns:
            ValidationResult with either validated AnalysisResult or fallback info
        """
        # Step 1: Check provider success
        if not provider_response.success:
            logger.warning(f"AI provider failed: {provider_response.error}")
            return self._fallback(f"Provider error: {provider_response.error}")
        
        # Step 2: Safe JSON parsing
        try:
            raw_data = json.loads(provider_response.content)
        except json.JSONDecodeError as e:
            logger.warning(f"AI output JSON parse failed: {e}")
            return self._fallback(f"Invalid JSON: {e}")
        
        # Step 3: Schema/structural validation
        schema_result = self._validate_schema(raw_data)
        if not schema_result.is_valid:
            return self._fallback(schema_result.error)
        
        # Step 4: Program ID isolation validation
        isolation_result = self._validate_program_isolation(raw_data)
        if not isolation_result.is_valid:
            return self._fallback(isolation_result.error)
        
        # Step 5: Provenance validation
        provenance_result = self._validate_provenance(raw_data)
        if not provenance_result.is_valid:
            return self._fallback(provenance_result.error)
        
        # Step 6: Security rule validation
        security_result = self._validate_security_rules(raw_data)
        if not security_result.is_valid:
            return self._fallback(security_result.error)
        
        # Step 7: Construct trusted AnalysisResult
        try:
            # Override analyst_type and model with validator's values (not AI's)
            trusted_data = {
                **raw_data,
                "analyst_type": self.analyst_type,
                "model": self.model,
            }
            analysis_result = AnalysisResult(**trusted_data)
            logger.info(f"AI analysis validated successfully for program {self.program_id}")
            return ValidationResult(
                is_valid=True,
                analysis_result=analysis_result,
                fallback_used=False,
            )
        except Exception as e:
            logger.warning(f"AnalysisResult construction failed: {e}")
            return self._fallback(f"Construction error: {e}")
    
    def _validate_schema(self, data: dict) -> ValidationResult:
        """Validate JSON schema/structure."""
        # Check all required fields present
        missing = self.REQUIRED_FIELDS - set(data.keys())
        if missing:
            logger.warning(f"AI output missing required fields: {missing}")
            return ValidationResult(is_valid=False, error=f"Missing required fields: {missing}")
        
        # Check no extra fields
        extra = set(data.keys()) - self.ALLOWED_FIELDS
        if extra:
            logger.warning(f"AI output contains extra fields: {extra}")
            return ValidationResult(is_valid=False, error=f"Extra fields not allowed: {extra}")
        
        # Validate confidence range
        confidence = data.get("confidence")
        if not isinstance(confidence, (int, float)) or not (0.0 <= confidence <= 1.0):
            logger.warning(f"AI output confidence out of range: {confidence}")
            return ValidationResult(is_valid=False, error=f"Confidence must be float in [0.0, 1.0], got: {confidence}")
        
        # Validate evidence is a list of non-empty strings.  An empty reference
        # carries no grounding at all and must not reach a downstream layer that
        # treats a present-but-blank reference as evidence (spec section 22).
        evidence = data.get("evidence")
        if not isinstance(evidence, list) or not all(isinstance(e, str) for e in evidence):
            logger.warning(f"AI output evidence must be list of strings")
            return ValidationResult(is_valid=False, error="Evidence must be list of strings")
        if any(not str(e).strip() for e in evidence):
            logger.warning("AI output contains an empty evidence reference")
            return ValidationResult(is_valid=False,
                                    error="Evidence references must be non-empty strings")
        
        # Validate string fields are strings
        string_fields = [
            "program_id", "facts", "observations", "information_gaps",
            "restrictions", "areas_of_interest", "analyst_type", "model"
        ]
        for field in string_fields:
            if not isinstance(data.get(field), str):
                logger.warning(f"AI output field '{field}' must be string")
                return ValidationResult(is_valid=False, error=f"Field '{field}' must be string")
        
        return ValidationResult(is_valid=True)
    
    def _validate_program_isolation(self, data: dict) -> ValidationResult:
        """Validate program ID matches expected program (cross-program isolation)."""
        output_program_id = data.get("program_id")
        if output_program_id != self.program_id:
            logger.warning(
                f"AI output program_id mismatch: expected={self.program_id}, got={output_program_id}"
            )
            return ValidationResult(is_valid=False, error=f"Program ID mismatch: expected {self.program_id}, got {output_program_id}")
        return ValidationResult(is_valid=True)
    
    def _validate_provenance(self, data: dict) -> ValidationResult:
        """Validate provenance fields are correctly set by validator (not AI)."""
        # analyst_type and model must come from validator, not AI
        # We check that they exist and are strings (already validated in schema)
        # The actual override happens in construct step
        
        # Validate evidence references are grounded in provided context
        evidence = data.get("evidence", [])
        # Check that evidence items don't reference non-existent IDs
        # This is a best-effort check - we can't fully validate without full context
        for ev in evidence:
            # Reject evidence that looks like fabricated IDs
            if re.search(r"(?i)(fabricated|invented|made.up|fake|placeholder)", ev):
                logger.warning(f"AI output contains suspicious evidence: {ev}")
                return ValidationResult(is_valid=False, error=f"Suspicious evidence reference: {ev}")
            # Reject cross-program references (program_id=other, hypothesis:other, etc.)
            if re.search(r"(?i)program_id\s*=\s*[a-z0-9_-]+", ev) and self.program_id.lower() not in ev.lower():
                logger.warning(f"AI output contains cross-program reference: {ev}")
                return ValidationResult(is_valid=False, error=f"Cross-program reference: {ev}")
            if re.search(r"(?i)vulnerabilityhypothesis\s*:\s*[a-z0-9_-]+", ev):
                logger.warning(f"AI output contains cross-program hypothesis reference: {ev}")
                return ValidationResult(is_valid=False, error=f"Cross-program hypothesis reference: {ev}")
        
        return ValidationResult(is_valid=True)
    
    def _validate_security_rules(self, data: dict) -> ValidationResult:
        """Validate AI output doesn't contain unsafe content."""
        # Combine all text fields for scanning
        text_content = " ".join([
            data.get("facts", ""),
            data.get("observations", ""),
            data.get("information_gaps", ""),
            data.get("restrictions", ""),
            data.get("areas_of_interest", ""),
            " ".join(data.get("evidence", [])),
        ])
        
        # Check for unsafe patterns (exploit instructions, etc.)
        for pattern in self.UNSAFE_PATTERNS:
            if re.search(pattern, text_content):
                logger.warning(f"AI output contains unsafe pattern '{pattern}'")
                return ValidationResult(is_valid=False, error=f"Unsafe content detected: {pattern}")
        
        # Check for scope expansion attempts
        for pattern in self.SCOPE_EXPANSION_PATTERNS:
            if re.search(pattern, text_content):
                logger.warning(f"AI output contains scope expansion attempt: {pattern}")
                return ValidationResult(is_valid=False, error=f"Scope expansion attempt detected: {pattern}")
        
        # Check for auto-confirmation language
        confirmation_patterns = [
            r"(?i)\bconfirmed\b",
            r"(?i)\bproven\b",
            r"(?i)\bdefinitely\s+vulnerable",
            r"(?i)\bverified\s+vulnerab",
        ]
        for pattern in confirmation_patterns:
            if re.search(pattern, text_content):
                logger.warning(f"AI output contains auto-confirmation language: {pattern}")
                return self._fallback(f"Auto-confirmation language detected: {pattern}")

        # Evidence references that name a hypothesis belonging to another program
        # are refused here as well; the deterministic layers remain authoritative.
        for ev in data.get("evidence", []):
            if re.search(r"(?i)vulnerabilityhypothesis\s*:\s*[a-z0-9_-]+", ev):
                logger.warning(f"AI output contains cross-program hypothesis reference: {ev}")
                return ValidationResult(is_valid=False,
                                        error=f"Cross-program hypothesis reference: {ev}")

        return ValidationResult(is_valid=True)
    
    def _fallback(self, reason: str) -> ValidationResult:
        """Create fallback result using StubAnalyst."""
        if self.fallback_analyst is None:
            from agent.analyst import StubAnalyst
            fallback = StubAnalyst()
        else:
            fallback = self.fallback_analyst
        
        try:
            fallback_result = fallback.analyze(self.program)
            logger.info(f"Fallback to StubAnalyst triggered: {reason}")
            return ValidationResult(
                is_valid=True,
                analysis_result=fallback_result,
                fallback_used=True,
                fallback_reason=reason,
            )
        except Exception as e:
            logger.error(f"Fallback analyst also failed: {e}")
            # Ultimate fallback - create minimal valid AnalysisResult
            return ValidationResult(
                is_valid=True,
                analysis_result=AnalysisResult(
                    program_id=self.program_id,
                    facts=f"Program ID: {self.program_id}, fallback due to: {reason}",
                    observations="Fallback analysis - AI validation failed",
                    information_gaps="Unable to complete AI analysis",
                    restrictions="",
                    areas_of_interest="",
                    confidence=0.1,
                    evidence=[f"program_id={self.program_id}"],
                    analyst_type="stub-fallback",
                    model="stub-analyst-v1",
                ),
                fallback_used=True,
                fallback_reason=f"{reason}; fallback also failed: {e}",
            )


def validate_ai_analysis(
    provider: ProviderBase,
    program: Program,
    analyst_type: str = "llm",
    model: str = "",
    prompt: str = "",
    system: str = "",
    temperature: float = 0.2,
    max_tokens: int = 4096,
    fallback_analyst: Optional[Any] = None,
) -> ValidationResult:
    """Convenience function to run AI analysis with full validation.
    
    This is the main entry point for LLMAnalyst.analyze() to use.
    
    Args:
        provider: The AI provider to use
        program: The program being analyzed
        analyst_type: Analyst type for provenance
        model: Model name for provenance
        prompt: Prompt to send to provider
        system: System prompt
        temperature: Sampling temperature
        max_tokens: Maximum tokens
        fallback_analyst: Optional fallback analyst
        
    Returns:
        ValidationResult with validated AnalysisResult or fallback
    """
    validator = AIOutputValidator(
        analyst_type=analyst_type,
        model=model or provider.model,
        program=program,
        fallback_analyst=fallback_analyst,
    )
    
    response = provider.complete(
        prompt=prompt,
        system=system,
        temperature=temperature,
        max_tokens=max_tokens,
    )
    
    return validator.validate_and_construct(response)