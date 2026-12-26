"""Evidence intelligence layer for BugBounty-Hunter V6.5 Phase 4.

Transforms EvidenceResult into structured insights suitable for reporting.
V6.5 Phase 4: Adds structured reflection metadata for AI reasoning.
V6.5 Phase 8: Delegates profile-specific parsing to VulnerabilityProfileRegistry.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from agent.vulnerability_profile import VulnerabilityProfileRegistry

if TYPE_CHECKING:
    # ``EvidenceResult`` appears only in annotations, which are lazy under
    # ``from __future__ import annotations``.  Importing the controlled-evidence
    # execution substrate at module level would tie this analytical layer to
    # it, which is exactly the dependency an offline analytical entry point
    # must not carry a path to.
    from agent.controlled_evidence import EvidenceResult  # noqa: F401


@dataclass(frozen=True)
class EvidenceInsight:
    """Structured insight derived from an EvidenceResult.

    All fields are intended to be serializable (e.g., to JSON).
    
    V6.5 Phase 4: Extended with structured reflection metadata for AI reasoning.
    When structured evidence exists (e.g., XSS reflection), it takes precedence
    over generic keyword matching in downstream intelligence.
    
    V6.5 Phase 9A: Profile-neutral foundation. Profile-specific structured data
    goes into extracted_metadata. XSS-specific fields retained for backward compatibility.
    """
    program_id: str
    facts: str
    observations: str
    information_gaps: str
    restrictions: str
    evidence: List[str] = field(default_factory=list)
    confidence: float = 0.0  # 0.0 to 1.0
    
    # V6.5 Phase 4: Structured reflection metadata (optional for backward compatibility)
    evidence_result_id: Optional[str] = None
    test_case_id: Optional[str] = None
    hypothesis_id: Optional[str] = None
    parameter_id: Optional[str] = None
    parameter_name: Optional[str] = None
    parameter_location: Optional[str] = None
    source_url: Optional[str] = None
    operation_category: Optional[str] = None
    test_profile: Optional[str] = None
    observation_type: Optional[str] = None  # e.g., "xss_reflection", "sqli_error_based"
    reflection_status: Optional[str] = None  # "reflected" or "not_reflected"
    reflection_context: Optional[str] = None  # html_text, html_attribute, script_context, unknown, no_reflection
    reflection_encoding: Optional[str] = None  # none, html_entity, url, javascript, unknown
    marker: Optional[str] = None
    observation_confidence: Optional[float] = None
    assessment_status: Optional[str] = None  # from VulnerabilityAssessmentStatus
    supporting_evidence: List[str] = field(default_factory=list)
    contradicting_evidence: List[str] = field(default_factory=list)
    remaining_uncertainty: Optional[str] = None
    provenance: Optional[str] = None
    
    # V6.5 Phase 9A: Profile-neutral structured metadata container.
    # Profiles should populate this with their specific structured data.
    # XSS profile populates: reflection_status, reflection_context, reflection_encoding (for backward compat)
    # SQLi profile would populate: error_type, technique, timing_ms, payload, dbms, etc.
    extracted_metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence must be between 0.0 and 1.0 inclusive")
        if self.observation_confidence is not None and not 0.0 <= self.observation_confidence <= 1.0:
            raise ValueError("observation_confidence must be between 0.0 and 1.0 inclusive")

    @property
    def insight_id(self) -> str:
        """Deterministic stable ID derived from insight content.

        Used for deduplication tracking in re-planning feedback loop (V5.10).
        Same content always produces same ID.
        """
        content = json.dumps(self.to_dict(), sort_keys=True)
        return hashlib.md5(content.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict:
        """Return a dictionary representation of the insight."""
        base = {
            "program_id": self.program_id,
            "facts": self.facts,
            "observations": self.observations,
            "information_gaps": self.information_gaps,
            "restrictions": self.restrictions,
            "evidence": self.evidence.copy(),
            "confidence": self.confidence,
        }
        # Add structured fields only if they have values (backward compatibility)
        structured = {
            "evidence_result_id": self.evidence_result_id,
            "test_case_id": self.test_case_id,
            "hypothesis_id": self.hypothesis_id,
            "parameter_id": self.parameter_id,
            "parameter_name": self.parameter_name,
            "parameter_location": self.parameter_location,
            "source_url": self.source_url,
            "operation_category": self.operation_category,
            "test_profile": self.test_profile,
            "observation_type": self.observation_type,
            "reflection_status": self.reflection_status,
            "reflection_context": self.reflection_context,
            "reflection_encoding": self.reflection_encoding,
            "marker": self.marker,
            "observation_confidence": self.observation_confidence,
            "assessment_status": self.assessment_status,
            "supporting_evidence": self.supporting_evidence.copy(),
            "contradicting_evidence": self.contradicting_evidence.copy(),
            "remaining_uncertainty": self.remaining_uncertainty,
            "provenance": self.provenance,
            "extracted_metadata": self.extracted_metadata.copy() if self.extracted_metadata else None,
        }
        # Filter out None values for cleaner serialization
        base.update({k: v for k, v in structured.items() if v is not None})
        return base

    def to_json(self) -> str:
        import json
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> "EvidenceInsight":
        required = ["program_id", "facts", "observations", "information_gaps", "restrictions"]
        for field in required:
            if field not in data:
                raise ValueError(f"EvidenceInsight missing required field: {field}")
        
        # Extract structured fields with defaults
        structured_fields = [
            "evidence_result_id", "test_case_id", "hypothesis_id", "parameter_id",
            "parameter_name", "parameter_location", "source_url", "operation_category",
            "test_profile", "observation_type", "reflection_status", "reflection_context",
            "reflection_encoding", "marker", "observation_confidence", "assessment_status",
            "supporting_evidence", "contradicting_evidence", "remaining_uncertainty", "provenance",
            "extracted_metadata"
        ]
        
        kwargs = {
            "program_id": data["program_id"],
            "facts": data["facts"],
            "observations": data["observations"],
            "information_gaps": data["information_gaps"],
            "restrictions": data["restrictions"],
            "evidence": list(data.get("evidence", [])),
            "confidence": float(data.get("confidence", 0.0)),
        }
        for field in structured_fields:
            if field in data and data[field] is not None:
                if field in ["supporting_evidence", "contradicting_evidence"]:
                    kwargs[field] = list(data[field])
                elif field == "observation_confidence":
                    kwargs[field] = float(data[field])
                elif field == "extracted_metadata":
                    kwargs[field] = dict(data[field])
                else:
                    kwargs[field] = data[field]
        
        return cls(**kwargs)


def _parse_reflection_evidence(evidence: str) -> Optional[dict]:
    """Parse structured reflection evidence from evidence string.
    
    Expected format (V6.5 Phase 4): "ReflectionObservation: reflected=<true|false> context=<type> encoding=<type> marker=<marker> offset=<num> confidence=<num> evidence='...'"
    Legacy format (V6.5 Phase 4 backward compat): "XSS Reflection: reflected=<true|false> context=<type> encoding=<type> marker=<marker> offset=<num> confidence=<num> evidence='...'"
    Returns dict with parsed fields or None if not a reflection observation.
    """
    # Look for ReflectionObservation pattern (used by test fixtures and actual evidence)
    # Also support legacy "XSS Reflection:" pattern for backward compatibility
    if "ReflectionObservation:" not in evidence and "XSS Reflection:" not in evidence:
        return None
    
    # Parse key=value pairs
    import re
    pattern = r'(\w+)=([^\s]+)'
    matches = re.findall(pattern, evidence)
    
    if not matches:
        return None
    
    data = {k: v for k, v in matches}
    
    # Convert reflected to boolean
    if "reflected" in data:
        data["reflected"] = data["reflected"].lower() == "true"
    
    # Convert confidence to float
    if "confidence" in data:
        try:
            data["confidence"] = float(data["confidence"])
        except ValueError:
            pass
    
    return data


def _extract_profile_from_evidence(evidence: str) -> Optional[str]:
    """Extract profile_id from evidence string (legacy - deprecated).
    
    Looks for known profile markers in the evidence string.
    Returns profile_id or None if no profile can be determined.
    
    DEPRECATED: Use test_profile field from evidence references instead.
    Kept for backward compatibility during Phase 9A transition.
    """
    if "ReflectionObservation:" in evidence or "XSS Reflection:" in evidence:
        # This is XSS reflection evidence format
        return "xss_reflection"
    if "SQLErrorObservation:" in evidence:
        # This is SQLi error-based evidence format
        return "sqli_error_based"
    if "EXPOSURE: exposure_detected=" in evidence:
        # Phase 26.1: Excessive data exposure observation format
        return "excessive_data_exposure_analysis"
    if "JWT: jwt_found=" in evidence:
        # Phase 26.2: JWT structural analysis observation format
        return "jwt_session_analysis"
    return None


def create_evidence_insight(result: EvidenceResult) -> EvidenceInsight:
    """Create an evidence insight from a controlled evidence result.

    Args:
        result: The EvidenceResult to transform

    Returns:
        EvidenceInsight containing structured insights derived from the result
    """
    # Imported here rather than at module level: this analytical layer must not
    # carry a static import path to the controlled-evidence execution substrate.
    from agent.controlled_evidence import EvidenceResultStatus

    # Use operation category value directly (preserve underscores)
    operation = result.operation_category.value

    # Base fields that are always present
    program_id = result.program_id
    restrictions = ", ".join(result.applicable_restrictions) if result.applicable_restrictions else ""
    evidence = list(result.evidence_collected)  # copy

    # V6.5 Phase 8: Extract structured metadata via VulnerabilityProfileRegistry
    # V6.5 Phase 9A: Use extracted_metadata for profile-neutral structured data
    reflection_data = None
    test_case_id = None
    hypothesis_id = None
    parameter_id = None
    parameter_name = None
    parameter_location = None
    source_url = None
    test_profile = None
    assessment_status = None
    supporting_evidence = []
    contradicting_evidence = []
    remaining_uncertainty = None
    extracted_metadata: Dict[str, Any] = {}
    
    for ev in evidence:
        # Try to extract test_profile from evidence string to delegate to profile
        # Evidence format: "ReflectionObservation: reflected=true context=html_attribute encoding=none ..."
        # or "XSS Reflection: reflected=true context=html_attribute encoding=none ..."
        profile_id = _extract_profile_from_evidence(ev)
        if profile_id:
            profile = VulnerabilityProfileRegistry.get(profile_id)
            if profile:
                # Delegate parsing to the profile
                parsed = profile.parse_observation(ev)
                if parsed:
                    reflection_data = parsed
                    test_profile = profile_id
                    # Store ALL profile-specific parsed data in extracted_metadata
                    extracted_metadata = parsed.copy()
                    break
        # Fallback: try legacy XSS parsing for backward compatibility
        # (Phase 9A: this fallback will be removed once all profiles are registered)
        parsed = _parse_reflection_evidence(ev)
        if parsed:
            reflection_data = parsed
            # If we have reflection data but no profile, try to infer XSS
            if not test_profile and VulnerabilityProfileRegistry.is_registered("xss_reflection"):
                test_profile = "xss_reflection"
            # Store parsed data in extracted_metadata for consistency
            extracted_metadata = parsed.copy()
            break
    
    # Extract provenance from test_parameters if available
    # The test_case_id and hypothesis_id come from the controlled_request
    # We can also try to extract from evidence_references in the result
    for ref in result.evidence_references:
        if ref.get("source_field") == "test_case":
            test_case_id = ref.get("source_value")
        elif ref.get("source_field") == "vulnerability_hypothesis":
            hypothesis_id = ref.get("source_value")
        elif ref.get("source_field") == "parameter":
            parameter_id = ref.get("source_value")
            parameter_name = ref.get("parameter_name")
        elif ref.get("source_field") == "parameter_discovery_result":
            # Could extract parameter info from here
            pass
    
    # If test_case_id not found in evidence_references, try to extract from controlled_request_id
    # controlled_request_id format: req-{test_case_id}-{operation_category}
    if not test_case_id and result.controlled_request_id:
        # Find the last occurrence of '-' before the operation category
        # req-tc-xss-001-http_get_evidence_check -> test_case_id = tc-xss-001
        prefix = "req-"
        if result.controlled_request_id.startswith(prefix):
            remainder = result.controlled_request_id[len(prefix):]
            # Find last dash
            last_dash = remainder.rfind('-')
            if last_dash > 0:
                test_case_id = remainder[:last_dash]
    
    # If hypothesis_id not found, try to extract from evidence_references or workflow context
    if not hypothesis_id:
        # Look in evidence_references for hypothesis reference
        for ref in result.evidence_references:
            if ref.get("source_field") == "vulnerability_hypothesis":
                hypothesis_id = ref.get("source_value")
                break
        # Could also try to find from test_parameters if it contains hypothesis_id
        if not hypothesis_id and result.evidence_references:
            # The controlled request's test_parameters might have it
            pass
        # Extract from test_parameters in result
        if not hypothesis_id and hasattr(result, 'test_parameters') and result.test_parameters:
            hypothesis_id = result.test_parameters.get("hypothesis_id")
    
    # Determine insight content based on status
    if result.status == EvidenceResultStatus.COMPLETED:
        if evidence:
            facts = "; ".join(evidence)
            observations = f"Operation {operation} completed successfully"
            information_gaps = "No further information gaps identified"
            confidence = 0.95
        else:
            facts = ""
            observations = f"Operation {operation} completed successfully"
            information_gaps = "No further information gaps identified"
            confidence = 0.95

    elif result.status == EvidenceResultStatus.NO_EVIDENCE:
        facts = "No evidence collected"
        observations = f"Operation {operation} completed but no evidence was found"
        information_gaps = "The operation did not produce evidence"
        confidence = 0.8

    elif result.status == EvidenceResultStatus.BLOCKED:
        facts = "No evidence collected due to block"
        observations = f"Operation {operation} was blocked"
        information_gaps = "The operation was blocked due to missing requirements"
        confidence = 0.9

    elif result.status == EvidenceResultStatus.FAILED:
        facts = "No evidence collected due to failure"
        observations = f"Operation {operation} failed"
        information_gaps = "The operation failed due to an unexpected error"
        confidence = 0.75

    else:
        # Fallback for any future statuses
        facts = "No evidence collected"
        observations = f"Operation {operation} completed with status: {result.status}"
        information_gaps = "The operation status is not recognized for insight generation"
        confidence = 0.5

    # Build structured fields if reflection data was found
    structured_kwargs = {}
    if reflection_data:
        structured_kwargs = {
            "observation_type": test_profile,
            "test_profile": test_profile,
            "reflection_status": "reflected" if reflection_data.get("reflected", False) else "not_reflected",
            "reflection_context": reflection_data.get("context"),
            "reflection_encoding": reflection_data.get("encoding"),
            "marker": reflection_data.get("marker"),
            "observation_confidence": reflection_data.get("confidence"),
            "extracted_metadata": extracted_metadata,
        }
    else:
        # Even without reflection data, include extracted_metadata if present
        if extracted_metadata:
            structured_kwargs["extracted_metadata"] = extracted_metadata
    
    # Add provenance info
    if test_case_id:
        structured_kwargs["test_case_id"] = test_case_id
    if hypothesis_id:
        structured_kwargs["hypothesis_id"] = hypothesis_id
    if parameter_id:
        structured_kwargs["parameter_id"] = parameter_id
    if parameter_name:
        structured_kwargs["parameter_name"] = parameter_name
    if parameter_location:
        structured_kwargs["parameter_location"] = parameter_location
    if source_url:
        structured_kwargs["source_url"] = source_url
    if operation:
        structured_kwargs["operation_category"] = operation
    if assessment_status:
        structured_kwargs["assessment_status"] = assessment_status
    if supporting_evidence:
        structured_kwargs["supporting_evidence"] = supporting_evidence
    if contradicting_evidence:
        structured_kwargs["contradicting_evidence"] = contradicting_evidence
    if remaining_uncertainty:
        structured_kwargs["remaining_uncertainty"] = remaining_uncertainty
    
    structured_kwargs["provenance"] = f"EvidenceResult:{result.result_id}"

    return EvidenceInsight(
        program_id=program_id,
        facts=facts,
        observations=observations,
        information_gaps=information_gaps,
        restrictions=restrictions,
        evidence=evidence,
        confidence=confidence,
        evidence_result_id=result.result_id,
        **structured_kwargs
    )