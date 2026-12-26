"""Evidence Body Extractor for BugBounty-Hunter Phase 15D.4.

This module provides the provenance-preserving transformation from
HttpGetEvidenceAdapter's EvidenceResult.evidence_collected (body preview)
to EvidenceReference objects with source_field="http_body" that
ParameterDiscoveryAdapter requires.

This closes Gap 2 identified in Phase 15C.8.2.2 audit:
- HttpGetEvidenceAdapter produces body content in EvidenceResult.evidence_collected (List[str])
- ParameterDiscoveryAdapter requires EvidenceReference(source_field="http_body", source_value=content)
- No code bridged this gap — this module provides the transformation.

Design Principles:
- Pure function: deterministic, no side effects, no network calls
- Preserves provenance: copies program_id, adds extraction metadata
- Fail-closed: returns empty list if no body evidence found
- Single responsibility: only extracts HTTP body evidence for parameter discovery
- No AI involvement: purely deterministic code (Design B compliant)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Tuple

from agent.controlled_evidence import EvidenceResult
from agent.research_planning import EvidenceReference, EvidenceType


# Body preview marker in evidence_collected from HttpGetEvidenceAdapter
BODY_PREVIEW_PREFIX = "Body preview ("


@dataclass(frozen=True)
class ExtractedBodyEvidence:
    """Result of body evidence extraction.
    
    Contains the extracted body content and the provenance-preserving
    EvidenceReference ready for ParameterDiscoveryAdapter consumption.
    """
    # The raw body content extracted from evidence_collected
    body_content: str
    
    # The EvidenceReference with source_field="http_body" for ParameterDiscoveryAdapter
    evidence_reference: EvidenceReference
    
    # Metadata about the extraction
    source_result_id: str
    source_operation_category: str
    extraction_method: str = "deterministic_body_preview_extraction"


class EvidenceBodyExtractor:
    """Extracts HTTP response body evidence from EvidenceResult for parameter discovery.
    
    This is the Gap 2 fix: transforms EvidenceResult.evidence_collected (which contains
    a "Body preview (N chars): ..." entry) into EvidenceReference objects with
    source_field="http_body" and evidence_type=SOURCE_FACT that
    ParameterDiscoveryAdapter._extract_source_evidence() consumes.
    
    Usage:
        extractor = EvidenceBodyExtractor()
        extracted = extractor.extract(evidence_result)
        if extracted:
            # Add extracted.evidence_reference to workflow evidence chain
            # Then replan_from_evidence → plan_research_tasks → PARAMETER_DISCOVERY task
    """
    
    def __init__(self):
        pass
    
    def extract(self, evidence_result: EvidenceResult) -> List[ExtractedBodyEvidence]:
        """Extract body evidence from an EvidenceResult.
        
        Args:
            evidence_result: EvidenceResult from HTTP_GET_EVIDENCE_CHECK execution
            
        Returns:
            List of ExtractedBodyEvidence (0 or 1 items). Empty if:
            - operation_category is not HTTP_GET_EVIDENCE_CHECK
            - No body preview found in evidence_collected
            - Body preview is empty
        """
        if not evidence_result:
            return []
        
        # Only process HTTP_GET_EVIDENCE_CHECK results
        from agent.controlled_execution import ControlledOperationCategory
        if evidence_result.operation_category != ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK:
            return []
        
        # Only process COMPLETED or FAILED results (not BLOCKED)
        from agent.controlled_evidence import EvidenceResultStatus
        if evidence_result.status not in (EvidenceResultStatus.COMPLETED, EvidenceResultStatus.FAILED):
            return []
        
        # Find body preview in evidence_collected
        body_content = self._extract_body_preview(evidence_result.evidence_collected)
        if not body_content:
            return []
        
        # Create EvidenceReference with source_field="http_body" for ParameterDiscoveryAdapter
        evidence_reference = EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT,
            source_field="http_body",
            source_value=body_content,
            program_id=evidence_result.program_id,
            analyst_type="evidence_body_extractor",
        )
        
        extracted = ExtractedBodyEvidence(
            body_content=body_content,
            evidence_reference=evidence_reference,
            source_result_id=evidence_result.result_id,
            source_operation_category=evidence_result.operation_category.value,
        )
        
        return [extracted]
    
    def _extract_body_preview(self, evidence_collected: List[str]) -> Optional[str]:
        """Extract body preview content from evidence_collected list.
        
        HttpGetEvidenceAdapter adds entries like:
        "Body preview (1234 chars): <html>...</html>"
        
        Args:
            evidence_collected: List of evidence strings from EvidenceResult
            
        Returns:
            The body content string, or None if not found/empty
        """
        for entry in evidence_collected:
            if entry.startswith(BODY_PREVIEW_PREFIX):
                # Format: "Body preview (N chars): <content>"
                # Find the colon after the prefix
                colon_idx = entry.find(':', len(BODY_PREVIEW_PREFIX))
                if colon_idx != -1:
                    # Extract content after ": "
                    content = entry[colon_idx + 2:]  # Skip ": "
                    if content:
                        return content
        return None
    
    @staticmethod
    def can_extract(evidence_result: EvidenceResult) -> bool:
        """Check if this EvidenceResult can yield body evidence for parameter discovery.
        
        Quick check without full extraction.
        """
        if not evidence_result:
            return False
        
        from agent.controlled_execution import ControlledOperationCategory
        if evidence_result.operation_category != ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK:
            return False
        
        from agent.controlled_evidence import EvidenceResultStatus
        if evidence_result.status not in (EvidenceResultStatus.COMPLETED, EvidenceResultStatus.FAILED):
            return False
        
        # Quick scan for body preview marker
        for entry in evidence_result.evidence_collected:
            if entry.startswith(BODY_PREVIEW_PREFIX):
                colon_idx = entry.find(':', len(BODY_PREVIEW_PREFIX))
                if colon_idx != -1:
                    content = entry[colon_idx + 2:]
                    if content:
                        return True
        
        return False


def extract_body_evidence_for_parameter_discovery(
    evidence_result: EvidenceResult
) -> List[EvidenceReference]:
    """Convenience function to extract body evidence references for parameter discovery.
    
    This is the primary integration point for the workflow orchestrator.
    
    Args:
        evidence_result: EvidenceResult from HTTP_GET_EVIDENCE_CHECK execution
        
    Returns:
        List of EvidenceReference with source_field="http_body" and evidence_type=SOURCE_FACT
        (empty list if no extractable body evidence)
    """
    extractor = EvidenceBodyExtractor()
    extracted_list = extractor.extract(evidence_result)
    return [extracted.evidence_reference for extracted in extracted_list]