"""HTTP HEAD evidence adapter for BugBounty-Hunter V4.1.

This adapter performs a controlled HTTP HEAD request on an explicitly
authorized URL and returns the status code and selected headers as evidence.
"""

from __future__ import annotations

import requests
from typing import List, Optional, Tuple

from agent.controlled_execution import (
    ControlledResearchRequest,
    ControlledOperationCategory,
)
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.external_adapter import ExternalEvidenceAdapter
from agent.research_planning import EvidenceType
from agent.parameter_artifact import ParameterDiscoveryResult
from scope_validator import ScopeValidator, AuthorizationResult
from urllib.parse import urlparse
# ProvenanceClassification imported locally to avoid circular import
# from ingestion.transport import ProvenanceClassification


class HttpHeadEvidenceAdapter(ExternalEvidenceAdapter):
    """Adapter that performs HTTP HEAD requests for evidence collection."""

    def __init__(self, timeout: float = 10.0, safe_headers: Optional[List[str]] = None,
                 scope_validator: Optional[ScopeValidator] = None):
        """
        Args:
            timeout: Request timeout in seconds.
            safe_headers: List of header names to include in evidence.
                If None, defaults to ['Server', 'Content-Type', 'Content-Length'].
            scope_validator: Optional ScopeValidator for runtime scope
                validation (defense-in-depth, Phase 24.1 F-4). If None,
                creates a new instance (must have scope loaded externally).
        """
        self.timeout = timeout
        self.safe_headers = safe_headers or ['Server', 'Content-Type', 'Content-Length']
        self.scope_validator = scope_validator or ScopeValidator()

    def supports_operation(self, operation_category: str) -> bool:
        return operation_category == ControlledOperationCategory.HTTP_HEAD_CHECK.value

    def collect_evidence(
        self, request: ControlledResearchRequest
    ) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        # V6.5 Phase 15E.3: Validate provenance before making any HTTP request
        # Local import to avoid circular import
        from ingestion.transport import ProvenanceClassification
        if request.operation_category == ControlledOperationCategory.HTTP_HEAD_CHECK:
            if request.provenance_token is None:
                return self._blocked_result(
                    request,
                    "Provenance token required for HTTP HEAD evidence collection",
                )
            if request.provenance_token.classification != ProvenanceClassification.EXECUTION_AUTHORIZED:
                return self._blocked_result(
                    request,
                    f"HTTP HEAD evidence collection requires EXECUTION_AUTHORIZED provenance, got {request.provenance_token.classification.value}",
                )

        # Extract URL from evidence references
        url = self._extract_url(request)
        if url is None:
            return self._blocked_result(
                request,
                "Missing URL evidence reference (expected EvidenceType.SOURCE_FACT with source_field='url')",
            )

        # Validate URL scheme
        if not url.lower().startswith(('http://', 'https://')):
            return self._blocked_result(
                request,
                f"URL must use http or https scheme: {url}",
            )

        # Phase 24.1 (F-4): adapter-level runtime scope validation
        # (defense-in-depth matching HttpGetEvidenceAdapter; fails closed
        # when no scope is loaded for the program)
        parsed_url = urlparse(url)
        hostname = parsed_url.hostname
        if hostname:
            scope_result = self.scope_validator.validate(
                request.program_id, hostname)
            if scope_result != AuthorizationResult.AUTHORIZED:
                return self._blocked_result(
                    request,
                    f"Runtime scope validation failed for program "
                    f"{request.program_id}: {hostname} "
                    f"(scope result: {scope_result.value})")

        # Perform HEAD request with safety settings
        try:
            response = requests.head(
                url,
                timeout=self.timeout,
                allow_redirects=False,
                # Do not send any credentials or cookies by default
            )
        except requests.exceptions.Timeout:
            return self._failed_result(
                request,
                f"HEAD request timed out after {self.timeout} seconds",
            )
        except requests.exceptions.RequestException as e:
            return self._failed_result(
                request,
                f"HEAD request failed: {str(e)}",
            )

        # Collect evidence: status code and safe headers
        evidence_collected = [
            f"HEAD {url} -> {response.status_code}",
        ]
        for header in self.safe_headers:
            value = response.headers.get(header)
            if value is not None:
                evidence_collected.append(f"{header}: {value}")

        # Build EvidenceResult with preserved provenance
        evidence_result = EvidenceResult(
            result_id=f"res-{request.request_id}-{request.operation_category.value}",
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.COMPLETED,
            status_rationale="HTTP HEAD check completed successfully",
            evidence_collected=evidence_collected,
            # Copy all provenance from request
            decision=request.decision.value,
            reviewer=request.reviewer,
            decision_rationale=request.decision_rationale,
            authorization_decision=request.authorization_decision.value,
            authorization_rationale=request.authorization_rationale,
            title=request.title,
            description=request.description,
            category=request.category,
            priority=request.priority,
            rationale=request.rationale,
            evidence_references=[ref.to_dict() for ref in request.evidence_references],
            authorized_scope_summary=request.authorized_scope_summary,
            applicable_restrictions=request.applicable_restrictions.copy(),
        )
        return evidence_result, None

    def _extract_url(self, request: ControlledResearchRequest) -> Optional[str]:
        """Extract URL from evidence references.
        Looks for EvidenceType.SOURCE_FACT with source_field='url'.
        Returns the first matching source_value, or None if not found.
        """
        for ref in request.evidence_references:
            if ref.evidence_type == EvidenceType.SOURCE_FACT and ref.source_field == "url":
                return ref.source_value
        return None

    def _blocked_result(self, request: ControlledResearchRequest, rationale: str) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        """Helper to create a blocked EvidenceResult with preserved provenance."""
        evidence_result = EvidenceResult(
            result_id=f"res-{request.request_id}-{request.operation_category.value}",
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.BLOCKED,
            status_rationale=rationale,
            # Copy all provenance from request (even for blocked results)
            decision=request.decision.value,
            reviewer=request.reviewer,
            decision_rationale=request.decision_rationale,
            authorization_decision=request.authorization_decision.value,
            authorization_rationale=request.authorization_rationale,
            title=request.title,
            description=request.description,
            category=request.category,
            priority=request.priority,
            rationale=request.rationale,
            evidence_references=[ref.to_dict() for ref in request.evidence_references],
            authorized_scope_summary=request.authorized_scope_summary,
            applicable_restrictions=request.applicable_restrictions.copy(),
        )
        return evidence_result, None

    def _failed_result(self, request: ControlledResearchRequest, rationale: str) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        """Helper to create a failed EvidenceResult with preserved provenance."""
        evidence_result = EvidenceResult(
            result_id=f"res-{request.request_id}-{request.operation_category.value}",
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.FAILED,
            status_rationale=rationale,
            # Copy all provenance from request (even for failed results)
            decision=request.decision.value,
            reviewer=request.reviewer,
            decision_rationale=request.decision_rationale,
            authorization_decision=request.authorization_decision.value,
            authorization_rationale=request.authorization_rationale,
            title=request.title,
            description=request.description,
            category=request.category,
            priority=request.priority,
            rationale=request.rationale,
            evidence_references=[ref.to_dict() for ref in request.evidence_references],
            authorized_scope_summary=request.authorized_scope_summary,
            applicable_restrictions=request.applicable_restrictions.copy(),
        )
        return evidence_result, None