"""External evidence adapter contract for BugBounty-Hunter V4.0.

This layer defines the interface for external evidence adapters that perform
controlled external operations (e.g., HTTP requests) while preserving the
security guarantees of the controlled evidence layer.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Optional, Tuple, TYPE_CHECKING

from agent.controlled_execution import ControlledResearchRequest

if TYPE_CHECKING:
    from agent.controlled_evidence import EvidenceResult
    from agent.parameter_artifact import ParameterDiscoveryResult


class ExternalEvidenceAdapter(ABC):
    """Abstract base class for external evidence adapters.

    Adapters are responsible for performing a specific external operation
    (e.g., HTTP HEAD request) on a target that is already authorized and
    specified in the ControlledResearchRequest.

    Adapters must:
    - Perform no automatic target discovery.
    - Respect scope and restrictions from the request.
    - Fail closed on ambiguity or missing authorization.
    - Preserve provenance by returning a complete EvidenceResult.
    - Be deterministic given the same request (ignoring transient network state).
    - Enforce strict timeout and size/rate limits.
    """

    @abstractmethod
    def supports_operation(self, operation_category: str) -> bool:
        """Return True if this adapter supports the given operation category."""
        ...

    @abstractmethod
    def collect_evidence(
        self, request: ControlledResearchRequest
    ) -> Tuple["EvidenceResult", Optional["ParameterDiscoveryResult"]]:
        """Collect evidence from an external operation.

        Args:
            request: A validated ControlledResearchRequest that has passed
                the ControlledExecutionGate and contains explicit authorization
                for the operation.

        Returns:
            Tuple of (EvidenceResult, Optional[ParameterDiscoveryResult]) containing 
            the outcome and preserved provenance. The adapter is responsible for setting 
            all EvidenceResult fields, including copying provenance from the request.
            ParameterDiscoveryResult is only populated for PARAMETER_DISCOVERY operations.
        """
        ...