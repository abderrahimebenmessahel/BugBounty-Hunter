"""Confirmation Trust Policy for BugBounty-Hunter Phase 17.

Immutable, injectable policy describing WHICH vulnerability categories are
confirmable with current bounded operations and WHICH operation categories are
trusted to drive CONFIRMED for each of them.

SCOPE BOUNDARY (Phase 17.0 audit, preserved):

- This policy is trust CONFIGURATION ONLY, for deterministic
  vulnerability-assessment confirmation eligibility.
- It is NOT a second execution trust root. Execution provenance remains
  separately rooted in ingestion.transport.TrustedTransportRegistry /
  ProvenanceTokenFactory / ProvenanceToken and the execution gates
  (ControlledExecutionGate, AuthorizationGate, ScopeValidator). The two trust
  domains are NOT merged.
- Evidence selection (Phase 15F `_evidence_supports_hypothesis`) remains in
  VulnerabilityAssessmentEngine and is NOT part of this policy.
- Evidence / supporting-test-case correlation (test_case_id -> EvidenceResult
  -> operation_category) remains deterministic in
  VulnerabilityAssessmentEngine. The policy only answers lookup questions;
  the engine decides whether the correlated evidence satisfies the policy.
- Status precedence (REJECTED / INCONCLUSIVE / NEEDS_MORE_EVIDENCE / POTENTIAL)
  remains in VulnerabilityAssessmentEngine._determine_assessment_status().

Fail-closed by construction:
- Lookups for unknown/unregistered categories return empty results (never
  default trust).
- The default policy is built from the exact production constants that governed
  Phase 16.1/16.2 behavior; instances are immutable (frozen dataclass).
- Tests isolate behavior by constructing their OWN policy instances and
  injecting them; there is no runtime registration/unregistration API and no
  global mutable registry.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Mapping, Optional

from agent.controlled_execution import ControlledOperationCategory
from agent.vulnerability_hypothesis import VulnerabilityCategory

# =============================================================================
# Current production trust configuration (Phase 16 semantics, unchanged)
# =============================================================================

# Categories that can be CONFIRMED with current bounded operations.
CONFIRMABLE_CATEGORIES: FrozenSet[VulnerabilityCategory] = frozenset({
    VulnerabilityCategory.MISSING_SECURITY_HEADER,
    VulnerabilityCategory.INFORMATION_DISCLOSURE,
})

# Operation categories trusted to drive CONFIRMED for confirmable categories.
# Mirrors the module docstring of vulnerability_assessment and the trusted-source
# logic in _evidence_supports_hypothesis: only HTTP_HEAD_CHECK and
# HTTP_GET_EVIDENCE_CHECK actually verify network-observable vulnerability
# conditions. Local-only operations (LOCAL_VALIDATION, PROVENANCE_CHECK,
# SCOPE_VERIFICATION, RESTRICTION_COMPLIANCE) cannot confirm network
# vulnerabilities, and PARAMETER_DISCOVERY evidence only demonstrates
# parameter existence.
TRUSTED_CONFIRMATION_OPERATION_CATEGORIES: FrozenSet[ControlledOperationCategory] = frozenset({
    ControlledOperationCategory.HTTP_HEAD_CHECK,
    ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
})

_TRUSTED_CONFIRMATION_CATEGORY_VALUES: FrozenSet[str] = frozenset(
    category.value for category in TRUSTED_CONFIRMATION_OPERATION_CATEGORIES
)


# =============================================================================
# Immutable confirmation trust policy
# =============================================================================

@dataclass(frozen=True)
class ConfirmationTrustPolicy:
    """Immutable confirmation-eligibility trust policy (fail-closed lookups).

    Attributes:
        confirmable_categories: vulnerability categories that MAY reach
            CONFIRMED with current bounded operations.
        trusted_operations_by_category: mapping of vulnerability category VALUE
            (str) to the frozenset of trusted confirmation operation category
            VALUES (str). A category absent from this mapping has NO trusted
            confirmation operations (fail-closed).

    Construction rules:
        - Instances are frozen; there is no registration/unregistration API.
        - The default instance (DEFAULT_CONFIRMATION_TRUST_POLICY) reproduces
          the exact Phase 16 production configuration.
        - Tests build their OWN instances and inject them; this never mutates
          the default policy or any production registry.
    """

    confirmable_categories: FrozenSet[str] = field(default_factory=lambda: frozenset(
        category.value for category in CONFIRMABLE_CATEGORIES
    ))
    trusted_operations_by_category: Mapping[str, FrozenSet[str]] = field(
        default_factory=lambda: _default_trusted_operations_mapping())

    def __post_init__(self) -> None:
        # Normalize/validate at construction time so instances are always safe:
        # keys and values must be strings; mapping contents frozen (fail-closed
        # against accidental mutable injection).
        normalized: Dict[str, FrozenSet[str]] = {}
        for category, operations in self.trusted_operations_by_category.items():
            if not isinstance(category, str):
                raise TypeError(
                    f"trusted_operations_by_category keys must be str, got {type(category)!r}")
            ops = frozenset(operations)
            if not all(isinstance(op, str) for op in ops):
                raise TypeError(
                    f"trusted operations for {category!r} must all be str")
            normalized[category] = ops
        object.__setattr__(
            self, "trusted_operations_by_category",
            _MappingProxy(normalized))

    # -- lookups (all fail-closed) -------------------------------------------

    def is_confirmable(self, category_value: str) -> bool:
        """Whether this vulnerability category MAY reach CONFIRMED at all.

        Unknown/unregistered categories return False (never default trust).
        """
        return category_value in self.confirmable_categories

    def trusted_confirmation_operations(self, category_value: str) -> FrozenSet[str]:
        """Trusted confirmation operation-category values for this category.

        Unknown/unregistered categories return an EMPTY frozenset (fail-closed:
        no operation is trusted for a category with no declared policy).
        """
        return self.trusted_operations_by_category.get(category_value, frozenset())

    def is_trusted_confirmation_operation(self, category_value: str, operation_value: Optional[str]) -> bool:
        """Whether an operation category value is trusted for this category.

        A None/empty/unknown operation value is NEVER trusted (fail-closed).
        """
        if not operation_value:
            return False
        return operation_value in self.trusted_confirmation_operations(category_value)


class _MappingProxy(Mapping):
    """Minimal read-only mapping view (prevents external mutation of policy)."""

    __slots__ = ("_data",)

    def __init__(self, data: Dict[str, FrozenSet[str]]):
        object.__setattr__(self, "_data", dict(data))

    def __getitem__(self, key):
        return self._data[key]

    def __iter__(self):
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def get(self, key, default=None):
        return self._data.get(key, default)

    def __contains__(self, key) -> bool:
        return key in self._data

    def keys(self):
        return self._data.keys()

    def values(self):
        return self._data.values()

    def items(self):
        return self._data.items()

    def __repr__(self) -> str:
        return f"MappingProxy({self._data!r})"


def _default_trusted_operations_mapping() -> Mapping[str, FrozenSet[str]]:
    """Default mapping reproducing the exact Phase 16 production configuration.

    Every confirmable category trusts the same two network-verifiable
    operations; no other category has any entry (fail-closed by absence).
    """
    shared = _TRUSTED_CONFIRMATION_CATEGORY_VALUES
    return {category.value: shared for category in CONFIRMABLE_CATEGORIES}


# Single immutable default instance. Production code paths use this; tests that
# need isolation construct their own instances instead of mutating this one.
DEFAULT_CONFIRMATION_TRUST_POLICY = ConfirmationTrustPolicy()
