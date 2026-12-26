"""Phase 20 (B5): Per-Program Human Exposure-Marker Declaration Surface.

Phase 19 established the marker MODEL (exact-match grammar, variant-only
validation, trusted-operation provenance, exact test-case binding) and the
Phase 19.4 boundary evaluation. What remained was the OPERATOR-FACING
declaration flow for a future authorized program: a single fail-closed
surface that binds the human-declared marker to

    program × differential pair × variant test case × declarer

BEFORE any assessment runs, so a marker can never be applied to another
program, another pair, another resource, or another test case.

This module adds NO validation logic of its own beyond structural binding:
the marker text rules are exactly the Phase 19.1 rules (reused verbatim),
and the downstream evaluation is exactly Phase 19.1/19.2/19.4. A declaration
here authorizes nothing and confirms nothing — it is a typed, auditable
record the human operator hands to the assessment path.

No AI, no network, no credentials, no canonical memory.
"""

from __future__ import annotations

from dataclasses import dataclass

from agent.auth_differential import AccessBasis, AuthorizationOutcome
from agent.differential_assessment import (
    ExposureMarkerError,
    _validate_marker_text,
)
from agent.differential_orchestration import OfflineDifferentialPair

__all__ = [
    "ExposureMarkerDeclarationError",
    "ProgramExposureMarkerDeclaration",
    "declare_program_exposure_marker",
    "assert_declaration_matches_pair",
    "assessor_kwargs",
]

_PAIR_ID_SHAPE = set("0123456789abcdef")


class ExposureMarkerDeclarationError(ValueError):
    """Fail-closed marker-declaration violation (never echoes the marker)."""


@dataclass(frozen=True)
class ProgramExposureMarkerDeclaration:
    """Human-declared marker, bound to program × pair × variant TC × declarer."""

    program_id: str
    differential_pair_id: str
    expected_variant_test_case_id: str
    marker: str
    declared_by: str

    def to_safe_dict(self) -> dict:
        # The marker itself is NOT secret material (declaration grammar forbids
        # credential/URL shapes), but it is resource-content evidence — it is
        # included here deliberately so the declaration is auditable.
        return {
            "program_id": self.program_id,
            "differential_pair_id": self.differential_pair_id,
            "expected_variant_test_case_id": self.expected_variant_test_case_id,
            "marker": self.marker,
            "declared_by": self.declared_by,
        }


def declare_program_exposure_marker(
    *,
    program_id: str,
    differential_pair_id: str,
    expected_variant_test_case_id: str,
    marker: str,
    declared_by: str,
) -> ProgramExposureMarkerDeclaration:
    """Declare the marker for ONE program, ONE pair, ONE expected variant TC.

    Fail-closed on: empty/blank identifiers, non-32-hex pair ids, marker
    grammar violations (Phase 19.1 rules), and a missing declarer (markers
    are HUMAN-declared — anonymous declarations do not exist).
    """
    for name, value in (
        ("program_id", program_id),
        ("expected_variant_test_case_id", expected_variant_test_case_id),
        ("declared_by", declared_by),
    ):
        if not isinstance(value, str) or not value.strip():
            raise ExposureMarkerDeclarationError(
                f"{name} must be a non-empty string")
    if not isinstance(differential_pair_id, str) or \
            len(differential_pair_id) != 32 or \
            any(c not in _PAIR_ID_SHAPE for c in differential_pair_id):
        raise ExposureMarkerDeclarationError(
            "differential_pair_id must be the pair's 32-char hex id")
    try:
        _validate_marker_text(marker)
    except ExposureMarkerError as exc:
        raise ExposureMarkerDeclarationError(f"marker rejected: {exc}")
    return ProgramExposureMarkerDeclaration(
        program_id=program_id,
        differential_pair_id=differential_pair_id,
        expected_variant_test_case_id=expected_variant_test_case_id,
        marker=marker,
        declared_by=declared_by.strip(),
    )


def assert_declaration_matches_pair(
    declaration: ProgramExposureMarkerDeclaration,
    pair: OfflineDifferentialPair,
) -> None:
    """Bind the declaration against the pair it may be applied to.

    Refuses: program mismatch, pair-id mismatch, parent-test-case mismatch
    (the declaration's expected variant TC must equal the pair's parent test
    case — the single shared test case of the pair), or a pair that is not
    REGISTERED/COMPLETE.
    """
    if declaration.program_id != pair.spec.dimensions.program_id:
        raise ExposureMarkerDeclarationError(
            "marker declared for a DIFFERENT program (cross-program marker "
            "use rejected)")
    if declaration.differential_pair_id != pair.differential_pair_id:
        raise ExposureMarkerDeclarationError(
            "marker declared for a DIFFERENT pair (cross-pair marker use "
            "rejected; the pair id deterministically encodes program, "
            "resource and dimensions)")
    if declaration.expected_variant_test_case_id != pair.spec.parent_test_case_id:
        raise ExposureMarkerDeclarationError(
            "marker's expected variant test case does not match the pair's "
            "parent test case (cross-test marker use rejected)")
    from agent.differential_orchestration import DifferentialPairStatus
    if pair.status not in (DifferentialPairStatus.REGISTERED,
                           DifferentialPairStatus.COMPLETE):
        raise ExposureMarkerDeclarationError(
            f"pair status is {pair.status.value}; markers may only be bound "
            "to REGISTERED or COMPLETE pairs")


def assessor_kwargs(
    declaration: ProgramExposureMarkerDeclaration,
) -> dict:
    """Keyword arguments for WorkflowDifferentialAssessor.process_pair derived
    from the declaration (the ONLY fields the declaration may influence:
    the marker and the declared variant test-case id). It can never inject
    outcomes, bases, or evidence."""
    return {
        "exposure_marker": declaration.marker,
        "declared_variant_test_case_id": declaration.expected_variant_test_case_id,
    }


# The declaration cannot carry authorization state: these keys are the
# assessor's declared-frame inputs and are deliberately NOT part of the
# declaration surface.
_FORBIDDEN_DECLARATION_KEYS = frozenset({
    "declared_basis", "declared_expected_outcome",
})
