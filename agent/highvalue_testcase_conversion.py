"""Phase 33: fail-closed HighValue-to-test-case conversion assessment.

This module is intentionally an *offline derivation assessment*, not an
execution bridge.  It never constructs a ``SecurityTestCase`` when the
existing model cannot truthfully encode the required semantics.  In
particular, it does not turn Phase 30 ``SIMULATED_OFFLINE`` observations into
authorization, approval, execution provenance, or ``LIVE_REAL`` evidence.

Keeping the refusal explicit is important: a caller cannot mistake a
HighValue candidate for an executable test merely because it was selected by
an operator.  A future conversion may only be added after an existing trusted
artifact and compatible existing ``SecurityTestCase`` operation can represent
the complete capability without invented inputs.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional

from agent.highvalue_planner import (
    EvidenceProvenance,
    HighValueCandidate,
    HighValueCapability,
    HighValuePlan,
)

__all__ = [
    "HIGHVALUE_CONVERSION_SCHEMA_VERSION",
    "HighValueConversionStatus",
    "HighValueConversionBlocker",
    "HighValueConversionAssessment",
    "assess_highvalue_candidate_conversion",
]


HIGHVALUE_CONVERSION_SCHEMA_VERSION = "bbh-highvalue-conversion-v1"


class HighValueConversionStatus(str, Enum):
    """Only Phase 33 conversion outcomes; no outcome grants execution."""

    CONVERTIBLE = "convertible"
    CONVERTIBLE_WITH_PREREQUISITES = "convertible_with_prerequisites"
    OBSERVATION_ONLY = "observation_only"
    NOT_CONVERTIBLE_YET = "not_convertible_yet"
    BLOCKED = "blocked"


class HighValueConversionBlocker(str, Enum):
    """Stable, fail-closed explanation for an assessment result."""

    MISMATCHED_PROGRAM = "mismatched_program"
    MISMATCHED_CANDIDATE_ID = "mismatched_candidate_id"
    DUPLICATE_CANDIDATE_ID = "duplicate_candidate_id"
    STALE_CANDIDATE = "stale_candidate"
    UNSUPPORTED_PROVENANCE = "unsupported_provenance"
    MISSING_AUTHORIZED_TEST_INPUT = "missing_authorized_test_input"
    MISSING_PRINCIPALS = "missing_principals"
    MISSING_RESOURCE_BINDING = "missing_resource_binding"
    MISSING_EVIDENCE = "missing_evidence"
    UNSUPPORTED_EXISTING_TESTCASE_SEMANTICS = "unsupported_existing_testcase_semantics"


@dataclass(frozen=True)
class HighValueConversionAssessment:
    """Deterministic result for one exact candidate.

    ``test_case_id`` is deliberately always ``None`` in this release.  This
    makes a blocked assessment non-interchangeable with a SecurityTestCase,
    approval record, authorization, or LiveAuthorization.
    """

    schema_version: str
    candidate_id: str
    program_id: str
    capability: str
    status: HighValueConversionStatus
    blocker: Optional[HighValueConversionBlocker]
    reason: str
    required_binding: str
    test_case_id: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "candidate_id": self.candidate_id,
            "program_id": self.program_id,
            "capability": self.capability,
            "status": self.status.value,
            "blocker": self.blocker.value if self.blocker else None,
            "reason": self.reason,
            "required_binding": self.required_binding,
            "test_case_id": self.test_case_id,
        }


_CAPABILITY_BLOCKERS = {
    HighValueCapability.MASS_ASSIGNMENT: (
        HighValueConversionBlocker.MISSING_AUTHORIZED_TEST_INPUT,
        "mass-assignment/BOPLA requires an existing exact authorized mutation input; "
        "a body-property observation is not an executable mutation"),
    HighValueCapability.BOPLA: (
        HighValueConversionBlocker.MISSING_AUTHORIZED_TEST_INPUT,
        "mass-assignment/BOPLA requires an existing exact authorized mutation input; "
        "a body-property observation is not an executable mutation"),
    HighValueCapability.PARAMETER_POLLUTION: (
        HighValueConversionBlocker.UNSUPPORTED_EXISTING_TESTCASE_SEMANTICS,
        "parameter pollution requires an existing deterministic duplicate-parameter "
        "binding; the current SecurityTestCase model cannot derive one"),
    HighValueCapability.BUSINESS_LOGIC: (
        HighValueConversionBlocker.UNSUPPORTED_EXISTING_TESTCASE_SEMANTICS,
        "business logic requires explicit authorized test semantics; anomalies do not "
        "supply those semantics"),
    HighValueCapability.RACE_CONDITION: (
        HighValueConversionBlocker.UNSUPPORTED_EXISTING_TESTCASE_SEMANTICS,
        "race-condition conversion would require a compatible existing representation "
        "of the preserved RaceBudget and schedule"),
    HighValueCapability.PRIVILEGE_ESCALATION: (
        HighValueConversionBlocker.MISSING_PRINCIPALS,
        "privilege differential testing requires trusted principal pairs and resource "
        "relationships; neither may be inferred"),
    HighValueCapability.BLIND_SSRF: (
        HighValueConversionBlocker.MISSING_AUTHORIZED_TEST_INPUT,
        "blind SSRF requires an existing authorized input and candidate-bound callback; "
        "no callback is fabricated"),
    HighValueCapability.GRAPHQL_MUTATION: (
        HighValueConversionBlocker.MISSING_AUTHORIZED_TEST_INPUT,
        "GraphQL introspection is not authorization for a mutation field, value, or input"),
}


def _assessment(candidate: HighValueCandidate, status: HighValueConversionStatus,
                blocker: Optional[HighValueConversionBlocker], reason: str
                ) -> HighValueConversionAssessment:
    return HighValueConversionAssessment(
        schema_version=HIGHVALUE_CONVERSION_SCHEMA_VERSION,
        candidate_id=candidate.candidate_id,
        program_id=candidate.program_id,
        capability=candidate.capability.value,
        status=status,
        blocker=blocker,
        reason=reason,
        required_binding=f"HighValueCandidate:{candidate.candidate_id}",
    )


def assess_highvalue_candidate_conversion(
    candidate: HighValueCandidate,
    workflow,
    plan: HighValuePlan,
) -> HighValueConversionAssessment:
    """Assess an exact current-plan HighValue candidate without side effects.

    ``plan`` is mandatory identity context: a workflow ID, target, path, or
    capability alone is deliberately insufficient.  The function imports no
    network, credential, approval, live-authorization, provenance-minting, or
    controlled-execution surface.
    """
    from agent.workflow_orchestration import ResearchWorkflow

    if not isinstance(candidate, HighValueCandidate):
        raise TypeError("candidate must be a HighValueCandidate")
    if not isinstance(workflow, ResearchWorkflow):
        raise TypeError("workflow must be a ResearchWorkflow")
    if not isinstance(plan, HighValuePlan):
        raise TypeError("plan must be a HighValuePlan")
    if candidate.program_id != workflow.program_id or plan.program_id != workflow.program_id:
        return _assessment(candidate, HighValueConversionStatus.BLOCKED,
                           HighValueConversionBlocker.MISMATCHED_PROGRAM,
                           "candidate, plan, and workflow must belong to the same program")

    same_id = [item for item in plan.candidates if item.candidate_id == candidate.candidate_id]
    if len(same_id) > 1:
        return _assessment(candidate, HighValueConversionStatus.BLOCKED,
                           HighValueConversionBlocker.DUPLICATE_CANDIDATE_ID,
                           "duplicate candidate identity in the supplied plan is refused")
    if not same_id or same_id[0] != candidate:
        return _assessment(candidate, HighValueConversionStatus.BLOCKED,
                           HighValueConversionBlocker.STALE_CANDIDATE,
                           "candidate is absent from, or differs from, the current exact plan")
    if candidate.provenance_class is not EvidenceProvenance.SIMULATED_OFFLINE:
        return _assessment(candidate, HighValueConversionStatus.BLOCKED,
                           HighValueConversionBlocker.UNSUPPORTED_PROVENANCE,
                           "only the distinct Phase 30 simulated/offline candidate type is assessable")
    if not candidate.evidence_references:
        return _assessment(candidate, HighValueConversionStatus.BLOCKED,
                           HighValueConversionBlocker.MISSING_EVIDENCE,
                           "candidate has no immutable evidence references")

    blocker, reason = _CAPABILITY_BLOCKERS[candidate.capability]
    return _assessment(candidate, HighValueConversionStatus.NOT_CONVERTIBLE_YET,
                       blocker, reason)
