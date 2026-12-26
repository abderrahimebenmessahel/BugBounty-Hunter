"""Phase 34: offline, capability-aware test construction.

This is a planning and validation layer only.  It never creates a request,
approval, authorization, credential, provenance token, or execution route.
Missing facts are represented as acquisition requirements; they are never
guessed from an observation.  A ``SecurityTestCase`` can only be carried
through when it was supplied by an existing trusted path.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional, Tuple

from agent.highvalue_planner import HighValueCandidate, HighValuePlan
from agent.highvalue_testcase_conversion import (
    HighValueConversionStatus, assess_highvalue_candidate_conversion,
)
from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus


PHASE34_SCHEMA_VERSION = "bbh-capability-aware-test-construction-v1"


class Capability(str, Enum):
    MASS_ASSIGNMENT = "mass_assignment"
    BOPLA = "bopla"
    PARAMETER_POLLUTION = "parameter_pollution"
    BUSINESS_LOGIC = "business_logic"
    RACE_CONDITION = "race_condition"
    PRIVILEGE_DIFFERENTIAL = "privilege_escalation"
    BLIND_SSRF = "blind_ssrf"
    GRAPHQL_MUTATION = "graphql_mutation"
    IDOR_BOLA = "idor_bola"
    EXCESSIVE_DATA_EXPOSURE = "excessive_data_exposure"
    JWT_SESSION = "jwt_session"
    API_SCHEMA = "api_schema"


class ArtifactKind(str, Enum):
    IMMUTABLE_EVIDENCE = "immutable_evidence"
    AUTHORIZED_MUTATION_INPUT = "authorized_mutation_input"
    DUPLICATE_PARAMETER_SEMANTICS = "duplicate_parameter_semantics"
    AUTHORIZED_BUSINESS_SEMANTICS = "authorized_business_semantics"
    PRESERVED_RACE_BUDGET = "preserved_race_budget"
    PRINCIPAL_PAIR = "principal_pair"
    RESOURCE_BINDING = "resource_binding"
    CALLBACK_IDENTITY = "callback_identity"
    GRAPHQL_MUTATION_SEMANTICS = "graphql_mutation_semantics"
    DIFFERENTIAL_CONTEXT = "differential_context"
    EXISTING_SECURITY_TEST_CASE = "existing_security_test_case"


class IntentStatus(str, Enum):
    BLOCKED_ACQUISITION = "blocked_acquisition"
    NOT_CONVERTIBLE_YET = "not_convertible_yet"
    DIFFERENTIAL_ONLY = "differential_only"
    OBSERVATION_ONLY = "observation_only"
    ELIGIBLE_EXISTING_TEST_CASE = "eligible_existing_test_case"


@dataclass(frozen=True)
class TrustedArtifact:
    """An opaque, already-recorded fact.  No payload or secret is carried."""
    artifact_id: str
    program_id: str
    kind: ArtifactKind
    source_binding: str
    immutable_reference: str


@dataclass(frozen=True)
class AcquisitionRequirement:
    requirement_id: str
    kind: ArtifactKind
    reason: str
    source_binding: str
    acquisition_is_authorization: bool = False

    def to_dict(self) -> dict:
        return {
            "requirement_id": self.requirement_id,
            "kind": self.kind.value,
            "reason": self.reason,
            "source_binding": self.source_binding,
            "acquisition_is_authorization": self.acquisition_is_authorization,
        }


@dataclass(frozen=True)
class TestIntent:
    """Non-executable outcome of deterministic requirement resolution."""
    schema_version: str
    program_id: str
    capability: Capability
    source_binding: str
    status: IntentStatus
    requirements: Tuple[AcquisitionRequirement, ...]
    missing_requirements: Tuple[AcquisitionRequirement, ...]
    blocked_reason: str
    existing_test_case: Optional[SecurityTestCase] = None

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "program_id": self.program_id,
            "capability": self.capability.value,
            "source_binding": self.source_binding,
            "status": self.status.value,
            "requirements": [item.to_dict() for item in self.requirements],
            "missing_requirements": [item.to_dict() for item in self.missing_requirements],
            "blocked_reason": self.blocked_reason,
            "test_case_id": self.existing_test_case.test_case_id if self.existing_test_case else None,
        }


def _requirements(capability: Capability, binding: str) -> Tuple[AcquisitionRequirement, ...]:
    definitions = {
        Capability.MASS_ASSIGNMENT: ((ArtifactKind.AUTHORIZED_MUTATION_INPUT, "exact authorized mutation input"),),
        Capability.BOPLA: ((ArtifactKind.AUTHORIZED_MUTATION_INPUT, "exact authorized mutation input"),),
        Capability.PARAMETER_POLLUTION: ((ArtifactKind.DUPLICATE_PARAMETER_SEMANTICS, "recorded duplicate-parameter semantics"),),
        Capability.BUSINESS_LOGIC: ((ArtifactKind.AUTHORIZED_BUSINESS_SEMANTICS, "authorized business invariant and transition semantics"),),
        Capability.RACE_CONDITION: ((ArtifactKind.PRESERVED_RACE_BUDGET, "preserved bounded race schedule and budget"),),
        Capability.PRIVILEGE_DIFFERENTIAL: ((ArtifactKind.PRINCIPAL_PAIR, "trusted distinct principal pair"), (ArtifactKind.RESOURCE_BINDING, "trusted resource relationship")),
        Capability.BLIND_SSRF: ((ArtifactKind.AUTHORIZED_MUTATION_INPUT, "authorized input"), (ArtifactKind.CALLBACK_IDENTITY, "exact candidate-bound callback identity")),
        Capability.GRAPHQL_MUTATION: ((ArtifactKind.AUTHORIZED_MUTATION_INPUT, "authorized mutation input"), (ArtifactKind.GRAPHQL_MUTATION_SEMANTICS, "recorded mutation field and input semantics")),
        Capability.IDOR_BOLA: ((ArtifactKind.PRINCIPAL_PAIR, "trusted principal pair"), (ArtifactKind.RESOURCE_BINDING, "trusted resource relationship"), (ArtifactKind.DIFFERENTIAL_CONTEXT, "existing differential context")),
        Capability.EXCESSIVE_DATA_EXPOSURE: ((ArtifactKind.EXISTING_SECURITY_TEST_CASE, "existing validated observation test case"),),
        Capability.JWT_SESSION: ((ArtifactKind.EXISTING_SECURITY_TEST_CASE, "existing validated observation test case"),),
    }[capability]
    return tuple(AcquisitionRequirement(
        requirement_id=f"{binding}:{kind.value}", kind=kind, reason=reason,
        source_binding=binding,
    ) for kind, reason in definitions)


def _missing(program_id: str, requirements: Tuple[AcquisitionRequirement, ...],
             artifacts: Tuple[TrustedArtifact, ...]) -> Tuple[AcquisitionRequirement, ...]:
    valid = {(item.kind, item.source_binding) for item in artifacts
             if item.program_id == program_id and item.artifact_id and item.immutable_reference}
    return tuple(item for item in requirements if (item.kind, item.source_binding) not in valid)


def build_highvalue_test_intent(candidate: HighValueCandidate, workflow, plan: HighValuePlan,
                                artifacts: Tuple[TrustedArtifact, ...] = ()) -> TestIntent:
    """Resolve requirements for exactly one current HighValue candidate.

    Phase 33's identity and provenance assessment is deliberately first.  This
    preserves stale/duplicate/cross-program refusal before any artifact may be
    considered and prevents standard-to-HighValue borrowing.
    """
    assessment = assess_highvalue_candidate_conversion(candidate, workflow, plan)
    binding = f"HighValueCandidate:{candidate.candidate_id}"
    capability = Capability(candidate.capability.value)
    requirements = _requirements(capability, binding)
    if assessment.status is HighValueConversionStatus.BLOCKED:
        return TestIntent(PHASE34_SCHEMA_VERSION, candidate.program_id, capability, binding,
                          IntentStatus.BLOCKED_ACQUISITION, requirements, requirements,
                          assessment.reason)
    missing = _missing(candidate.program_id, requirements, artifacts)
    if missing:
        return TestIntent(PHASE34_SCHEMA_VERSION, candidate.program_id, capability, binding,
                          IntentStatus.BLOCKED_ACQUISITION, requirements, missing,
                          "trusted prerequisite artifacts are missing; acquisition is required")
    return TestIntent(PHASE34_SCHEMA_VERSION, candidate.program_id, capability, binding,
                      IntentStatus.NOT_CONVERTIBLE_YET, requirements, (),
                      "existing SecurityTestCase semantics do not encode this capability")


def build_existing_observation_intent(program_id: str, capability: Capability,
                                      source_id: str, test_case: SecurityTestCase) -> TestIntent:
    """Carry forward, never manufacture, a valid EDE/JWT observation test case."""
    if capability not in (Capability.EXCESSIVE_DATA_EXPOSURE, Capability.JWT_SESSION):
        raise ValueError("only EDE/JWT observation capabilities use this existing-test-case path")
    binding = f"Observation:{source_id}"
    requirements = _requirements(capability, binding)
    if test_case.program_id != program_id or test_case.validation_status is not TestCaseValidationStatus.VALID:
        return TestIntent(PHASE34_SCHEMA_VERSION, program_id, capability, binding,
                          IntentStatus.BLOCKED_ACQUISITION, requirements, requirements,
                          "existing SecurityTestCase is absent, invalid, or cross-program")
    if binding not in test_case.provenance_notes:
        return TestIntent(PHASE34_SCHEMA_VERSION, program_id, capability, binding,
                          IntentStatus.BLOCKED_ACQUISITION, requirements, requirements,
                          "existing SecurityTestCase is not bound to this exact observation")
    return TestIntent(PHASE34_SCHEMA_VERSION, program_id, capability, binding,
                      IntentStatus.ELIGIBLE_EXISTING_TEST_CASE, requirements, (),
                      "existing observation-only SecurityTestCase is eligible for existing gates", test_case)


def build_idor_intent(program_id: str, source_id: str,
                      artifacts: Tuple[TrustedArtifact, ...] = ()) -> TestIntent:
    """Plan evidence needs for IDOR/BOLA without converting it to a generic case."""
    binding = f"Observation:{source_id}"
    requirements = _requirements(Capability.IDOR_BOLA, binding)
    missing = _missing(program_id, requirements, artifacts)
    return TestIntent(PHASE34_SCHEMA_VERSION, program_id, Capability.IDOR_BOLA, binding,
                      IntentStatus.BLOCKED_ACQUISITION if missing else IntentStatus.DIFFERENTIAL_ONLY,
                      requirements, missing,
                      "missing trusted differential prerequisites" if missing else "IDOR/BOLA remains on the existing differential architecture")


def plan_evidence_acquisition(intent: TestIntent) -> Tuple[AcquisitionRequirement, ...]:
    """Return an explicit, non-executing acquisition plan in stable order."""
    return intent.missing_requirements
