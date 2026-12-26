"""Phase 37 offline universal HighValue test representation.

Descriptive references only: this module neither manufactures request values nor
imports any approval, authorization, transport, credential, or execution path.
"""
from __future__ import annotations
import hashlib
import json
from dataclasses import dataclass
from enum import Enum
from typing import Tuple

from agent.capability_aware_test_construction import Capability
from agent.trusted_capability_semantics import TrustedSemanticArtifact

UNIVERSAL_TEST_SCHEMA_VERSION = "bbh-universal-highvalue-test-v1"

class VariantKind(str, Enum):
    BASELINE = "baseline"
    VARIANT = "variant"
    DIFFERENTIAL = "differential"

class ConstructionStatus(str, Enum):
    BLOCKED = "blocked"
    TEST_INTENT_READY = "test_intent_ready"
    SECURITY_TEST_CASE_READY = "security_test_case_ready"

@dataclass(frozen=True)
class TestVariant:
    kind: VariantKind
    semantic_references: Tuple[str, ...]

@dataclass(frozen=True)
class UniversalHighValueTest:
    test_id: str
    program_id: str
    candidate_binding: str
    capability: Capability
    target_reference: str
    evidence_references: Tuple[str, ...]
    semantic_references: Tuple[str, ...]
    variants: Tuple[TestVariant, ...]
    status: ConstructionStatus
    blocked_reasons: Tuple[str, ...]

    def to_dict(self):
        return {"test_id": self.test_id, "program_id": self.program_id,
                "candidate_binding": self.candidate_binding, "capability": self.capability.value,
                "target_reference": self.target_reference, "evidence_references": list(self.evidence_references),
                "semantic_references": list(self.semantic_references),
                "variants": [{"kind": v.kind.value, "semantic_references": list(v.semantic_references)} for v in self.variants],
                "status": self.status.value, "blocked_reasons": list(self.blocked_reasons)}

@dataclass(frozen=True)
class CapabilityDefinition:
    capability: Capability
    required_semantic_types: Tuple[str, ...]
    existing_testcase_supported: bool
    differential_only: bool = False

CAPABILITY_REGISTRY = {
    Capability.MASS_ASSIGNMENT: CapabilityDefinition(Capability.MASS_ASSIGNMENT, ("mutation_input", "baseline_behavior"), False),
    Capability.BOPLA: CapabilityDefinition(Capability.BOPLA, ("mutation_input", "baseline_behavior"), False),
    Capability.PARAMETER_POLLUTION: CapabilityDefinition(Capability.PARAMETER_POLLUTION, ("parameter_semantics", "baseline_behavior"), False),
    Capability.BUSINESS_LOGIC: CapabilityDefinition(Capability.BUSINESS_LOGIC, ("business_rule", "baseline_behavior"), False),
    Capability.RACE_CONDITION: CapabilityDefinition(Capability.RACE_CONDITION, ("race_configuration", "baseline_behavior"), False),
    Capability.PRIVILEGE_DIFFERENTIAL: CapabilityDefinition(Capability.PRIVILEGE_DIFFERENTIAL, ("principal_pair", "resource_relationship", "differential_context"), False, True),
    Capability.BLIND_SSRF: CapabilityDefinition(Capability.BLIND_SSRF, ("mutation_input", "callback_identity", "baseline_behavior"), False),
    Capability.GRAPHQL_MUTATION: CapabilityDefinition(Capability.GRAPHQL_MUTATION, ("graphql_schema_context", "graphql_operation", "mutation_input", "baseline_behavior"), False),
    Capability.IDOR_BOLA: CapabilityDefinition(Capability.IDOR_BOLA, ("principal_pair", "resource_relationship", "differential_context"), False, True),
    Capability.EXCESSIVE_DATA_EXPOSURE: CapabilityDefinition(Capability.EXCESSIVE_DATA_EXPOSURE, (), False),
    Capability.JWT_SESSION: CapabilityDefinition(Capability.JWT_SESSION, (), False),
}

def _id(program_id, binding, capability, refs):
    value = "|".join((UNIVERSAL_TEST_SCHEMA_VERSION, program_id, binding, capability.value, *sorted(refs)))
    return "uht-" + hashlib.sha256(value.encode()).hexdigest()[:16]

def construct_universal_test(program_id: str, candidate_binding: str, capability: Capability,
                             target_reference: str, evidence_references: Tuple[str, ...],
                             semantics: Tuple[TrustedSemanticArtifact, ...]) -> UniversalHighValueTest:
    """Build only from exact trusted semantic references; all mismatches fail closed."""
    definition = CAPABILITY_REGISTRY[capability]
    if not program_id or not candidate_binding.startswith("HighValueCandidate:") or not evidence_references:
        raise ValueError("program, exact HighValue binding, and evidence are required")
    supplied = []
    for item in semantics:
        if item.program_id != program_id or item.candidate_binding != candidate_binding or item.capability != capability.value:
            raise ValueError("semantic identity mismatch")
        supplied.append(item)
    kinds = {item.semantic_type.value for item in supplied}
    missing = tuple(item for item in definition.required_semantic_types if item not in kinds)
    refs = tuple(sorted(item.artifact_id for item in supplied))
    if missing:
        status, reasons = ConstructionStatus.BLOCKED, tuple("missing semantic:" + item for item in missing)
    elif definition.differential_only:
        status, reasons = ConstructionStatus.TEST_INTENT_READY, ("capability remains differential-only",)
    elif definition.existing_testcase_supported:
        status, reasons = ConstructionStatus.SECURITY_TEST_CASE_READY, ("existing validated testcase explicitly supplied",)
    else:
        status, reasons = ConstructionStatus.TEST_INTENT_READY, ("existing SecurityTestCase cannot faithfully encode this capability",)
    variants = (TestVariant(VariantKind.BASELINE, refs), TestVariant(VariantKind.VARIANT, refs)) if refs else ()
    return UniversalHighValueTest(_id(program_id, candidate_binding, capability, refs), program_id,
        candidate_binding, capability, target_reference, tuple(sorted(evidence_references)), refs, variants, status, reasons)

def research_queue_item(test: UniversalHighValueTest) -> dict:
    """Read-only deterministic next-action surface; never authorizes work."""
    return {"candidate_binding": test.candidate_binding, "capability": test.capability.value,
            "priority": len(test.blocked_reasons), "blocking_requirement": test.blocked_reasons[0] if test.blocked_reasons else None,
            "recommended_human_acquisition_action": "acquire exact recorded semantic artifact" if test.status is ConstructionStatus.BLOCKED else None,
            "expected_conversion_benefit": test.status.value, "execution_authorized": False}
