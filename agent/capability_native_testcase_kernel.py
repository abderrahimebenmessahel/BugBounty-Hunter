"""Phase 38 capability-native, non-executable test-case kernel."""
from __future__ import annotations
import hashlib
from dataclasses import dataclass
from enum import Enum
from typing import Tuple
from agent.capability_aware_test_construction import Capability
from agent.universal_highvalue_test_model import ConstructionStatus, UniversalHighValueTest

KERNEL_SCHEMA_VERSION = "bbh-capability-native-kernel-v1"

class TestShape(str, Enum):
    BASELINE_VARIANT = "baseline_variant"
    DIFFERENTIAL = "differential"
    CALLBACK_OBSERVATION = "callback_observation"
    GRAPHQL_OPERATION = "graphql_operation"
    MUTATION = "mutation"
    RACE_CONFIGURATION = "race_configuration"

@dataclass(frozen=True)
class CapabilityNativeTestCase:
    """Reference-only candidate for existing approval; never an authorization."""
    testcase_id: str
    program_id: str
    candidate_binding: str
    capability: Capability
    test_shape: TestShape
    semantic_references: Tuple[str, ...]
    evidence_references: Tuple[str, ...]
    baseline_references: Tuple[str, ...]
    variant_references: Tuple[str, ...]
    status: str = "ready_for_approval"
    execution_authorized: bool = False

    def to_dict(self):
        return {"testcase_id": self.testcase_id, "program_id": self.program_id, "candidate_binding": self.candidate_binding,
                "capability": self.capability.value, "test_shape": self.test_shape.value, "semantic_references": list(self.semantic_references),
                "evidence_references": list(self.evidence_references), "baseline_references": list(self.baseline_references),
                "variant_references": list(self.variant_references), "status": self.status, "execution_authorized": self.execution_authorized}

def _fingerprint(test: UniversalHighValueTest, shape: TestShape) -> str:
    content = "|".join((KERNEL_SCHEMA_VERSION, test.program_id, test.candidate_binding, test.capability.value, shape.value, *test.semantic_references))
    return "kct-" + hashlib.sha256(content.encode()).hexdigest()[:16]

def build_capability_native_testcase(test: UniversalHighValueTest) -> CapabilityNativeTestCase | None:
    """Only build a declarative case if a test is intent-ready and shape is safe.

    No output is a SecurityTestCase and no Phase 31 consumer can execute it.
    """
    if test.status is not ConstructionStatus.TEST_INTENT_READY or not test.semantic_references:
        return None
    shapes = {Capability.PRIVILEGE_DIFFERENTIAL: TestShape.DIFFERENTIAL, Capability.IDOR_BOLA: TestShape.DIFFERENTIAL,
              Capability.BLIND_SSRF: TestShape.CALLBACK_OBSERVATION, Capability.GRAPHQL_MUTATION: TestShape.GRAPHQL_OPERATION,
              Capability.RACE_CONDITION: TestShape.RACE_CONFIGURATION}
    shape = shapes.get(test.capability, TestShape.MUTATION)
    return CapabilityNativeTestCase(_fingerprint(test, shape), test.program_id, test.candidate_binding, test.capability,
        shape, test.semantic_references, test.evidence_references, test.semantic_references, test.semantic_references)
