"""Phase 43 read-only projection into existing universal/native test models."""
from dataclasses import dataclass
from typing import Tuple
from agent.universal_highvalue_test_model import UniversalHighValueTest, ConstructionStatus
from agent.capability_native_testcase_kernel import CapabilityNativeTestCase, build_capability_native_testcase

@dataclass(frozen=True)
class CapabilityReadinessProjection:
    program_id:str; candidate_binding:str; capability:str; status:str; blockers:Tuple[str,...]; native_case:CapabilityNativeTestCase|None; execution_authorized:bool=False

def project(test:UniversalHighValueTest)->CapabilityReadinessProjection:
    if not isinstance(test,UniversalHighValueTest) or not test.program_id or not test.candidate_binding.startswith('HighValueCandidate:'): raise ValueError('invalid test projection')
    if test.status is ConstructionStatus.BLOCKED: return CapabilityReadinessProjection(test.program_id,test.candidate_binding,test.capability.value,'blocked',test.blocked_reasons,None)
    native=build_capability_native_testcase(test)
    if native is None: return CapabilityReadinessProjection(test.program_id,test.candidate_binding,test.capability.value,'not_ready',('no faithful native representation',),None)
    return CapabilityReadinessProjection(test.program_id,test.candidate_binding,test.capability.value,'ready_for_approval',(),native)
