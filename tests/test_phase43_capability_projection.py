from agent.capability_aware_test_construction import Capability
from agent.trusted_capability_semantics import TrustedSemanticArtifact,TrustedSemanticSource,SemanticType
from agent.universal_highvalue_test_model import construct_universal_test
from agent.research_capability_projection import project
def sem(k,i): return TrustedSemanticArtifact(i,'p','HighValueCandidate:c','blind_ssrf',k,('e',),'fixture:e',TrustedSemanticSource.TRUSTED_TEST_FIXTURE)
def test_ready_projection_never_authorizes():
 t=construct_universal_test('p','HighValueCandidate:c',Capability.BLIND_SSRF,'recorded',('e',),(sem(SemanticType.MUTATION_INPUT,'a'),sem(SemanticType.CALLBACK_IDENTITY,'b'),sem(SemanticType.BASELINE_BEHAVIOR,'c')))
 p=project(t); assert p.status=='ready_for_approval' and p.native_case and not p.execution_authorized and not p.native_case.execution_authorized
def test_missing_semantics_remains_blocked():
 t=construct_universal_test('p','HighValueCandidate:c',Capability.BLIND_SSRF,'recorded',('e',),())
 assert project(t).status=='blocked'
