from agent.capability_aware_test_construction import Capability
from agent.trusted_capability_semantics import SemanticType, TrustedSemanticArtifact, TrustedSemanticSource
from agent.universal_highvalue_test_model import construct_universal_test
from agent.capability_native_testcase_kernel import build_capability_native_testcase
from agent.research_intelligence import rank_opportunities

def semantic(kind, ident): return TrustedSemanticArtifact(ident,"p38","HighValueCandidate:c38","blind_ssrf",kind,("e38",),"fixture:e38",TrustedSemanticSource.TRUSTED_TEST_FIXTURE)
def test_kernel_only_builds_intent_ready_reference_case_and_is_deterministic():
    t=construct_universal_test("p38","HighValueCandidate:c38",Capability.BLIND_SSRF,"https://api.example.test/x",("e38",),(semantic(SemanticType.MUTATION_INPUT,"a"),semantic(SemanticType.CALLBACK_IDENTITY,"b"),semantic(SemanticType.BASELINE_BEHAVIOR,"c")))
    first,second=build_capability_native_testcase(t),build_capability_native_testcase(t)
    assert first and first.to_dict()==second.to_dict() and not first.execution_authorized
def test_blocked_case_has_no_kernel_and_queue_is_stable():
    blocked=construct_universal_test("p38","HighValueCandidate:c38",Capability.BLIND_SSRF,"https://api.example.test/x",("e38",),())
    assert build_capability_native_testcase(blocked) is None
    assert rank_opportunities((blocked,))==rank_opportunities((blocked,))
def test_static_boundary():
    import agent.capability_native_testcase_kernel as m
    s=open(m.__file__,encoding="utf-8").read()
    for x in ("import requests","import socket","ControlledExecutionGate(","HttpGetEvidenceAdapter(","LiveAuthorization(") : assert x not in s
