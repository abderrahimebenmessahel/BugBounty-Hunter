import pytest
from agent.attack_surface_intelligence import *
from agent.capability_aware_test_construction import Capability
from agent.capability_native_testcase_kernel import CapabilityNativeTestCase,TestShape
def obs(t,i,e="e1"): return SurfaceObservation("p39",t,i,e,"fixture:"+e)
def test_graph_signal_hypothesis_is_deterministic_and_deduped():
 g=build_graph("p39",(obs("callback_input","p"),obs("callback_input","p")))
 assert len(g.nodes)==1 and derive_signals(g)==derive_signals(g) and hypotheses(derive_signals(g))[0].capability is Capability.BLIND_SSRF
def test_cross_program_and_missing_provenance_fail_closed():
 with pytest.raises(ValueError): build_graph("p39",(SurfaceObservation("other","x","x","e","p"),))
 with pytest.raises(ValueError): build_graph("p39",(SurfaceObservation("p39","x","x","e",""),))
def test_approval_readiness_fingerprint_invalidates_on_semantic_change():
 g=build_graph("p39",(obs("callback_input","p"),)); t=CapabilityNativeTestCase("t","p39","HighValueCandidate:c",Capability.BLIND_SSRF,TestShape.CALLBACK_OBSERVATION,("s1",),("e1",),("s1",),("s1",))
 a=approval_readiness(t,g); b=approval_readiness(CapabilityNativeTestCase("t","p39","HighValueCandidate:c",Capability.BLIND_SSRF,TestShape.CALLBACK_OBSERVATION,("s2",),("e1",),("s2",),("s2",)),g)
 assert a.status=="ready_for_approval" and a.fingerprint!=b.fingerprint
def test_static_no_execution():
 import agent.attack_surface_intelligence as m
 s=open(m.__file__,encoding="utf-8").read()
 for x in ("import requests","import socket","ControlledExecutionGate(","HttpGetEvidenceAdapter(","LiveAuthorization("): assert x not in s
