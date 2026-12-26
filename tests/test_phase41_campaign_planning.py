import pytest
from agent.capability_aware_test_construction import Capability
from agent.research_intelligence_core import EvidenceStrength, ResearchCost, ResearchOpportunity
from agent.research_campaign_planning import *

def opportunity(identity, requirements=("semantic relationship",), program="p41", capability=Capability.BUSINESS_LOGIC):
    return ResearchOpportunity(identity, program, "hyp-"+identity, "HighValueCandidate:"+identity, capability, EvidenceStrength.SUPPORTED,
        (0, len(requirements), 0, -3), ("fixture",), ResearchCost.BLOCKED if requirements else ResearchCost.LOW,
        requirements, "acquire trusted " + requirements[0] if requirements else None, __import__('agent.research_intelligence_core',fromlist=['HypothesisState']).HypothesisState.NEEDS_MORE_EVIDENCE)

def test_shared_requirement_is_one_deterministic_action_and_replayable():
    first=build_campaign("p41",(opportunity("a"),opportunity("b")))
    second=build_campaign("p41",(opportunity("b"),opportunity("a")))
    assert first.fingerprint==second.fingerprint and len(first.actions)==1 and first.actions[0].affected_opportunity_ids==("a","b")
    assert first.execution_authorized is False and 'execution_authorized' in first.to_json()

def test_cross_program_and_malformed_requirement_fail_closed():
    with pytest.raises(ValueError): build_requirement_graph("p41",(opportunity("a",program="other"),))
    with pytest.raises(ValueError): build_requirement_graph("p41",(opportunity("a",requirements=("",)),))

def test_decision_changes_with_evidence_but_not_wall_clock_and_is_immutable():
    one=decision_for(opportunity("a"),("e1",)); two=decision_for(opportunity("a"),("e2",))
    assert one.fingerprint!=two.fingerprint and one==decision_for(opportunity("a"),("e1",))
    with pytest.raises(Exception): one.state=DecisionState.INVALIDATED

def test_large_synthetic_and_static_boundary():
    plan=build_campaign("p41",tuple(opportunity(str(i),("shared",) if i%2 else ("other",)) for i in range(120)))
    assert len(plan.decisions)==120 and len(plan.actions)==2
    import agent.research_campaign_planning as m
    source=open(m.__file__,encoding='utf-8').read()
    for forbidden in ('import requests','import socket','import urllib','import subprocess','ControlledExecutionGate(','HttpGetEvidenceAdapter(','LiveAuthorization('): assert forbidden not in source
