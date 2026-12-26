import pytest
from agent.research_orchestrator import *
def test_evolution_is_deterministic_and_invalidates_only_dependents():
 a=evolve("p",("e1","e2"),("e2","e3"),(("h1",("e1",)),("h2",("e2",))))
 b=evolve("p",("e2","e1"),("e3","e2"),(("h2",("e2",)),("h1",("e1",))))
 assert a==b and a.readiness is Readiness.INVALIDATED and not a.execution_authorized
def test_invalid_identity_and_static_boundary_fail_closed():
 with pytest.raises(ValueError): evolve("p",("",),(),())
 import agent.research_orchestrator as m
 s=open(m.__file__).read()
 for x in ('import requests','import socket','import urllib','import subprocess','ControlledExecutionGate(','HttpGetEvidenceAdapter(','LiveAuthorization('): assert x not in s

def test_dependency_competition_ranking_and_durable_reconciliation(tmp_path):
 from agent.research_state_kernel import ResearchStateRepository
 nodes=(DependencyNode('e','p','evidence','fixture'),DependencyNode('h','p','hypothesis'),DependencyNode('r','p','requirement'))
 graph=dependency_graph('p',nodes,(DependencyEdge('x','p','e','h','supports'),DependencyEdge('y','p','h','r','requires')))
 assert graph.nodes[0].node_id=='e'
 c=compete('p','h',('e1','e2','e3'),(),('unknown',),('r',)); assert c.classification is HypothesisClass.STRONGLY_SUPPORTED
 ranked=rank_actions('p',(('r',('o1','o2'),('h1',)),('r',('o2','o3'),('h2',))))
 assert len(ranked)==1 and ranked[0].opportunities==('o1','o2','o3')
 result,snap=ResearchOrchestrator(ResearchStateRepository(tmp_path,'p')).reconcile(('e1',),(),(('h',('e1',)),)); assert result.readiness is Readiness.INVALIDATED and snap.revision==1
def test_graph_cycle_fails_closed_and_scale_is_stable():
 n=(DependencyNode('a','p','evidence'),DependencyNode('b','p','hypothesis'))
 with pytest.raises(ValueError): dependency_graph('p',n,(DependencyEdge('1','p','a','b','x'),DependencyEdge('2','p','b','a','x')))
 items=tuple(('r'+str(i%10),('o'+str(i),),('h'+str(i%5),)) for i in range(1000)); assert rank_actions('p',items)==rank_actions('p',tuple(reversed(items)))
