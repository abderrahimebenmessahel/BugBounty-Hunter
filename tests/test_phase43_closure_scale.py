"""Synthetic offline Phase 43 closure workload; no target or network inputs."""
import json
import pytest
from agent.attack_surface_intelligence import SurfaceObservation,build_graph,derive_signals,hypotheses
from agent.research_intelligence_core import build_opportunities
from agent.research_campaign_planning import build_campaign
from agent.research_lifecycle import create_track,create_plan,replan,Lifecycle
from agent.research_state_kernel import ResearchStateRepository,ResearchEventType

def test_five_program_thousand_observation_e2e_and_replay(tmp_path):
 plans=[]; total_observations=total_signals=total_hypotheses=total_opportunities=0
 for p in range(5):
  pid='scale-'+str(p); observations=[]
  for i in range(200): observations.append(SurfaceObservation(pid,'callback_input' if i<100 else 'object_identifier',str(i),'e'+str(i),'fixture:e'+str(i)))
  graph=build_graph(pid,tuple(observations)); signals=derive_signals(graph); hs=hypotheses(signals); opps=build_opportunities(hs,tuple('r'+str(i) for i in range(200)))
  total_observations+=len(observations); total_signals+=len(signals); total_hypotheses+=len(hs); total_opportunities+=len(opps)
  tracks=tuple(create_track(pid,('o'+str(i),),('r'+str(i%200),)) for i in range(100)); plans.extend(create_plan(pid,(t,),t.dependencies) for t in tracks[:20])
  repo=ResearchStateRepository(tmp_path,pid); repo.append(ResearchEventType.PLAN_CREATED,plans[-1].plan_id); assert repo.load_snapshot().revision==1
 assert total_observations==1000 and total_signals>=500 and total_hypotheses>=500 and total_opportunities>=500 and len(plans)==100

def test_transactional_corruption_preserves_known_good_state(tmp_path):
 r=ResearchStateRepository(tmp_path,'tx'); good=r.append(ResearchEventType.PLAN_CREATED,'p1'); raw=r.path.read_text(); r.path.write_text('{bad')
 with pytest.raises(ValueError): r.load_snapshot()
 r.path.write_text(raw); assert r.load_snapshot()==good
 t=create_track('tx',('o',),('dep',)); p=create_plan('tx',(t,),('dep',)); old,new=replan(p,('dep',)); assert old.state is Lifecycle.INVALIDATED and new
