import json
import pytest
from agent.research_state_kernel import *

def test_durable_restart_replay_and_supersession(tmp_path):
 r=ResearchStateRepository(tmp_path,"p42"); a=r.append(ResearchEventType.DECISION_CREATED,"d1",("e1",)); r.append(ResearchEventType.PLAN_CREATED,"plan1"); b=r.append(ResearchEventType.PLAN_SUPERSEDED,"plan1")
 assert a.revision==1 and b.revision==3 and "plan1" not in ResearchStateRepository(tmp_path,"p42").load_snapshot().active_subjects
def test_forgery_corruption_and_cross_program_fail_closed(tmp_path):
 r=ResearchStateRepository(tmp_path,"p42"); r.append(ResearchEventType.DECISION_CREATED,"d1")
 d=json.loads(r.path.read_text()); d["events"][0]["subject_id"]="forged"; r.path.write_text(json.dumps(d))
 with pytest.raises(ValueError): r.load_snapshot()
 with pytest.raises(ValueError): replay("p42",(ResearchEvent.create("other",1,ResearchEventType.DECISION_CREATED,"d"),))
def test_replay_and_static_boundary(tmp_path):
 r=ResearchStateRepository(tmp_path,"p42"); r.append(ResearchEventType.REQUIREMENT_IDENTIFIED,"req1"); assert r.load_snapshot()==r.load_snapshot()
 import agent.research_state_kernel as m
 s=open(m.__file__).read()
 for x in ('import requests','import socket','import urllib','import subprocess','ControlledExecutionGate(','HttpGetEvidenceAdapter(','LiveAuthorization('): assert x not in s
