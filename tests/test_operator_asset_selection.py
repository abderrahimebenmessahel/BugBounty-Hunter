import pytest
from agent.operator_asset_selection import list_persisted_programs,present_scope,select_asset,selection_readiness
from agent.research_state_kernel import ResearchStateRepository
from agent.workflow_orchestration import ResearchWorkflow
from models.program import Program
from models.scope import Scope,ScopeAsset

def program(pid="p47"):
    return Program(program_id=pid,name="Example",platform="hackerone",scope=Scope(program_id=pid,in_scope=[ScopeAsset(value="https://safe.example/known"),ScopeAsset(value="api.safe.example")]))
def workflow(p): return ResearchWorkflow(program_id=p.program_id,program=p)

def test_listing_scope_and_explicit_selection_persist(tmp_path):
    p=program(); w=workflow(p); listed=list_persisted_programs((w,)); assert listed[0].program_id=="p47" and listed[0].in_scope_count==2
    scope=present_scope(p,w.workflow_id); assert next(item for item in scope if item["asset_value"]=="https://safe.example/known")["path"]=="/known"
    selected=select_asset(ResearchStateRepository(tmp_path,"p47"),p,w.workflow_id,"https://safe.example/known","operator", "/known")
    assert selected.exact_path=="/known" and not selected.execution_authorized
    assert selection_readiness(w,selected)["next_required_legitimate_artifact"].startswith("target-specific")

def test_cross_program_out_of_scope_path_and_duplicate_fail_closed(tmp_path):
    p=program(); w=workflow(p); r=ResearchStateRepository(tmp_path,"p47")
    with pytest.raises(ValueError): select_asset(r,p,w.workflow_id,"outside.example","operator")
    with pytest.raises(ValueError): select_asset(r,p,w.workflow_id,"api.safe.example","operator","/invented")
    selection=select_asset(r,p,w.workflow_id,"api.safe.example","operator")
    with pytest.raises(ValueError): select_asset(r,p,w.workflow_id,"api.safe.example","operator")
    with pytest.raises(ValueError): selection_readiness(workflow(program("other")),selection)

def test_static_boundary_has_no_egress_or_authority():
    import agent.operator_asset_selection as module
    source=open(module.__file__,encoding="utf-8").read()
    for banned in ("import requests","import httpx","import socket","import urllib","import subprocess","LiveAuthorization(","ControlledExecutionGate(","HttpGetEvidenceAdapter("):
        assert banned not in source
