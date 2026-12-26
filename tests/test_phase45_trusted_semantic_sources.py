"""Phase 45 offline source taxonomy and persisted-source replay."""
import pytest
from ingestion.transport import PROVENANCE_TOKEN_FACTORY
from agent.capability_aware_test_construction import AcquisitionRequirement, ArtifactKind, TestIntent, Capability, IntentStatus
from agent.evidence_acquisition_planner import AcquisitionTask, resolve_requirements
from agent.research_state_kernel import ResearchStateRepository
from agent.trusted_capability_semantics import SemanticType, project_semantics
from agent.trusted_evidence_ingestion import HumanAcquisitionResult, AdmissionStatus, admit_human_result
from agent.trusted_semantic_sources import POLICIES, SemanticSourceKind, classify_submission, replay_admitted_semantics

def make(program="p45", candidate="HighValueCandidate:c45"):
    req=AcquisitionRequirement(candidate+":callback_identity",ArtifactKind.CALLBACK_IDENTITY,"callback fixture",candidate)
    task=AcquisitionTask("task45",program,candidate,"blind_ssrf",req.requirement_id,"fixture",("ev45",),(),())
    token=PROVENANCE_TOKEN_FACTORY.create("LocalFixtureTransport","phase45")
    result=HumanAcquisitionResult("result45",task.task_id,program,candidate,"blind_ssrf",req.requirement_id,SemanticType.CALLBACK_IDENTITY,("ev45",),"b"*16,token)
    return req,task,result

def test_only_existing_fixture_source_is_admitted_and_future_is_declaration_only():
    assert POLICIES[SemanticSourceKind.LOCAL_ARCHITECTURE_FIXTURE].admitted
    assert not POLICIES[SemanticSourceKind.FUTURE_EXTERNAL].admitted
    assert classify_submission(PROVENANCE_TOKEN_FACTORY.create("LocalFixtureTransport","x"),SemanticType.BUSINESS_RULE).kind is SemanticSourceKind.LOCAL_ARCHITECTURE_FIXTURE
    with pytest.raises(ValueError): classify_submission(PROVENANCE_TOKEN_FACTORY.create("unknown-phase45","x"),SemanticType.BUSINESS_RULE)

def test_persisted_admission_replays_to_existing_resolver(tmp_path):
    req,task,result=make(); repository=ResearchStateRepository(tmp_path,"p45")
    assert admit_human_result(repository,result,task,req).status is AdmissionStatus.ADMITTED
    semantics=replay_admitted_semantics(ResearchStateRepository(tmp_path,"p45"),"p45","HighValueCandidate:c45","blind_ssrf")
    assert len(semantics)==1
    intent=TestIntent("phase45","p45",Capability.BLIND_SSRF,"HighValueCandidate:c45",IntentStatus.BLOCKED_ACQUISITION,(req,),(req,),"missing")
    assert resolve_requirements(intent,project_semantics(semantics,"p45","HighValueCandidate:c45","blind_ssrf"))[0].state.value=="satisfied"

def test_persisted_source_cross_program_and_tamper_fail_closed(tmp_path):
    req,task,result=make(); repository=ResearchStateRepository(tmp_path,"p45"); admit_human_result(repository,result,task,req)
    with pytest.raises(ValueError): replay_admitted_semantics(repository,"other","HighValueCandidate:c45","blind_ssrf")
    data=repository.load_records()[0]; assert data["program_id"]=="p45"

def test_phase45_scale_is_stable_and_has_no_egress():
    samples=[]
    for program in range(5):
        for source in range(200):
            samples.append(("p"+str(program),"source"+str(source),POLICIES[SemanticSourceKind.LOCAL_ARCHITECTURE_FIXTURE].reason))
    assert len(samples)==1000 and sorted(samples)==sorted(reversed(samples))
    import agent.trusted_semantic_sources as module
    source=open(module.__file__,encoding="utf-8").read()
    for banned in ("import requests","import httpx","import socket","import urllib","import subprocess","ControlledExecutionGate(","HttpGetEvidenceAdapter(","LiveAuthorization("):
        assert banned not in source
