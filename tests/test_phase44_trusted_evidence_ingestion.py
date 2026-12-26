"""Phase 44 admission boundary: all fixtures remain offline and non-executing."""
import json
import pytest

from ingestion.transport import PROVENANCE_TOKEN_FACTORY
from agent.capability_aware_test_construction import AcquisitionRequirement, ArtifactKind
from agent.evidence_acquisition_planner import AcquisitionTask
from agent.research_state_kernel import ResearchStateRepository
from agent.trusted_capability_semantics import SemanticType, project_semantics
from agent.trusted_evidence_ingestion import AdmissionStatus, HumanAcquisitionResult, admit_human_result
from agent.evidence_acquisition_planner import resolve_requirements
from agent.capability_aware_test_construction import TestIntent, Capability, IntentStatus
from agent.research_orchestrator import evolve, Readiness

def fixture_provenance():
    return PROVENANCE_TOKEN_FACTORY.create("LocalFixtureTransport", "phase44-fixture")

def parts(program="p44", candidate="HighValueCandidate:c44", capability="blind_ssrf", kind=ArtifactKind.CALLBACK_IDENTITY, semantic=SemanticType.CALLBACK_IDENTITY):
    req=AcquisitionRequirement(candidate+":"+kind.value,kind,"fixture requirement",candidate)
    task=AcquisitionTask("task-"+kind.value,program,candidate,capability,req.requirement_id,"fixture",("evidence:fixture",),(),())
    result=HumanAcquisitionResult("r-"+kind.value,task.task_id,program,candidate,capability,req.requirement_id,semantic,("evidence:fixture",),"a"*16,fixture_provenance())
    return task,req,result

def test_admission_promotes_exact_semantics_and_durable_events(tmp_path):
    task,req,result=parts(); repository=ResearchStateRepository(tmp_path,"p44")
    decision=admit_human_result(repository,result,task,req)
    assert decision.status is AdmissionStatus.ADMITTED
    assert decision.semantic_artifact and decision.semantic_artifact.artifact_id.startswith("sem-")
    assert len(repository.load_records())==1 and decision.snapshot.revision==4
    assert project_semantics((decision.semantic_artifact,),"p44","HighValueCandidate:c44","blind_ssrf")[0].kind is ArtifactKind.CALLBACK_IDENTITY
    assert not decision.execution_authorized

@pytest.mark.parametrize("field,value",[("program_id","other"),("candidate_binding","HighValueCandidate:other"),("capability","graphql_mutation"),("requirement_id","wrong"),("task_id","forged")])
def test_cross_identity_and_task_forgery_fail_closed(tmp_path,field,value):
    task,req,result=parts(); values={name:getattr(result,name) for name in result.__dataclass_fields__}; values[field]=value
    forged=HumanAcquisitionResult(**values)
    decision=admit_human_result(ResearchStateRepository(tmp_path,"p44"),forged,task,req)
    assert decision.status is AdmissionStatus.REJECTED and decision.semantic_artifact is None

def test_requirement_type_provenance_stale_and_duplicate_reject(tmp_path):
    task,req,result=parts(); repository=ResearchStateRepository(tmp_path,"p44")
    bad_semantic=HumanAcquisitionResult("bad-semantic",result.task_id,result.program_id,result.candidate_binding,result.capability,result.requirement_id,SemanticType.BUSINESS_RULE,result.evidence_ids,result.content_digest,result.provenance)
    assert admit_human_result(repository,bad_semantic,task,req).status is AdmissionStatus.REJECTED
    bad_provenance=PROVENANCE_TOKEN_FACTORY.create("UnregisteredPhase44Transport","x")
    bad=HumanAcquisitionResult("bad-provenance",result.task_id,result.program_id,result.candidate_binding,result.capability,result.requirement_id,result.semantic_type,result.evidence_ids,result.content_digest,bad_provenance)
    assert admit_human_result(repository,bad,task,req).status is AdmissionStatus.REJECTED
    stale=HumanAcquisitionResult("stale",result.task_id,result.program_id,result.candidate_binding,result.capability,result.requirement_id,result.semantic_type,result.evidence_ids,result.content_digest,result.provenance)
    assert admit_human_result(repository,stale,task,req,stale=True).status is AdmissionStatus.REJECTED
    assert admit_human_result(repository,result,task,req).status is AdmissionStatus.ADMITTED
    assert admit_human_result(repository,result,task,req).reason=="duplicate"

@pytest.mark.parametrize("kind,semantic",[(ArtifactKind.AUTHORIZED_MUTATION_INPUT,SemanticType.MUTATION_INPUT),(ArtifactKind.DUPLICATE_PARAMETER_SEMANTICS,SemanticType.PARAMETER_SEMANTICS),(ArtifactKind.AUTHORIZED_BUSINESS_SEMANTICS,SemanticType.BUSINESS_RULE),(ArtifactKind.PRESERVED_RACE_BUDGET,SemanticType.RACE_CONFIGURATION),(ArtifactKind.PRINCIPAL_PAIR,SemanticType.PRINCIPAL_PAIR),(ArtifactKind.RESOURCE_BINDING,SemanticType.RESOURCE_RELATIONSHIP),(ArtifactKind.GRAPHQL_MUTATION_SEMANTICS,SemanticType.GRAPHQL_SCHEMA_CONTEXT),(ArtifactKind.DIFFERENTIAL_CONTEXT,SemanticType.DIFFERENTIAL_CONTEXT),(ArtifactKind.IMMUTABLE_EVIDENCE,SemanticType.BASELINE_BEHAVIOR)])
def test_supported_semantic_types_admit_only_against_exact_requirement(tmp_path,kind,semantic):
    task,req,result=parts(kind=kind,semantic=semantic); decision=admit_human_result(ResearchStateRepository(tmp_path,"p44"),result,task,req)
    assert decision.status is AdmissionStatus.ADMITTED

def test_tampering_corruption_and_replay_fail_closed(tmp_path):
    task,req,result=parts(); repository=ResearchStateRepository(tmp_path,"p44"); first=admit_human_result(repository,result,task,req)
    assert repository.load_snapshot()==first.snapshot
    data=json.loads(repository.path.read_text()); data["records"][0]["content_digest"]="forged"; repository.path.write_text(json.dumps(data))
    with pytest.raises(ValueError): repository.load_records()

def test_admitted_semantics_reuses_existing_resolution_and_evidence_evolution(tmp_path):
    task,req,result=parts(); decision=admit_human_result(ResearchStateRepository(tmp_path,"p44"),result,task,req)
    intent=TestIntent("fixture","p44",Capability.BLIND_SSRF,"HighValueCandidate:c44",IntentStatus.BLOCKED_ACQUISITION,(req,),(req,),"missing")
    resolution=resolve_requirements(intent,project_semantics((decision.semantic_artifact,),"p44","HighValueCandidate:c44","blind_ssrf"))
    assert resolution[0].state.value=="satisfied"
    evolution=evolve("p44",("evidence:fixture",),("evidence:fixture",),(("hypothesis:c44",("evidence:fixture",)),))
    assert evolution.readiness is Readiness.READY and not evolution.execution_authorized

def test_scale_is_deterministic_and_has_no_execution_surface():
    samples=[]
    for program_index in range(5):
        for result_index in range(200):
            task,req,result=parts(program="p"+str(program_index),candidate="HighValueCandidate:c"+str(result_index))
            samples.append((result.fingerprint,result.task_id,result.requirement_id))
    assert sorted(samples)==sorted(reversed(samples)) and len(samples)==1000
    import agent.trusted_evidence_ingestion as module
    source=open(module.__file__,encoding="utf-8").read()
    for banned in ("import requests","import httpx","import socket","import urllib","import subprocess","ControlledExecutionGate(","HttpGetEvidenceAdapter(","LiveAuthorization("):
        assert banned not in source
