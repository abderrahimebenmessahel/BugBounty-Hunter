"""Phase 46 preflight is offline, deterministic, and non-authorizing."""
from dataclasses import replace
import unittest
from pathlib import Path

from agent.capability_aware_test_construction import Capability, build_existing_observation_intent
from agent.operator_mission_selection import CandidateMission
from agent.real_world_validation_preflight import (
    PHASE31_ROUTE, MissionPackage, PreflightReason, PreflightStatus, evaluate_mission_preflight)
from agent.research_state_kernel import ResearchEventType, ResearchStateRepository
from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
from agent.controlled_execution import ControlledOperationCategory
from agent.research_planning import EvidenceReference, EvidenceType
from models.program import Program
from models.scope import Scope, ScopeAsset

P="preflight-program"; URL="https://api.example.test/allowed"
def program(): return Program(program_id=P,name="Preflight",scope=Scope(program_id=P,in_scope=[ScopeAsset(value="example.test")]))
def candidate(): return CandidateMission("candidate-46",P,"Preflight",URL,"api.example.test","/allowed",("example.test",),"excessive_data_exposure_analysis","recorded",1,"none",(),source_candidate_id="candidate-46",evidence_references=("evidence-46",))
def _case(): return SecurityTestCase("tc-46",P,"hyp-46",operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,test_parameters={"check_type":"http_get_evidence","target_url":URL},authorized_scope_summary="https://api.example.test",evidence_references=[EvidenceReference(EvidenceType.SOURCE_FACT,"url",URL,P,"fixture")],validation_status=TestCaseValidationStatus.VALID,provenance_notes="Observation:candidate-46")
def package(tmp):
    repo=ResearchStateRepository(Path(tmp),P); snap=repo.append(ResearchEventType.CHECKPOINTED,"candidate-46",("evidence-46",))
    tc=_case(); intent=build_existing_observation_intent(P,Capability.EXCESSIVE_DATA_EXPOSURE,"candidate-46",tc)
    return repo,MissionPackage.create("mission-46",program(),candidate(),intent,tc,URL,"auth-ref",200,"approval-ref",("prov-46",),snap,snap.revision)
def rebuilt(pkg, **changes):
    values={name:getattr(pkg,name) for name in ("mission_id","program","candidate","intent","test_case","target_url","authorization_reference","authorization_expiration_epoch","operator_approval_reference","provenance_references","durable_snapshot","durable_state_revision","phase31_route")}; values.update(changes)
    return MissionPackage.create(**values)

class TestRealWorldPreflight(unittest.TestCase):
    def check(self,pkg,repo): return evaluate_mission_preflight(pkg,repo,100)
    def test_complete_package_is_ready_but_not_authorized(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            repo,pkg=package(d); result=self.check(pkg,repo)
            self.assertIs(result.status,PreflightStatus.READY_FOR_OPERATOR_APPROVAL); self.assertFalse(result.execution_authorized)
            self.assertIn("not authorized",result.to_markdown())
    def test_replay_is_identical(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            repo,pkg=package(d); self.assertEqual(self.check(pkg,repo).to_dict(),self.check(pkg,repo).to_dict())
    def test_missing_authorization_approval_evidence_provenance_or_semantics_blocks(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            repo,pkg=package(d)
            cases=((replace(pkg,authorization_reference=""),PreflightReason.AUTHORIZATION_MISSING),(replace(pkg,operator_approval_reference=""),PreflightReason.OPERATOR_APPROVAL_MISSING),(replace(pkg,test_case=replace(pkg.test_case,evidence_references=[])),PreflightReason.EVIDENCE_MISSING),(replace(pkg,provenance_references=()),PreflightReason.FINGERPRINT_STALE),(replace(pkg,test_case=replace(pkg.test_case,provenance_notes="")),PreflightReason.SEMANTICS_INCOMPLETE))
            for altered,reason in cases:
                with self.subTest(reason=reason): self.assertIn(reason,self.check(altered,repo).reasons)
    def test_scope_identity_route_state_and_secret_attacks_block(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            repo,pkg=package(d)
            cases=((rebuilt(pkg,target_url="https://outside.example/allowed"),PreflightReason.TARGET_NOT_EXPLICIT),(rebuilt(pkg,phase31_route="alternate"),PreflightReason.PHASE31_ROUTE_INVALID),(rebuilt(pkg,durable_state_revision=99),PreflightReason.STATE_REVISION_MISMATCH),(rebuilt(pkg,authorization_reference="Bearer secret"),PreflightReason.SECRET_MATERIAL))
            for altered,reason in cases:
                with self.subTest(reason=reason): self.assertIn(reason,self.check(altered,repo).reasons)
    def test_duplicate_and_corrupted_state_block(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            repo,pkg=package(d); self.assertIn(PreflightReason.DUPLICATE_MISSION_IDENTITY,evaluate_mission_preflight(pkg,repo,100,(pkg.mission_id,)).reasons)
            repo.path.write_text("not json",encoding="utf-8"); self.assertIn(PreflightReason.DURABLE_STATE_INVALID,self.check(pkg,repo).reasons)
    def test_static_boundary_has_no_egress_or_execution(self):
        import agent.real_world_validation_preflight as module
        source=open(module.__file__,encoding="utf-8").read()
        for banned in ("import requests","import httpx","import socket","import urllib","subprocess","LiveAuthorization(","ControlledExecutionGate(","HttpGetEvidenceAdapter("):
            self.assertNotIn(banned,source)
