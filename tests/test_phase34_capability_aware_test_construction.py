"""Phase 34 adversarial offline tests; no network or live authority."""
from __future__ import annotations

import unittest

from agent.capability_aware_test_construction import (
    ArtifactKind, Capability, IntentStatus, TrustedArtifact,
    build_existing_observation_intent, build_highvalue_test_intent,
    build_idor_intent, plan_evidence_acquisition,
)
from agent.controlled_execution import ControlledOperationCategory
from agent.highvalue_planner import EvidenceProvenance, HighValueCandidate, HighValueCapability, HighValuePlan
from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
from agent.workflow_orchestration import WorkflowOrchestrator
from models.program import Program
from models.scope import Scope, ScopeAsset

PROGRAM = "phase34-program"

def workflow():
    program = Program(PROGRAM, "Phase 34", Scope(PROGRAM, [ScopeAsset(value="example.test")]))
    return WorkflowOrchestrator().create_workflow(program, generate_recommendation=False, run_analysis=False)

def candidate(**changes):
    values = dict(candidate_id="hv-phase34", program_id=PROGRAM, capability=HighValueCapability.BLIND_SSRF,
        target_reference="https://api.example.test/recorded", evidence_references=("recorded:1",),
        reason="recorded observation", required_authorization="none", authorization_details=(),
        execution_route="none", expected_request_count=1, invalidation_conditions=(),
        provenance_class=EvidenceProvenance.SIMULATED_OFFLINE)
    values.update(changes)
    return HighValueCandidate(**values)

class TestPhase34Construction(unittest.TestCase):
    def test_missing_artifacts_become_explicit_acquisition_requirements(self):
        item, wf = candidate(), workflow()
        result = build_highvalue_test_intent(item, wf, HighValuePlan("v", PROGRAM, (item,)))
        self.assertEqual(result.status, IntentStatus.BLOCKED_ACQUISITION)
        self.assertEqual(result.source_binding, "HighValueCandidate:hv-phase34")
        self.assertEqual([r.kind for r in plan_evidence_acquisition(result)],
                         [ArtifactKind.AUTHORIZED_MUTATION_INPUT, ArtifactKind.CALLBACK_IDENTITY])

    def test_all_artifacts_do_not_fabricate_missing_testcase_semantics(self):
        item, wf = candidate(), workflow()
        binding = "HighValueCandidate:hv-phase34"
        artifacts = (TrustedArtifact("a", PROGRAM, ArtifactKind.AUTHORIZED_MUTATION_INPUT, binding, "record:a"),
                     TrustedArtifact("b", PROGRAM, ArtifactKind.CALLBACK_IDENTITY, binding, "record:b"))
        result = build_highvalue_test_intent(item, wf, HighValuePlan("v", PROGRAM, (item,)), artifacts)
        self.assertEqual(result.status, IntentStatus.NOT_CONVERTIBLE_YET)
        self.assertIsNone(result.existing_test_case)

    def test_standard_or_cross_program_artifacts_cannot_borrow_highvalue_binding(self):
        item, wf = candidate(), workflow()
        artifact = TrustedArtifact("a", "other", ArtifactKind.AUTHORIZED_MUTATION_INPUT,
                                   "HuntingCandidate:standard", "record:a")
        result = build_highvalue_test_intent(item, wf, HighValuePlan("v", PROGRAM, (item,)), (artifact,))
        self.assertEqual(result.status, IntentStatus.BLOCKED_ACQUISITION)
        self.assertEqual(len(result.missing_requirements), 2)

    def test_stale_identity_stops_before_artifact_resolution(self):
        item, wf = candidate(), workflow()
        stale = candidate(reason="changed")
        result = build_highvalue_test_intent(item, wf, HighValuePlan("v", PROGRAM, (stale,)))
        self.assertEqual(result.status, IntentStatus.BLOCKED_ACQUISITION)
        self.assertIn("differs", result.blocked_reason)

    def test_idor_remains_differential_only_after_all_prerequisites(self):
        binding = "Observation:idor-1"
        artifacts = tuple(TrustedArtifact(str(i), PROGRAM, kind, binding, f"record:{i}") for i, kind in enumerate(
            (ArtifactKind.PRINCIPAL_PAIR, ArtifactKind.RESOURCE_BINDING, ArtifactKind.DIFFERENTIAL_CONTEXT)))
        result = build_idor_intent(PROGRAM, "idor-1", artifacts)
        self.assertEqual(result.status, IntentStatus.DIFFERENTIAL_ONLY)
        self.assertIsNone(result.existing_test_case)

    def test_ede_existing_case_requires_exact_observation_provenance(self):
        tc = SecurityTestCase("tc-34", PROGRAM, "h-34", ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
                              validation_status=TestCaseValidationStatus.VALID,
                              provenance_notes="Observation:ede-1")
        good = build_existing_observation_intent(PROGRAM, Capability.EXCESSIVE_DATA_EXPOSURE, "ede-1", tc)
        bad = build_existing_observation_intent(PROGRAM, Capability.EXCESSIVE_DATA_EXPOSURE, "ede-2", tc)
        self.assertEqual(good.status, IntentStatus.ELIGIBLE_EXISTING_TEST_CASE)
        self.assertIs(good.existing_test_case, tc)
        self.assertEqual(bad.status, IntentStatus.BLOCKED_ACQUISITION)

    def test_deterministic_replay_and_capability_coverage(self):
        item, wf = candidate(), workflow()
        plan = HighValuePlan("v", PROGRAM, (item,))
        self.assertEqual(build_highvalue_test_intent(item, wf, plan).to_dict(), build_highvalue_test_intent(item, wf, plan).to_dict())
        self.assertEqual({c.value for c in Capability}, {
            "mass_assignment", "bopla", "parameter_pollution", "business_logic", "race_condition",
            "privilege_escalation", "blind_ssrf", "graphql_mutation", "idor_bola",
            "excessive_data_exposure", "jwt_session", "api_schema"})

class TestPhase34StaticBoundary(unittest.TestCase):
    def test_module_has_no_network_or_execution_surface(self):
        import agent.capability_aware_test_construction as module
        source = open(module.__file__, encoding="utf-8").read()
        for banned in ("import requests", "import httpx", "import socket", "import urllib", "subprocess",
                       "LiveAuthorization(", "ControlledExecutionGate(", "HttpGetEvidenceAdapter(",
                       "PROVENANCE_TOKEN_FACTORY", "credential_resolution"):
            self.assertNotIn(banned, source)
