"""Phase 33 offline conversion-assessment adversarial tests."""
from __future__ import annotations

import unittest

from agent.highvalue_planner import (
    EvidenceProvenance, HighValueCapability, HighValueCandidate, HighValuePlan,
)
from agent.highvalue_testcase_conversion import (
    HighValueConversionBlocker, HighValueConversionStatus,
    assess_highvalue_candidate_conversion,
)
from agent.workflow_orchestration import WorkflowOrchestrator
from models.program import Program
from models.scope import Scope, ScopeAsset


PROGRAM = "phase33-program"


def _program():
    return Program(PROGRAM, "Phase 33", Scope(
        program_id=PROGRAM, in_scope=[ScopeAsset(value="example.test")]))


def _workflow():
    return WorkflowOrchestrator().create_workflow(
        _program(), generate_recommendation=False, run_analysis=False)


def _candidate(**changes):
    values = dict(
        candidate_id="hv-phase33", program_id=PROGRAM,
        capability=HighValueCapability.PARAMETER_POLLUTION,
        target_reference="https://api.example.test/recorded",
        evidence_references=("recorded:url-33",), reason="offline candidate",
        required_authorization="none", authorization_details=(),
        execution_route="http_get_evidence_check", expected_request_count=1,
        invalidation_conditions=("scope loss",),
        provenance_class=EvidenceProvenance.SIMULATED_OFFLINE,
    )
    values.update(changes)
    return HighValueCandidate(**values)


def _plan(*items):
    return HighValuePlan("bbh-highvalue-v1", PROGRAM, tuple(items))


class TestPhase33ConversionAssessment(unittest.TestCase):
    def test_every_highvalue_capability_is_explicitly_non_convertible(self):
        workflow = _workflow()
        for capability in HighValueCapability:
            with self.subTest(capability=capability.value):
                candidate = _candidate(capability=capability,
                                       candidate_id="hv-" + capability.value)
                result = assess_highvalue_candidate_conversion(
                    candidate, workflow, _plan(candidate))
                self.assertEqual(result.status,
                                 HighValueConversionStatus.NOT_CONVERTIBLE_YET)
                self.assertIsNone(result.test_case_id)
                self.assertEqual(result.required_binding,
                                 "HighValueCandidate:" + candidate.candidate_id)

    def test_replay_is_byte_stable_and_never_creates_a_test_case(self):
        workflow, candidate = _workflow(), _candidate()
        first = assess_highvalue_candidate_conversion(candidate, workflow, _plan(candidate))
        second = assess_highvalue_candidate_conversion(candidate, workflow, _plan(candidate))
        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertIsNone(first.test_case_id)

    def test_cross_program_candidate_or_plan_is_blocked(self):
        workflow = _workflow()
        candidate = _candidate(program_id="other")
        result = assess_highvalue_candidate_conversion(candidate, workflow,
                                                       HighValuePlan("v", "other", (candidate,)))
        self.assertEqual(result.blocker, HighValueConversionBlocker.MISMATCHED_PROGRAM)

    def test_stale_or_same_id_different_candidate_is_blocked(self):
        workflow, candidate = _workflow(), _candidate()
        replacement = _candidate(reason="changed evidence meaning")
        result = assess_highvalue_candidate_conversion(candidate, workflow, _plan(replacement))
        self.assertEqual(result.status, HighValueConversionStatus.BLOCKED)
        self.assertEqual(result.blocker, HighValueConversionBlocker.STALE_CANDIDATE)

    def test_duplicate_candidate_identity_is_blocked(self):
        workflow, candidate = _workflow(), _candidate()
        duplicate = _candidate(reason="duplicate identity")
        result = assess_highvalue_candidate_conversion(candidate, workflow,
                                                       _plan(candidate, duplicate))
        self.assertEqual(result.blocker, HighValueConversionBlocker.DUPLICATE_CANDIDATE_ID)

    def test_missing_evidence_and_non_simulated_provenance_are_blocked(self):
        workflow = _workflow()
        no_evidence = _candidate(evidence_references=())
        result = assess_highvalue_candidate_conversion(no_evidence, workflow, _plan(no_evidence))
        self.assertEqual(result.blocker, HighValueConversionBlocker.MISSING_EVIDENCE)
        non_simulated = _candidate(provenance_class=EvidenceProvenance.LIVE_REAL)
        result = assess_highvalue_candidate_conversion(non_simulated, workflow,
                                                       _plan(non_simulated))
        self.assertEqual(result.blocker, HighValueConversionBlocker.UNSUPPORTED_PROVENANCE)

    def test_type_confusion_and_standard_artifact_borrowing_are_rejected(self):
        workflow, candidate = _workflow(), _candidate()
        with self.assertRaises(TypeError):
            assess_highvalue_candidate_conversion("not-a-highvalue-candidate", workflow,
                                                  _plan(candidate))
        with self.assertRaises(TypeError):
            assess_highvalue_candidate_conversion(candidate, workflow, "not-a-plan")


class TestPhase33StaticBoundary(unittest.TestCase):
    def test_conversion_module_has_no_network_credentials_or_execution_surface(self):
        import agent.highvalue_testcase_conversion as module
        source = open(module.__file__, encoding="utf-8").read()
        for banned in (
            "import requests", "import httpx", "import socket", "import urllib",
            "subprocess", "os.system", "LiveAuthorization(",
            "ControlledExecutionGate(", "HttpGetEvidenceAdapter(",
            "PROVENANCE_TOKEN_FACTORY", "credential_resolution",
        ):
            self.assertNotIn(banned, source)

