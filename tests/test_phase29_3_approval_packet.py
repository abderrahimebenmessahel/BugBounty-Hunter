"""Phase 29.3 — Human Approval Packet tests.

All offline. Covers the 15 required tests from the Phase 29.3 directive
plus boundary cases.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from ingestion.transport import PROVENANCE_TOKEN_FACTORY

# Explicit profile imports for deterministic registry state
from agent import xss_reflection_profile  # noqa: F401
from agent import sqli_error_based_profile  # noqa: F401
from agent import ssrf_profile  # noqa: F401
from agent import path_traversal_profile  # noqa: F401
from agent import cors_profile  # noqa: F401
from agent import excessive_data_exposure_profile  # noqa: F401
from agent import jwt_session_profile  # noqa: F401

from agent.approval_packet import (
    ApprovalPacket, ApprovalPacketError, PACKET_SCHEMA_VERSION,
    build_approval_packet)
from agent.hunting_planner import (
    HuntingCandidate, RequiredAuthorization, plan_hunting_candidates)
from agent.workflow_orchestration import (
    WorkflowOrchestrator, WorkflowState)
from agent.controlled_evidence import ControlledEvidenceExecutor
from agent.parameter_artifact import (
    DiscoveredParameter, ParameterDiscoveryResult, ParameterLocation,
    ParameterDiscoverySource, generate_parameter_id)
from agent.research_planning import EvidenceReference, EvidenceType
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.controlled_execution import ControlledOperationCategory
from models.program import Program, Platform
from models.scope import Scope, ScopeAsset

PROGRAM = "p293"
BCRYPT = "$2b$12$" + "a" * 53


def make_program(program_id=PROGRAM, in_scope=("example.test",)) -> Program:
    return Program(
        program_id=program_id, name="P293", platform=Platform.BUGCROWD,
        scope=Scope(program_id=program_id,
                    in_scope=[ScopeAsset(value=a) for a in in_scope]))


def make_workflow(program=None, state=WorkflowState.EVIDENCE_COLLECTED) -> tuple:
    o = WorkflowOrchestrator(
        evidence_executor=ControlledEvidenceExecutor(adapters=[]))
    program = program or make_program()
    token = PROVENANCE_TOKEN_FACTORY.create(
        "HttpBugcrowdTransport", f"p293-{program.program_id}")
    wf = o.create_workflow(
        program, generate_recommendation=False, run_analysis=False,
        provenance_token=token)
    if state != WorkflowState.CREATED:
        wf = o._with_workflow_updates(wf, state=state)
    return o, wf


def make_param(name, loc=ParameterLocation.QUERY, program_id=PROGRAM,
               url="https://example.test/x?id=abc123") -> DiscoveredParameter:
    return DiscoveredParameter(
        parameter_id=generate_parameter_id(program_id, url, name, loc, "res-1"),
        program_id=program_id, parameter_name=name, location=loc,
        source_url=url,
        discovery_source=ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
        source_evidence_id="res-1", confidence=0.8)


def workflow_with_candidates(program_id=PROGRAM):
    """Real workflow + planner output (id + url params → IDOR/SQLi/SSRF)."""
    orchestrator, wf = make_workflow(
        program=make_program(program_id,
                             in_scope=("example.test",) if program_id == PROGRAM
                             else ("b.test",)))
    pdr = ParameterDiscoveryResult(
        result_id="pdr-293", controlled_request_id="req-293",
        bounded_plan_id="bp-293", program_id=program_id,
        discovered_parameters=[
            make_param("id", program_id=program_id),
            make_param("url", program_id=program_id),
        ])
    wf = orchestrator._with_workflow_updates(
        wf, state=WorkflowState.EVIDENCE_COLLECTED,
        parameter_discovery_results={program_id: pdr})
    plan = plan_hunting_candidates(wf)
    return orchestrator, wf, plan


def construct_candidate(**overrides) -> HuntingCandidate:
    fields = dict(
        candidate_id="hc-test", program_id=PROGRAM, category="idor",
        capability="idor_differential", target_reference="https://example.test/x",
        evidence_references=("parameter:pid", "evidence_result:res-1"),
        reason="test reason",
        required_authorization=RequiredAuthorization.TEST_ACCOUNTS_PAIR,
        authorization_details=("two accounts",),
        execution_route="differential_dispatch",
        expected_request_count=2, invalidation_conditions=("inv",))
    fields.update(overrides)
    return HuntingCandidate(**fields)


# ===========================================================================
# DTO / determinism
# ===========================================================================

class TestPacketDTODeterminism(unittest.TestCase):
    def test_01_frozen_dto(self):
        _, wf, plan = workflow_with_candidates()
        pkt = build_approval_packet(plan.candidates[0], wf)
        with self.assertRaises(Exception):
            pkt.packet_id = "mutated"

    def test_02_explicit_typed_fields(self):
        _, wf, plan = workflow_with_candidates()
        pkt = build_approval_packet(plan.candidates[0], wf)
        self.assertEqual(pkt.schema_version, PACKET_SCHEMA_VERSION)
        self.assertIsInstance(pkt.evidence_references, tuple)
        self.assertIsInstance(pkt.category_confirmable, bool)
        self.assertIs(pkt.human_approval_required, True)

    def test_03_deterministic_packet_identity(self):
        _, wf, plan = workflow_with_candidates()
        p1 = build_approval_packet(plan.candidates[0], wf)
        p2 = build_approval_packet(plan.candidates[0], wf)
        self.assertEqual(p1.packet_id, p2.packet_id)
        self.assertTrue(p1.packet_id.startswith("pkt-"))

    def test_04_deterministic_rendering(self):
        _, wf, plan = workflow_with_candidates()
        p1 = build_approval_packet(plan.candidates[0], wf)
        p2 = build_approval_packet(plan.candidates[0], wf)
        self.assertEqual(p1.to_json(), p2.to_json())
        self.assertEqual(p1.to_markdown(), p2.to_markdown())

    def test_no_timestamps_or_randomness(self):
        _, wf, plan = workflow_with_candidates()
        pkt = build_approval_packet(plan.candidates[0], wf)
        blob = json.dumps(pkt.to_dict())
        for banned in ("timestamp", "generated_at", "uuid", "random", "now"):
            self.assertNotIn(banned, blob)


# ===========================================================================
# Content correctness
# ===========================================================================

class TestPacketContent(unittest.TestCase):
    def test_packet_communicates_all_directive_fields(self):
        _, wf, plan = workflow_with_candidates()
        pkt = build_approval_packet(plan.candidates[0], wf)
        d = pkt.to_dict()
        for field in ("candidate_id", "program_id", "target_reference",
                      "category", "capability", "evidence_references",
                      "reason", "required_authorization",
                      "authorization_details", "execution_route",
                      "expected_request_count", "invalidation_conditions",
                      "human_approval_required", "category_confirmable",
                      "confirmation_note", "safety_restrictions"):
            self.assertIn(field, d)
        md = pkt.to_markdown()
        self.assertIn("HUMAN APPROVAL REQUIRED", md)
        self.assertIn("Confirmation semantics", md)
        self.assertIn("Safety restrictions", md)
        self.assertIn("Invalidation conditions", md)

    def test_05_urls_sanitized(self):
        """A secret-shaped query param in the target cannot survive into
        the packet (planner sanitizes; packet re-checks)."""
        c = construct_candidate(
            target_reference="https://example.test/x?token=secretvalue123")
        _, wf = make_workflow()
        pkt = build_approval_packet(c, wf)
        self.assertNotIn("secretvalue123", pkt.to_json())
        self.assertIn("token=[REDACTED]", pkt.to_json())

    def test_06_no_credential_leakage(self):
        _, wf, plan = workflow_with_candidates()
        blob = json.dumps([build_approval_packet(c, wf).to_dict()
                           for c in plan.candidates])
        for banned in ("Bearer ", "Authorization:", "password=", "AKIA",
                       "sk_live", BCRYPT):
            self.assertNotIn(banned, blob)

    def test_07_no_raw_sensitive_evidence(self):
        """Evidence references are structured IDs; no body content."""
        _, wf, plan = workflow_with_candidates()
        for c in plan.candidates:
            pkt = build_approval_packet(c, wf)
            for ref in pkt.evidence_references:
                self.assertTrue(
                    ref.startswith(("parameter:", "evidence_result:",
                                    "source_fact:")),
                    f"unstructured evidence reference: {ref}")

    def test_08_correct_authorization_metadata(self):
        _, wf, plan = workflow_with_candidates()
        by_cat = {c.category: c for c in plan.candidates}
        idor_pkt = build_approval_packet(by_cat["idor"], wf)
        self.assertEqual(idor_pkt.required_authorization, "test_accounts_pair")
        ssrf_pkt = build_approval_packet(by_cat["server_side_request_forgery"], wf)
        self.assertEqual(ssrf_pkt.required_authorization, "authorized_test_input")
        sqli_pkt = build_approval_packet(by_cat["potential_sqli_indicator"], wf)
        self.assertEqual(sqli_pkt.required_authorization, "none")

    def test_09_correct_confirmation_semantics_from_policy(self):
        _, wf, plan = workflow_with_candidates()
        from agent.trust_gate import DEFAULT_CONFIRMATION_TRUST_POLICY
        for c in plan.candidates:
            pkt = build_approval_packet(c, wf)
            self.assertEqual(
                pkt.category_confirmable,
                DEFAULT_CONFIRMATION_TRUST_POLICY.is_confirmable(c.category))

    def test_10_idor_remains_non_confirmable(self):
        _, wf, plan = workflow_with_candidates()
        by_cat = {c.category: c for c in plan.candidates}
        pkt = build_approval_packet(by_cat["idor"], wf)
        self.assertFalse(pkt.category_confirmable)
        self.assertIn("is_confirmable() == False", pkt.confirmation_note)
        self.assertIn("POTENTIAL", pkt.confirmation_note)
        # Markdown also states the ceiling
        self.assertIn("POTENTIAL", pkt.to_markdown())

    def test_confirmable_category_states_approval_not_confirmation(self):
        from agent.trust_gate import DEFAULT_CONFIRMATION_TRUST_POLICY
        confirmable_cat = next(
            cat for cat in ("missing_security_header", "information_disclosure")
            if DEFAULT_CONFIRMATION_TRUST_POLICY.is_confirmable(cat))
        c = construct_candidate(category=confirmable_cat,
                                capability="some_profile",
                                required_authorization=RequiredAuthorization.NONE)
        _, wf = make_workflow()
        pkt = build_approval_packet(c, wf)
        self.assertTrue(pkt.category_confirmable)
        self.assertIn("NOT confirmation", pkt.confirmation_note)


# ===========================================================================
# Purity / isolation / determinism across restart
# ===========================================================================

class TestPacketPurityAndIsolation(unittest.TestCase):
    def test_11_packet_does_not_mutate_workflow(self):
        orchestrator, wf, plan = workflow_with_candidates()
        state_before = wf.state
        tasks_before = len(wf.research_tasks)
        pdr_before = len(wf.parameter_discovery_results[PROGRAM]
                         .discovered_parameters)
        for c in plan.candidates:
            build_approval_packet(c, wf)
        self.assertEqual(wf.state, state_before)
        self.assertEqual(len(wf.research_tasks), tasks_before)
        self.assertEqual(len(wf.parameter_discovery_results[PROGRAM]
                            .discovered_parameters), pdr_before)

    def test_12_cross_program_isolation(self):
        """A program-A candidate cannot produce a packet in a program-B
        workflow."""
        _, wf_b, _ = workflow_with_candidates()  # program p293
        foreign = construct_candidate(program_id="prog-other")
        with self.assertRaises(ApprovalPacketError):
            build_approval_packet(foreign, wf_b)

    def test_13_invalidation_conditions_preserved(self):
        _, wf, plan = workflow_with_candidates()
        for c in plan.candidates:
            pkt = build_approval_packet(c, wf)
            self.assertEqual(pkt.invalidation_conditions,
                             c.invalidation_conditions)

    def test_14_restart_determinism(self):
        import tempfile
        from state.workflow_repository import WorkflowRepository
        orchestrator, wf, plan = workflow_with_candidates()
        before = [build_approval_packet(c, wf).to_dict()
                  for c in plan.candidates]
        with tempfile.TemporaryDirectory() as tmp:
            repo = WorkflowRepository(Path(tmp))
            repo.create(wf)
            reloaded = repo.get(wf.workflow_id)
            after = [build_approval_packet(c, reloaded).to_dict()
                     for c in plan.candidates]
        self.assertEqual(before, after)

    def test_packet_id_excludes_workflow_id(self):
        """Packet identity is content-based; a different workflow_id with
        identical candidate/program context yields the same packet_id."""
        c = construct_candidate()
        _, wf1 = make_workflow()
        _, wf2 = make_workflow()
        self.assertNotEqual(wf1.workflow_id, wf2.workflow_id)
        self.assertEqual(build_approval_packet(c, wf1).packet_id,
                         build_approval_packet(c, wf2).packet_id)


# ===========================================================================
# Structural boundaries
# ===========================================================================

class TestStructuralBoundaries(unittest.TestCase):
    def test_no_second_approval_or_authorization_system(self):
        import agent.approval_packet as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("class AuthorizationGate", "class ScopeValidator",
                       "class ConfirmationTrustPolicy",
                       "approve_security_test_case", "record_human_decision",
                       ".approve(", ".authorize(", "import requests",
                       "import socket", "urlopen"):
            self.assertNotIn(banned, src)

    def test_rejects_non_candidate_and_non_workflow(self):
        _, wf, _ = workflow_with_candidates()
        with self.assertRaises(ApprovalPacketError):
            build_approval_packet({"candidate_id": "x"}, wf)
        with self.assertRaises(ApprovalPacketError):
            build_approval_packet(None, wf)
        with self.assertRaises(ApprovalPacketError):
            build_approval_packet(construct_candidate(), {"state": "assessed"})

    def test_idor_packet_carries_differential_restrictions(self):
        c = construct_candidate()
        _, wf = make_workflow()
        pkt = build_approval_packet(c, wf)
        self.assertIn("SingleSessionPairBudget",
                      " ".join(pkt.safety_restrictions))
        self.assertIn("differential", " ".join(pkt.safety_restrictions))
        self.assertNotIn("Maximum one HTTP GET request per approved task",
                         " ".join(pkt.safety_restrictions))

    def test_generic_packet_carries_canonical_restrictions(self):
        c = construct_candidate(
            category="potential_sqli_indicator", capability="sqli_error_based",
            required_authorization=RequiredAuthorization.NONE,
            authorization_details=("markers",),
            execution_route="http_get_evidence_check",
            expected_request_count=1)
        _, wf = make_workflow()
        pkt = build_approval_packet(c, wf)
        self.assertIn("Maximum one HTTP GET request per approved task",
                      " ".join(pkt.safety_restrictions))

    def test_workflow_state_is_context_only(self):
        """workflow_state is recorded as context; it grants nothing."""
        _, wf, plan = workflow_with_candidates()
        pkt = build_approval_packet(plan.candidates[0], wf)
        self.assertEqual(pkt.workflow_state, WorkflowState.EVIDENCE_COLLECTED.value)
        self.assertIs(pkt.human_approval_required, True)


if __name__ == "__main__":
    unittest.main()
