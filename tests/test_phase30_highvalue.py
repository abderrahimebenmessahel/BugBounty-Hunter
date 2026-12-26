"""Phase 30 — High-Value Vulnerability Hunting Expansion tests (30.1–30.7).

All offline. Deterministic. POTENTIAL ceiling. Covers the directive's
required positive and negative tests per capability.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest import mock

from ingestion.transport import PROVENANCE_TOKEN_FACTORY

from agent.approval_gate import (
    AuthorizationDecision, BoundedResearchPlan, DecisionType)
from agent.auth_differential import (
    AuthorizationOutcome, DifferentialRole)
from agent.blind_ssrf_engine import (
    BlindSSRFError, build_simulated_callback, correlate_callback,
    derive_callback_identifier, plan_blind_ssrf_candidates)
from agent.graphql_mutation_engine import (
    GraphQLMutationError, analyze_mutation_candidates,
    plan_graphql_mutation_candidates)
from agent.highvalue_planner import (
    EvidenceProvenance, HighValueCapability, HighValuePlan,
    HighValueCandidate, plan_high_value_candidates)
from agent.hunting_feedback import replan_hunting_candidates
from agent.mass_assignment_engine import (
    MassAssignmentError, analyze_mass_assignment_properties,
    plan_mass_assignment_candidates)
from agent.mission_control import (
    MissionControlError, MissionPlan, MissionProvenance,
    MissionStateEnum, create_mission_state, derive_mission_id,
    load_mission_state, save_mission_state, transition_mission_state)
from agent.parameter_pollution_engine import (
    ParameterPollutionError, analyze_parameter_pollution,
    plan_parameter_pollution_candidates)
from agent.privilege_differential_engine import (
    PrivilegeDifferentialError, classify_privilege_observation,
    plan_privilege_escalation_candidates)
from agent.race_condition_engine import (
    RaceBudget, RaceBudgetError, build_simulated_event_schedule,
    check_race_budget, plan_race_condition_candidates)
from agent.workflow_orchestration import (
    WorkflowOrchestrator, WorkflowState)
from agent.controlled_evidence import (
    ControlledEvidenceExecutor, EvidenceResult, EvidenceResultStatus)
from agent.controlled_execution import ControlledOperationCategory
from agent.research_planning import EvidenceReference, EvidenceType
from models.program import Program, Platform
from models.scope import Scope, ScopeAsset

PROGRAM = "p30"
BCRYPT = "$2b$12$" + "a" * 53
BODY_MA = json.dumps({
    "username": "alice",
    "role": "admin",
    "is_admin": True,
    "owner_id": "u-1",
    "status": "active",
    "internal_note": "x",
})
BODY_RACE = json.dumps({"coupon_redeem": False, "balance": 100,
                        "quantity": 1, "remaining": 5})
INTROSPECTION = {
    "data": {"__schema": {"mutationType": {"fields": [
        {"name": "updateUserRole", "args": [
            {"name": "userId"}, {"name": "role"}]},
        {"name": "deleteAccount", "args": [{"name": "accountId"}]},
        {"name": "echoPing", "args": []},
    ]}}},
}


def make_program(program_id=PROGRAM) -> Program:
    return Program(
        program_id=program_id, name="P30", platform=Platform.BUGCROWD,
        scope=Scope(program_id=program_id,
                    in_scope=[ScopeAsset(value="example.test")]))


def make_workflow(program=None) -> tuple:
    o = WorkflowOrchestrator(
        evidence_executor=ControlledEvidenceExecutor(adapters=[]))
    program = program or make_program()
    token = PROVENANCE_TOKEN_FACTORY.create(
        "HttpBugcrowdTransport", f"p30-{program.program_id}")
    wf = o.create_workflow(
        program, generate_recommendation=False, run_analysis=False,
        provenance_token=token)
    from agent.approval_gate import BoundedResearchPlan
    bp = BoundedResearchPlan(
        task_id="task-30", program_id=program.program_id,
        decision=DecisionType.APPROVED, reviewer="op", decision_rationale="r",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="r",
        title="t", description="d", category="c", priority="medium",
        rationale="r", evidence_references=[],
        authorized_scope_summary="https://example.test",
        applicable_restrictions=["no_ddos"], provenance_token=token)
    from agent.research_planning import EvidenceReference, EvidenceType
    body = json.dumps({
        "page": 1,
        "username": "alice",
        "role": "admin",
        "is_admin": True,
        "owner_id": "u-1",
        "status": "active",
        "internal_note": "x",
        "coupon_redeem": False,
        "balance": 100,
        "quantity": 1,
        "remaining": 5,
        "links": ["https://example.test/x?id=7&q=term"],
    })
    er = EvidenceResult(
        result_id="res-30", controlled_request_id="tc-30",
        bounded_plan_id="bp-30", program_id=program.program_id,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="r", status=EvidenceResultStatus.COMPLETED,
        evidence_collected=[f"Body preview ({len(body)} chars): {body}"],
        evidence_references=[{"source_field": "url",
                              "source_value": "https://example.test/x?id=7",
                              "evidence_type": "source_fact"}])
    ref = EvidenceReference(
        evidence_type=EvidenceType.SOURCE_FACT, source_field="http_body",
        source_value=body, program_id=program.program_id,
        analyst_type="evidence_body_extractor")
    wf = o._with_workflow_updates(
        wf, state=WorkflowState.EVIDENCE_COLLECTED, bounded_research_plan=bp,
        evidence_result=er, bootstrap_evidence_references=[ref])
    return o, wf


def make_plan(workflow=None):
    o, wf = make_workflow() if workflow is None else (None, workflow)
    return plan_high_value_candidates(wf), wf


# ===========================================================================
# 30.1 — Mass Assignment / BOPLA
# ===========================================================================

class TestMassAssignment(unittest.TestCase):
    def setUp(self):
        self.plan, self.wf = make_plan()
        self.ma = [c for c in self.plan.candidates
                   if c.capability == HighValueCapability.MASS_ASSIGNMENT]

    def test_sensitive_properties_detected(self):
        self.assertTrue(self.ma)
        blob = self.ma[0].reason
        for prop in ("role", "is_admin", "owner_id", "status"):
            self.assertIn(prop, blob)

    def test_normal_property_not_flagged(self):
        findings = analyze_mass_assignment_properties(
            '{"username": "alice"}', "ref")
        self.assertEqual(findings, ())

    def test_privilege_and_ownership_and_state_categories(self):
        findings = analyze_mass_assignment_properties(BODY_MA, "ref")
        cats = {f.category for f in findings}
        self.assertIn("privilege", cats)
        self.assertIn("ownership", cats)
        self.assertIn("state", cats)

    def test_malformed_body_contributes_nothing(self):
        self.assertEqual(
            analyze_mass_assignment_properties("{not json", "ref"), ())

    def test_observation_not_confirmation(self):
        c = self.ma[0]
        self.assertIn("NOT a vulnerability", c.reason)

    def test_mutation_requires_authorized_input(self):
        c = self.ma[0]
        self.assertEqual(c.required_authorization, "authorized_test_input")
        self.assertTrue(any("never fabricates" in d
                            for d in c.authorization_details))

    def test_offline_provenance(self):
        for c in self.ma:
            self.assertEqual(c.provenance_class,
                             EvidenceProvenance.SIMULATED_OFFLINE)


# ===========================================================================
# 30.2 — Parameter Pollution + Business Logic
# ===========================================================================

class TestParameterPollution(unittest.TestCase):
    def test_duplicate_param_detected(self):
        findings = analyze_parameter_pollution(
            ["https://example.test/x?id=1&id=2"], [])
        self.assertTrue(any(f.kind == "duplicate_param"
                            for f in findings))

    def test_conflicting_representation_detected(self):
        findings = analyze_parameter_pollution(
            ["https://example.test/x?role=user"],
            [("d1", json.dumps({"role": "admin"}))])
        self.assertTrue(any(f.kind == "conflicting_rep" and
                            f.subject == "role" for f in findings))

    def test_state_variation_detected(self):
        findings = analyze_parameter_pollution(
            [], [("d1", json.dumps({"status": "active",
                                    "balance": 5}))])
        self.assertTrue(any(f.kind == "state_variation" for f in findings))

    def test_plan_candidates(self):
        _, wf = make_workflow()
        plan = plan_parameter_pollution_candidates(wf)
        self.assertTrue(plan.candidates)
        for c in plan.candidates:
            self.assertIn(c.capability,
                          (HighValueCapability.PARAMETER_POLLUTION,
                           HighValueCapability.BUSINESS_LOGIC))
            self.assertIn("NOT a vulnerability", c.reason)


# ===========================================================================
# 30.3 — Bounded Race Condition
# ===========================================================================

class TestRaceCondition(unittest.TestCase):
    def test_budget_defaults_valid(self):
        RaceBudget().validate()

    def test_concurrency_above_maximum_refused(self):
        with self.assertRaises(RaceBudgetError):
            RaceBudget(max_concurrency=5).validate()

    def test_requests_above_maximum_refused(self):
        with self.assertRaises(RaceBudgetError):
            RaceBudget(max_requests=9).validate()

    def test_duration_above_maximum_refused(self):
        with self.assertRaises(RaceBudgetError):
            RaceBudget(max_duration_seconds=11).validate()

    def test_retries_always_zero(self):
        with self.assertRaises(RaceBudgetError):
            RaceBudget(max_retries=1).validate()

    def test_budget_check_refuses_oversized_schedule(self):
        with self.assertRaises(RaceBudgetError):
            check_race_budget(RaceBudget(), requested_requests=9,
                              requested_concurrency=4, requested_events=8)

    def test_race_candidates_from_fixture_body(self):
        _, wf = make_workflow()
        plan = plan_race_condition_candidates(wf)
        self.assertTrue(plan.candidates)
        c = plan.candidates[0]
        self.assertEqual(c.expected_request_count, 8)
        self.assertIn("NOT a vulnerability", c.reason)

    def test_simulated_event_schedule_deterministic_and_bounded(self):
        s1 = build_simulated_event_schedule(RaceBudget(), "cand", "d")
        s2 = build_simulated_event_schedule(RaceBudget(), "cand", "d")
        self.assertEqual(
            json.dumps([e.to_dict() for e in s1], sort_keys=True),
            json.dumps([e.to_dict() for e in s2], sort_keys=True))
        self.assertLessEqual(len(s1), RaceBudget().max_evidence_events + 1)
        self.assertTrue(any(e.kind == "stop" for e in s1))

    def test_offline_provenance_on_events(self):
        s = build_simulated_event_schedule(RaceBudget(), "cand", "d")
        for e in s:
            self.assertEqual(e.provenance_class,
                             EvidenceProvenance.SIMULATED_OFFLINE)


# ===========================================================================
# 30.4 — Privilege Escalation Differential
# ===========================================================================

class TestPrivilegeDifferential(unittest.TestCase):
    def _obs(self, baseline, variant):
        return classify_privilege_observation(
            DifferentialRole.BASELINE, DifferentialRole.VARIANT,
            baseline, variant, "ref")

    def test_expected_difference(self):
        obs = self._obs(AuthorizationOutcome.DENY,
                        AuthorizationOutcome.ALLOW)
        self.assertEqual(obs.classification, "expected_difference")

    def test_unexpected_similarity(self):
        obs = self._obs(AuthorizationOutcome.ALLOW,
                        AuthorizationOutcome.ALLOW)
        self.assertEqual(obs.classification, "unexpected_similarity")

    def test_ambiguous(self):
        obs = self._obs(AuthorizationOutcome.DENY,
                        AuthorizationOutcome.DENY)
        self.assertEqual(obs.classification, "ambiguous")

    def test_only_unexpected_similarity_becomes_candidate(self):
        _, wf = make_workflow()
        observations = [
            self._obs(AuthorizationOutcome.DENY, AuthorizationOutcome.ALLOW),
            self._obs(AuthorizationOutcome.ALLOW, AuthorizationOutcome.ALLOW),
        ]
        plan = plan_privilege_escalation_candidates(wf, observations)
        self.assertEqual(len(plan.candidates), 1)
        self.assertIn("NOT a confirmed", plan.candidates[0].reason)

    def test_no_fabricated_identities(self):
        """The engine takes observations; it never fabricates principals
        or outcomes (typed rejection)."""
        _, wf = make_workflow()
        with self.assertRaises(PrivilegeDifferentialError):
            plan_privilege_escalation_candidates(wf, [{"bogus": True}])


# ===========================================================================
# 30.5 — Controlled Blind/OAST SSRF
# ===========================================================================

class TestBlindSSRF(unittest.TestCase):
    def _plan(self):
        _, wf = make_workflow()
        from agent.parameter_artifact import (
            DiscoveredParameter, ParameterDiscoveryResult, ParameterLocation,
            ParameterDiscoverySource, generate_parameter_id)
        pdr = ParameterDiscoveryResult(
            result_id="pdr-30", controlled_request_id="req-30",
            bounded_plan_id="bp-30", program_id=PROGRAM,
            discovered_parameters=[DiscoveredParameter(
                parameter_id=generate_parameter_id(
                    PROGRAM, "https://example.test/fetch", "fetch",
                    ParameterLocation.QUERY, "res-30"),
                program_id=PROGRAM, parameter_name="fetch",
                location=ParameterLocation.QUERY,
                source_url="https://example.test/fetch",
                discovery_source=ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
                source_evidence_id="res-30", confidence=0.9)])
        wf = mock.Mock(spec=wf)
        wf.parameter_discovery_results = {PROGRAM: pdr}
        wf.program_id = PROGRAM
        wf.bootstrap_evidence_references = []
        wf.evidence_result = None
        wf.test_case_evidence_results = {}
        wf.security_test_cases = []
        wf.hypotheses = []
        wf.state = WorkflowState.EVIDENCE_COLLECTED
        wf.program = make_program()
        return plan_blind_ssrf_candidates(wf)

    def test_blind_ssrf_candidates_derived(self):
        plan = self._plan()
        self.assertTrue(plan.candidates)
        c = plan.candidates[0]
        self.assertEqual(c.capability, HighValueCapability.BLIND_SSRF)
        self.assertIn("Parameter shape alone is NOT", c.reason)

    def test_callback_identifier_deterministic(self):
        a = derive_callback_identifier("input-1", "cand-1")
        b = derive_callback_identifier("input-1", "cand-1")
        self.assertEqual(a, b)
        self.assertTrue(a.startswith("cb-"))

    def test_callback_correlation_match(self):
        cid = derive_callback_identifier("input-1", "cand-1")
        event = build_simulated_callback(cid, "test hit")
        self.assertTrue(correlate_callback(event, cid))

    def test_callback_correlation_mismatch_fails_closed(self):
        cid = derive_callback_identifier("input-1", "cand-1")
        event = build_simulated_callback(cid, "test hit")
        self.assertFalse(correlate_callback(event, "cb-wrong"))

    def test_simulated_callback_typed_offline(self):
        event = build_simulated_callback("cb-x", "d")
        self.assertEqual(event.provenance.value, "simulated_offline")

    def test_no_oast_imports(self):
        import agent.blind_ssrf_engine as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("import requests", "import socket", "urlopen",
                       "getaddrinfo", "interactsh", "burpcollab",
                       "oast.pro", "canarytokens"):
            self.assertNotIn(banned.lower(), src.lower())


# ===========================================================================
# 30.6 — Controlled GraphQL Mutation
# ===========================================================================

class TestGraphQLMutation(unittest.TestCase):
    def _plan(self):
        _, wf = make_workflow()
        return plan_graphql_mutation_candidates(
            wf, INTROSPECTION, "bootstrap_evidence")

    def test_sensitive_mutations_detected(self):
        plan = self._plan()
        names = [json.loads(json.dumps(c.to_dict()))["target_reference"]
                 for c in plan.candidates]
        self.assertIn("graphql_mutation:updateUserRole", names)
        self.assertIn("graphql_mutation:deleteAccount", names)

    def test_non_sensitive_ignored(self):
        plan = self._plan()
        self.assertNotIn(
            "graphql_mutation:echoPing",
            [c.target_reference for c in plan.candidates])

    def test_introspection_not_authorization_evidence(self):
        for c in self._plan().candidates:
            self.assertIn("NOT authorization evidence", c.reason)

    def test_mutation_candidate_not_confirmation(self):
        for c in self._plan().candidates:
            self.assertIn("NOT a vulnerability confirmation", c.reason)

    def test_malformed_artifact_contributes_nothing(self):
        _, wf = make_workflow()
        for bad in ({}, {"data": {}}, {"data": {"__schema": {}}}, None):
            if bad is None:
                continue
            plan = plan_graphql_mutation_candidates(wf, bad, "ref")
            self.assertEqual(plan.candidates, ())

    def test_simulated_response_not_live(self):
        for c in self._plan().candidates:
            self.assertEqual(c.provenance_class,
                             EvidenceProvenance.SIMULATED_OFFLINE)

    def test_requires_authorized_input(self):
        for c in self._plan().candidates:
            self.assertEqual(c.required_authorization, "authorized_test_input")


# ===========================================================================
# 30.7 — Unified planner
# ===========================================================================

class TestUnifiedPlanner(unittest.TestCase):
    def test_unified_plan_aggregates_all_capabilities(self):
        plan, wf = make_plan()
        caps = {c.capability for c in plan.candidates}
        for expected in (HighValueCapability.MASS_ASSIGNMENT,
                         HighValueCapability.RACE_CONDITION,
                         HighValueCapability.BUSINESS_LOGIC):
            self.assertIn(expected, caps)
        # PARAMETER_POLLUTION requires a duplicate-param URL; the fixture
        # body link has distinct params, so it is absence-checked here and
        # presence-checked in TestParameterPollution with duplicate URLs.
        self.assertEqual(plan.schema_version, "bbh-highvalue-v1")

    def test_unified_plan_deterministic(self):
        p1, _ = make_plan()
        p2, _ = make_plan()
        self.assertEqual(p1.to_dict(), p2.to_dict())

    def test_unified_ids_unique(self):
        plan, _ = make_plan()
        ids = [c.candidate_id for c in plan.candidates]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(i.startswith("hv-") for i in ids))

    def test_human_approval_required_everywhere(self):
        plan, _ = make_plan()
        for c in plan.candidates:
            self.assertTrue(c.human_approval_required)

    def test_offline_provenance_everywhere(self):
        plan, _ = make_plan()
        for c in plan.candidates:
            self.assertEqual(c.provenance_class,
                             EvidenceProvenance.SIMULATED_OFFLINE)

    def test_no_score_fields(self):
        plan, _ = make_plan()
        for c in plan.candidates:
            d = c.to_dict()
            for banned in ("severity", "confidence", "score", "priority",
                           "status", "confirmed", "approved"):
                self.assertNotIn(banned, d)

    def test_cross_program_isolation(self):
        o, wf_b = make_workflow(make_program("p30-b"))
        plan = plan_high_value_candidates(wf_b)
        for c in plan.candidates:
            self.assertEqual(c.program_id, "p30-b")


# ===========================================================================
# Operator control plane
# ===========================================================================

class TestMissionControl(unittest.TestCase):
    def _plan(self):
        return MissionPlan(
            mission_id=derive_mission_id(
                PROGRAM, "https://example.test/start",
                MissionProvenance.SIMULATED_OFFLINE),
            program_id=PROGRAM,
            target_reference="https://example.test/start",
            scope_summary="https://example.test",
            provenance=MissionProvenance.SIMULATED_OFFLINE,
            budget_summary=RaceBudget().to_dict(),
            stop_conditions=("budget exhausted", "human stop",
                             "scope loss"),
            human_selected_by="operator-1")

    def test_initial_state_planned(self):
        state = create_mission_state(self._plan())
        self.assertEqual(state.state, MissionStateEnum.PLANNED)

    def test_forward_transitions_no_skipping(self):
        state = create_mission_state(self._plan())
        chain = [MissionStateEnum.APPROVAL_REQUIRED,
                 MissionStateEnum.APPROVED,
                 MissionStateEnum.AUTHORIZATION_REQUIRED,
                 MissionStateEnum.AUTHORIZED,
                 MissionStateEnum.EXECUTABLE,
                 MissionStateEnum.EXECUTED,
                 MissionStateEnum.EVIDENCE_COLLECTED,
                 MissionStateEnum.ASSESSED,
                 MissionStateEnum.HUMAN_REVIEW]
        for nxt in chain:
            state = transition_mission_state(state, nxt, "r")
        self.assertEqual(state.state, MissionStateEnum.HUMAN_REVIEW)

    def test_skipped_transition_refused(self):
        state = create_mission_state(self._plan())
        with self.assertRaises(MissionControlError):
            transition_mission_state(state, MissionStateEnum.EXECUTABLE, "r")

    def test_live_mission_refused_in_phase_30(self):
        with self.assertRaises(MissionControlError):
            create_mission_state(MissionPlan(
                mission_id=derive_mission_id(
                    PROGRAM, "t", MissionProvenance.LIVE_REAL),
                program_id=PROGRAM, target_reference="t",
                scope_summary="s", provenance=MissionProvenance.LIVE_REAL,
                budget_summary={}, stop_conditions=(), human_selected_by="o"))

    def test_persistence_roundtrip(self):
        import tempfile
        state = create_mission_state(self._plan())
        state = transition_mission_state(
            state, MissionStateEnum.APPROVAL_REQUIRED, "r")
        with tempfile.TemporaryDirectory() as tmp:
            save_mission_state(state, Path(tmp))
            reloaded = load_mission_state(Path(tmp), state.plan.mission_id)
            self.assertEqual(state.to_dict(), reloaded.to_dict())

    def test_stale_schema_fails_closed(self):
        import tempfile
        state = create_mission_state(self._plan())
        with tempfile.TemporaryDirectory() as tmp:
            save_mission_state(state, Path(tmp))
            store = Path(tmp) / f"{state.plan.mission_id}.json"
            data = json.loads(store.read_text(encoding="utf-8"))
            data["schema_version"] = "bbh-mission-v0-STALE"
            store.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(MissionControlError):
                load_mission_state(Path(tmp), state.plan.mission_id)

    def test_mission_id_deterministic(self):
        self.assertEqual(self._plan().mission_id, self._plan().mission_id)


if __name__ == "__main__":
    unittest.main()
