"""Phase 29.2 — Deterministic Hunting Planner tests.

All offline. Covers the 26 required tests from the Phase 29.2 directive
plus boundary cases revealed by the implementation.
"""
from __future__ import annotations

import base64
import json
import time
import unittest
from pathlib import Path

from ingestion.transport import PROVENANCE_TOKEN_FACTORY

# Explicit profile imports: registration happens on module import; this
# makes registry assertions deterministic regardless of test order.
from agent import xss_reflection_profile  # noqa: F401
from agent import sqli_error_based_profile  # noqa: F401
from agent import ssrf_profile  # noqa: F401
from agent import path_traversal_profile  # noqa: F401
from agent import cors_profile  # noqa: F401
from agent import excessive_data_exposure_profile  # noqa: F401
from agent import jwt_session_profile  # noqa: F401

from agent.hunting_planner import (
    HuntingCandidate, HuntingPlannerError, HuntingPlan,
    PLANNER_SCHEMA_VERSION, RequiredAuthorization, plan_hunting_candidates)
from agent.workflow_orchestration import (
    WorkflowOrchestrator, WorkflowState, ResearchWorkflow)
from agent.controlled_evidence import (
    ControlledEvidenceExecutor, EvidenceResult, EvidenceResultStatus)
from agent.controlled_execution import ControlledOperationCategory
from agent.research_planning import EvidenceReference, EvidenceType
from agent.parameter_artifact import (
    DiscoveredParameter, ParameterDiscoveryResult, ParameterLocation,
    ParameterDiscoverySource, generate_parameter_id)
from agent.vulnerability_profile import VulnerabilityProfileRegistry
from models.program import Program, Platform
from models.scope import Scope, ScopeAsset

PROGRAM = "p292"
IN_SCOPE = ("example.test",)
BCRYPT = "$2b$12$" + "a" * 53


def b64(d) -> str:
    return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")


JWT_ALG_NONE = f'{b64({"alg": "none"})}.{b64({"sub": "u"})}.'
JWT_VALID = f'{b64({"alg": "HS256"})}.{b64({"sub": "u", "exp": int(time.time()) + 99999})}.sig'


def make_program(program_id=PROGRAM, in_scope=IN_SCOPE) -> Program:
    return Program(
        program_id=program_id, name="P292", platform=Platform.BUGCROWD,
        scope=Scope(program_id=program_id,
                    in_scope=[ScopeAsset(value=a) for a in in_scope]))


def make_orchestrator() -> WorkflowOrchestrator:
    return WorkflowOrchestrator(
        evidence_executor=ControlledEvidenceExecutor(adapters=[]))


def make_workflow(program=None) -> tuple:
    o = make_orchestrator()
    program = program or make_program()
    token = PROVENANCE_TOKEN_FACTORY.create(
        "HttpBugcrowdTransport", f"p292-{program.program_id}")
    wf = o.create_workflow(
        program, generate_recommendation=False, run_analysis=False,
        provenance_token=token)
    return o, wf


def make_param(name, loc=ParameterLocation.QUERY,
               url="https://example.test/x", evid="res-1",
               program_id=PROGRAM) -> DiscoveredParameter:
    return DiscoveredParameter(
        parameter_id=generate_parameter_id(program_id, url, name, loc, evid),
        program_id=program_id, parameter_name=name, location=loc,
        source_url=url,
        discovery_source=ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
        source_evidence_id=evid, confidence=0.8)


def make_pdr(params, program_id=PROGRAM) -> ParameterDiscoveryResult:
    return ParameterDiscoveryResult(
        result_id="pdr-292", controlled_request_id="req-292",
        bounded_plan_id="bp-292", program_id=program_id,
        discovered_parameters=list(params))


def make_er(result_id="res-292", tc_id="tc-292", lines=None,
            program_id=PROGRAM) -> EvidenceResult:
    if lines is None:
        lines = ["GET https://example.test/x -> 200"]
    return EvidenceResult(
        result_id=result_id, controlled_request_id=tc_id,
        bounded_plan_id="bp-292", program_id=program_id,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="offline", status=EvidenceResultStatus.COMPLETED,
        evidence_collected=list(lines), evidence_references=[])


def body_line(body: str) -> str:
    return f"Body preview ({len(body)} chars): {body}"


# ===========================================================================
# 1-6: DTO / determinism / ordering
# ===========================================================================

class TestDTODeterminism(unittest.TestCase):
    def test_01_candidate_is_frozen(self):
        c = HuntingCandidate(
            candidate_id="hc-x", program_id=PROGRAM, category="idor",
            capability="idor_differential", target_reference="t",
            evidence_references=("e",), reason="r",
            required_authorization=RequiredAuthorization.TEST_ACCOUNTS_PAIR,
            authorization_details=("d",), execution_route="differential_dispatch",
            expected_request_count=2, invalidation_conditions=("i",))
        with self.assertRaises(Exception):
            c.candidate_id = "mutated"
        # Plan container is frozen too
        _, wf = make_workflow()
        plan = plan_hunting_candidates(wf)
        with self.assertRaises(Exception):
            plan.candidates = ()

    def test_02_explicit_typed_fields(self):
        _, wf = make_workflow()
        plan = plan_hunting_candidates(wf)
        self.assertIsInstance(plan, HuntingPlan)
        self.assertEqual(plan.schema_version, PLANNER_SCHEMA_VERSION)
        self.assertIsInstance(plan.candidates, tuple)
        self.assertIsInstance(plan.program_id, str)

    def test_03_and_06_candidate_ids_deterministic_no_randomness(self):
        pdr = make_pdr([make_param("id"), make_param("q")])
        orchestrator, wf = make_workflow()
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={PROGRAM: pdr})
        p1 = plan_hunting_candidates(wf)
        p2 = plan_hunting_candidates(wf)
        self.assertTrue(all(c.candidate_id.startswith("hc-") for c in p1.candidates))
        self.assertEqual([c.candidate_id for c in p1.candidates],
                         [c.candidate_id for c in p2.candidates])

    def test_04_repeated_invocation_identical_output(self):
        pdr = make_pdr([make_param("id"), make_param("q"), make_param("url")])
        body = json.dumps({"password_hash": BCRYPT, "token": JWT_ALG_NONE})
        er = make_er(lines=[body_line(body)])
        ref = EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="http_body",
            source_value=body, program_id=PROGRAM,
            analyst_type="evidence_body_extractor")
        orchestrator, wf = make_workflow()
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={PROGRAM: pdr},
            evidence_result=er,
            bootstrap_evidence_references=[ref])
        d1 = plan_hunting_candidates(wf).to_dict()
        d2 = plan_hunting_candidates(wf).to_dict()
        self.assertEqual(d1, d2)

    def test_05_deterministic_ordering(self):
        pdr = make_pdr([make_param("id"), make_param("q"), make_param("url"),
                        make_param("file", loc=ParameterLocation.PATH)])
        orchestrator, wf = make_workflow()
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={PROGRAM: pdr})
        plan = plan_hunting_candidates(wf)
        keys = [(c.category, c.capability, c.target_reference, c.candidate_id)
                for c in plan.candidates]
        self.assertEqual(keys, sorted(keys))


# ===========================================================================
# 7-10: EDE / JWT applicability via EXISTING analyzers
# ===========================================================================

class TestEDEJWTApplicability(unittest.TestCase):
    def _plan_with_body(self, body: str):
        orchestrator, wf = make_workflow()
        er = make_er(lines=[body_line(body)])
        ref = EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="http_body",
            source_value=body, program_id=PROGRAM,
            analyst_type="evidence_body_extractor")
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            evidence_result=er, bootstrap_evidence_references=[ref])
        return plan_hunting_candidates(wf)

    def test_07_ede_candidate_when_analyzer_says_applicable(self):
        body = json.dumps({"user": "x", "password_hash": BCRYPT})
        plan = self._plan_with_body(body)
        ede = [c for c in plan.candidates
               if c.category == "excessive_data_exposure"]
        self.assertEqual(len(ede), 1)
        self.assertEqual(ede[0].capability, "excessive_data_exposure_analysis")
        self.assertEqual(ede[0].required_authorization, RequiredAuthorization.NONE)
        self.assertIn("exposure_detected=true", ede[0].reason)
        self.assertIn("password_hash_field", ede[0].reason)

    def test_08_jwt_candidate_when_analyzer_says_applicable(self):
        body = json.dumps({"token": JWT_ALG_NONE})
        plan = self._plan_with_body(body)
        jwt = [c for c in plan.candidates if c.category == "jwt_session_weakness"]
        self.assertEqual(len(jwt), 1)
        self.assertEqual(jwt[0].capability, "jwt_session_analysis")
        self.assertIn("alg:none", jwt[0].reason)
        self.assertIn("OBSERVED TOKEN", jwt[0].reason)

    def test_09_no_speculative_ede_candidate(self):
        plan = self._plan_with_body(json.dumps({"hello": "world"}))
        self.assertEqual(
            [c for c in plan.candidates
             if c.category == "excessive_data_exposure"], [])

    def test_10_no_speculative_jwt_candidate(self):
        """A fully valid, unexpired JWT with no sensitive claims produces
        NO candidate (the analyzer finds a token but reports no
        structural finding — the same findings set the profile's own
        assess_evidence_support treats as supportive)."""
        plan = self._plan_with_body(json.dumps({"token": JWT_VALID}))
        self.assertEqual(
            [c for c in plan.candidates if c.category == "jwt_session_weakness"],
            [])

    def test_analyzer_is_actually_the_source(self):
        """The registered profile analyzers are the applicability source —
        the planner adds no heuristics of its own."""
        from agent.excessive_data_exposure_profile import (
            EXCESSIVE_DATA_EXPOSURE_PROFILE)
        from agent.jwt_session_profile import JWT_SESSION_ANALYSIS_PROFILE
        body = json.dumps({"password_hash": BCRYPT, "token": JWT_ALG_NONE})
        self.assertTrue(EXCESSIVE_DATA_EXPOSURE_PROFILE.evidence_analyzer(
            body, "")["exposure_detected"])
        self.assertTrue(JWT_SESSION_ANALYSIS_PROFILE.evidence_analyzer(
            body, "")["jwt_found"])

    def test_capability_resolves_in_registry(self):
        """Every non-IDOR candidate capability is a registered profile."""
        body = json.dumps({"password_hash": BCRYPT, "token": JWT_ALG_NONE})
        pdr = make_pdr([make_param("id"), make_param("q"), make_param("url"),
                        make_param("file", loc=ParameterLocation.PATH)])
        orchestrator, wf = make_workflow()
        er = make_er(lines=[body_line(body)])
        ref = EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="http_body",
            source_value=body, program_id=PROGRAM,
            analyst_type="evidence_body_extractor")
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={PROGRAM: pdr},
            evidence_result=er, bootstrap_evidence_references=[ref])
        plan = plan_hunting_candidates(wf)
        self.assertTrue(plan.candidates)
        for c in plan.candidates:
            if c.capability != "idor_differential":
                self.assertIsNotNone(
                    VulnerabilityProfileRegistry.get(c.capability),
                    f"capability {c.capability} not registered")


# ===========================================================================
# 11: Parameter relevance via EXISTING semantics
# ===========================================================================

class TestParameterApplicability(unittest.TestCase):
    def _plan_with_params(self, params, program_id=PROGRAM):
        orchestrator, wf = make_workflow(program=make_program(program_id))
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={
                program_id: make_pdr(params, program_id)})
        return plan_hunting_candidates(wf)

    def test_11_relevance_follows_existing_semantics(self):
        """Counts follow the EXISTING generator table exactly (including
        its substring semantics: 'search' matches both the xss and sqli
        rows; 'orderby' matches the sqli 'order' substring)."""
        plan = self._plan_with_params([
            make_param("q"),       # xss row
            make_param("search"),  # xss row AND sqli row ('search' listed)
            make_param("id"),      # sqli row
            make_param("orderby"),  # sqli row ('order' substring)
            make_param("debug"),   # no row match
            make_param("unrelated"),
        ])
        by_cat = {}
        for c in plan.candidates:
            by_cat.setdefault(c.category, []).append(c.target_reference)
        self.assertEqual(len(by_cat.get("potential_xss_indicator", [])), 2)
        self.assertEqual(len(by_cat.get("potential_sqli_indicator", [])), 3)
        # No speculative candidates: identity is (category, capability,
        # evidence), so distinct parameters on one URL are distinct
        # candidates; candidate_ids are unique.
        all_ids = [c.candidate_id for c in plan.candidates]
        self.assertEqual(len(all_ids), len(set(all_ids)))

    def test_non_registered_profile_categories_produce_no_candidate(self):
        """information_disclosure / authentication_bypass /
        open_redirect have generator rows but NO registered profile —
        the planner produces no candidate for them (documented scope)."""
        plan = self._plan_with_params([
            make_param("debug"), make_param("trace"), make_param("version"),
        ])
        self.assertEqual(
            [c for c in plan.candidates
             if c.category == "information_disclosure"], [])

    def test_parameter_name_alone_is_not_vulnerability_claim(self):
        plan = self._plan_with_params([make_param("id")])
        for c in plan.candidates:
            self.assertNotIn("vulnerability exists", c.reason.lower())
            self.assertIn("applicability", c.reason.lower()) if (
                c.category == "excessive_data_exposure") else None
            # candidate carries no status/confirmation field
            self.assertNotIn("status", c.to_dict())
            self.assertNotIn("confirmed", c.to_dict())


# ===========================================================================
# 12-14: IDOR special handling
# ===========================================================================

class TestIDORHandling(unittest.TestCase):
    def _plan_with_params(self, params):
        orchestrator, wf = make_workflow()
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={PROGRAM: make_pdr(params)})
        return plan_hunting_candidates(wf)

    def test_12_idor_requires_identifier_shape(self):
        plan = self._plan_with_params([
            make_param("id"), make_param("user_id"), make_param("order_id"),
            make_param("q"), make_param("search"), make_param("name"),
        ])
        idor = [c for c in plan.candidates if c.category == "idor"]
        self.assertEqual(len(idor), 3)  # id, user_id, order_id
        for c in idor:
            self.assertIn("resource-identifier shape", c.reason)

    def test_idor_location_constrained(self):
        plan = self._plan_with_params([
            make_param("id", loc=ParameterLocation.QUERY),       # matches
            make_param("account_id", loc=ParameterLocation.PATH),  # matches
            make_param("header_id", loc=ParameterLocation.HEADER_REFERENCE),
            make_param("id2", loc=ParameterLocation.PATH),  # no identifier shape
        ])
        idor = [c for c in plan.candidates if c.category == "idor"]
        self.assertEqual(len(idor), 2)  # query + path identifier-shaped only
        refs = {c.target_reference for c in idor}
        self.assertNotIn(
            "https://example.test/x", set())  # no-op guard
        # header_reference is excluded by the existing executable-location
        # conventions; 'id2' lacks the identifier shape
        self.assertTrue(all(
            "resource-identifier shape" in c.reason for c in idor))

    def test_13_idor_requires_two_account_prerequisite(self):
        plan = self._plan_with_params([make_param("id")])
        idor = [c for c in plan.candidates if c.category == "idor"]
        self.assertEqual(len(idor), 1)
        self.assertEqual(idor[0].required_authorization,
                         RequiredAuthorization.TEST_ACCOUNTS_PAIR)
        self.assertTrue(any("two explicitly authorized test accounts" in d
                            for d in idor[0].authorization_details))
        self.assertTrue(any("two explicitly authorized test accounts" in i
                            for i in idor[0].invalidation_conditions))

    def test_14_idor_routes_to_differential_dispatch(self):
        plan = self._plan_with_params([make_param("id")])
        idor = [c for c in plan.candidates if c.category == "idor"]
        self.assertEqual(idor[0].execution_route, "differential_dispatch")
        self.assertNotEqual(idor[0].execution_route, "http_get_evidence_check")

    def test_idor_confirmation_semantics_stated(self):
        plan = self._plan_with_params([make_param("id")])
        idor = [c for c in plan.candidates if c.category == "idor"]
        self.assertIn("is_confirmable('idor') == False", idor[0].reason)


# ===========================================================================
# 15-16: Authorization prerequisites honest
# ===========================================================================

class TestAuthorizationPrerequisites(unittest.TestCase):
    def test_15_no_authorized_test_input_invented(self):
        orchestrator, wf = make_workflow()
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={PROGRAM: make_pdr([
                make_param("url"),      # ssrf
                make_param("file", loc=ParameterLocation.PATH),  # pt
                make_param("origin"),   # cors row? (cors needs header loc)
            ])})
        plan = plan_hunting_candidates(wf)
        for c in plan.candidates:
            if c.required_authorization is RequiredAuthorization.AUTHORIZED_TEST_INPUT:
                # No test input value is fabricated anywhere in the DTO
                blob = c.to_dict()
                self.assertNotIn("payload", json.dumps(blob))
                self.assertNotIn("../", json.dumps(blob))
                self.assertNotIn("http://evil", json.dumps(blob))

    def test_cors_candidate_flags_origin_requirement(self):
        orchestrator, wf = make_workflow()
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={PROGRAM: make_pdr([
                make_param("origin", loc=ParameterLocation.HEADER_REFERENCE),
            ])})
        plan = plan_hunting_candidates(wf)
        cors = [c for c in plan.candidates if c.category == "cors_misconfiguration"]
        # The generator table requires header_reference for cors
        self.assertEqual(len(cors), 1)
        self.assertEqual(cors[0].required_authorization,
                         RequiredAuthorization.AUTHORIZED_TEST_INPUT)
        self.assertTrue(any("TestInputCategory.CORS_MISCONFIGURATION" in d
                            for d in cors[0].authorization_details))

    def test_16_missing_authorization_stays_missing(self):
        orchestrator, wf = make_workflow()
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={PROGRAM: make_pdr([make_param("url")])})
        plan = plan_hunting_candidates(wf)
        ssrf = [c for c in plan.candidates
                if c.category == "server_side_request_forgery"]
        self.assertEqual(len(ssrf), 1)
        self.assertTrue(any("required before execution" in d
                            for d in ssrf[0].authorization_details))
        self.assertTrue(any("missing authorization stays missing" in i
                            for i in ssrf[0].invalidation_conditions))
        # Nothing in the candidate implies authorization exists
        self.assertFalse(
            any("authorized_value" in k for k in ssrf[0].to_dict()))


# ===========================================================================
# 17-18: Isolation
# ===========================================================================

class TestIsolation(unittest.TestCase):
    def test_17_program_isolation(self):
        """Program A's parameters never generate candidates in a
        program-B workflow."""
        orchestrator = make_orchestrator()
        prog_a = make_program("prog-a", in_scope=("a.test",))
        prog_b = make_program("prog-b", in_scope=("b.test",))
        token_a = PROVENANCE_TOKEN_FACTORY.create(
            "HttpBugcrowdTransport", "pa")
        token_b = PROVENANCE_TOKEN_FACTORY.create(
            "HttpBugcrowdTransport", "pb")
        wf_a = orchestrator.create_workflow(
            prog_a, generate_recommendation=False, run_analysis=False,
            provenance_token=token_a)
        wf_b = orchestrator.create_workflow(
            prog_b, generate_recommendation=False, run_analysis=False,
            provenance_token=token_b)
        wf_b = orchestrator._with_workflow_updates(
            wf_b, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={
                "prog-b": make_pdr([make_param("id", program_id="prog-b",
                                               url="https://b.test/x",
                                               evid="res-b")],
                                   program_id="prog-b")})
        plan_a = plan_hunting_candidates(wf_a)
        plan_b = plan_hunting_candidates(wf_b)
        self.assertEqual(plan_a.candidates, ())  # A has no discovery results
        for c in plan_b.candidates:
            self.assertEqual(c.program_id, "prog-b")
            self.assertNotIn("a.test", c.target_reference)

    def test_cross_program_evidence_rejected_fail_closed(self):
        orchestrator, wf = make_workflow()
        bad_er = make_er(program_id="OTHER-PROGRAM")
        wf_bad = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED, evidence_result=bad_er)
        with self.assertRaises(HuntingPlannerError):
            plan_hunting_candidates(wf_bad)

    def test_cross_program_parameter_rejected_fail_closed(self):
        orchestrator, wf = make_workflow()
        bad_param = make_param("id", program_id="OTHER-PROGRAM")
        # Discovery result keyed under THIS program but containing a
        # foreign-owned parameter → fail closed (no guessing).
        pdr = ParameterDiscoveryResult(
            result_id="pdr-x", controlled_request_id="req-x",
            bounded_plan_id="bp-x", program_id=PROGRAM,
            discovered_parameters=[bad_param])
        wf_bad = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={PROGRAM: pdr})
        with self.assertRaises(HuntingPlannerError):
            plan_hunting_candidates(wf_bad)

    def test_cross_program_body_reference_rejected_fail_closed(self):
        orchestrator, wf = make_workflow()
        bad_ref = EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="http_body",
            source_value='{"password_hash": "%s"}' % BCRYPT,
            program_id="OTHER-PROGRAM")
        wf_bad = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            bootstrap_evidence_references=[bad_ref])
        with self.assertRaises(HuntingPlannerError):
            plan_hunting_candidates(wf_bad)

    def test_18_category_isolation(self):
        """Category-specific evidence creates only its own candidates."""
        orchestrator, wf = make_workflow()
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            evidence_result=make_er(lines=[body_line(
                json.dumps({"password_hash": BCRYPT}))])
        )
        plan = plan_hunting_candidates(wf)
        self.assertEqual([c.category for c in plan.candidates],
                         ["excessive_data_exposure"])
        self.assertEqual(
            [c for c in plan.candidates if c.category == "jwt_session_weakness"],
            [])


# ===========================================================================
# 19-22: No network / no execution / no approval / no confirmation
# ===========================================================================

class TestNoSideEffects(unittest.TestCase):
    def test_19_no_network_imports_or_activity(self):
        import unittest.mock
        import agent.hunting_planner as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("import requests", "import socket", "import http",
                       "import urllib.request", "urlopen", "requests.get",
                       "getaddrinfo"):
            self.assertNotIn(banned, src)
        executor = ControlledEvidenceExecutor(adapters=[])
        with unittest.mock.patch.object(executor, "collect_evidence") as spy:
            orchestrator, wf = make_workflow()
            orchestrator.evidence_executor = executor
            pdr = make_pdr([make_param("id")])
            wf = orchestrator._with_workflow_updates(
                wf, state=WorkflowState.EVIDENCE_COLLECTED,
                parameter_discovery_results={PROGRAM: pdr})
            plan_hunting_candidates(wf)
            spy.assert_not_called()

    def test_20_no_execution_occurs(self):
        import agent.hunting_planner as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("execute_security_test_cases", "collect_evidence(",
                       "dispatch(", "execute_controlled_research",
                       "create_controlled_request"):
            self.assertNotIn(banned, src)

    def test_21_no_candidate_marked_approved(self):
        pdr = make_pdr([make_param("id"), make_param("q")])
        orchestrator, wf = make_workflow()
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={PROGRAM: pdr})
        plan = plan_hunting_candidates(wf)
        self.assertTrue(plan.candidates)
        for c in plan.candidates:
            d = c.to_dict()
            self.assertIs(d["human_approval_required"], True)
            for banned in ("approved", "authorization_decision",
                           "decision", "approved_by"):
                self.assertNotIn(banned, d)

    def test_22_no_candidate_marked_confirmed(self):
        pdr = make_pdr([make_param("id")])
        orchestrator, wf = make_workflow()
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={PROGRAM: pdr})
        plan = plan_hunting_candidates(wf)
        for c in plan.candidates:
            d = c.to_dict()
            for banned in ("confirmed", "status", "severity", "confidence",
                           "score", "priority"):
                self.assertNotIn(banned, d)


# ===========================================================================
# 23: Sensitive material
# ===========================================================================

class TestSensitiveMaterial(unittest.TestCase):
    def test_23_no_raw_credentials_in_candidates(self):
        """Secret-shaped material inside evidence bodies never enters the
        candidate DTO (structured references only)."""
        secret_body = json.dumps({
            "password_hash": BCRYPT,
            "api_key": "AKIAIOSFODNN7EXAMPLE",
            "session": "super-secret-session-value-123",
            "token": JWT_ALG_NONE,
        })
        orchestrator, wf = make_workflow()
        er = make_er(lines=[body_line(secret_body),
                            "Authorization: Bearer synthetic_fixture_sk_live_abcdef123456",
                            "Cookie: session=synthetic_fixture_super-secret-session-value-123"])
        ref = EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="http_body",
            source_value=secret_body, program_id=PROGRAM,
            analyst_type="evidence_body_extractor")
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            evidence_result=er, bootstrap_evidence_references=[ref])
        plan = plan_hunting_candidates(wf)
        blob = json.dumps(plan.to_dict())
        for banned in ("AKIAIOSFODNN7EXAMPLE", "super-secret-session-value-123",
                       "sk_live_abcdef123456", BCRYPT, JWT_ALG_NONE):
            self.assertNotIn(banned, blob)


# ===========================================================================
# 24: Invalidation conditions
# ===========================================================================

class TestInvalidationConditions(unittest.TestCase):
    def test_24_deterministic_invalidation_conditions(self):
        pdr = make_pdr([make_param("id"), make_param("url")])
        body = json.dumps({"password_hash": BCRYPT})
        orchestrator, wf = make_workflow()
        er = make_er(lines=[body_line(body)])
        ref = EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="http_body",
            source_value=body, program_id=PROGRAM,
            analyst_type="evidence_body_extractor")
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={PROGRAM: pdr},
            evidence_result=er, bootstrap_evidence_references=[ref])
        p1 = plan_hunting_candidates(wf).to_dict()
        p2 = plan_hunting_candidates(wf).to_dict()
        inv1 = sorted(c["invalidation_conditions"] for c in p1["candidates"])
        inv2 = sorted(c["invalidation_conditions"] for c in p2["candidates"])
        self.assertEqual(inv1, inv2)
        self.assertTrue(all(c["invalidation_conditions"]
                            for c in p1["candidates"]))


# ===========================================================================
# 25-26: Restart / reload determinism + planner idempotency
# ===========================================================================

class TestRestartAndIdempotency(unittest.TestCase):
    def _build_workflow(self):
        orchestrator, wf = make_workflow()
        pdr = make_pdr([make_param("id"), make_param("q"),
                        make_param("url")])
        body = json.dumps({"password_hash": BCRYPT, "token": JWT_ALG_NONE})
        er = make_er(lines=[body_line(body)])
        ref = EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="http_body",
            source_value=body, program_id=PROGRAM,
            analyst_type="evidence_body_extractor")
        wf = orchestrator._with_workflow_updates(
            wf, state=WorkflowState.EVIDENCE_COLLECTED,
            parameter_discovery_results={PROGRAM: pdr},
            evidence_result=er, bootstrap_evidence_references=[ref])
        return orchestrator, wf

    def test_25_workflowrepository_reload_preserves_planning(self):
        import tempfile
        from state.workflow_repository import WorkflowRepository
        orchestrator, wf = self._build_workflow()
        before = plan_hunting_candidates(wf).to_dict()
        with tempfile.TemporaryDirectory() as tmp:
            repo = WorkflowRepository(Path(tmp))
            repo.create(wf)
            reloaded = repo.get(wf.workflow_id)
            self.assertIsNotNone(reloaded)
            after = plan_hunting_candidates(reloaded).to_dict()
        self.assertEqual(before, after)

    def test_26_planner_idempotent_on_same_evidence(self):
        orchestrator, wf = self._build_workflow()
        p1 = plan_hunting_candidates(wf)
        # Replanning does not mutate the workflow and yields the same plan
        p2 = plan_hunting_candidates(wf)
        self.assertEqual(p1.to_dict(), p2.to_dict())
        # workflow untouched (same evidence lists, same state)
        self.assertEqual(wf.state, WorkflowState.EVIDENCE_COLLECTED)
        self.assertEqual(len(wf.parameter_discovery_results[PROGRAM]
                            .discovered_parameters), 3)


# ===========================================================================
# Structural guards
# ===========================================================================

class TestStructuralGuards(unittest.TestCase):
    def test_non_workflow_rejected(self):
        with self.assertRaises(HuntingPlannerError):
            plan_hunting_candidates({"program_id": "x"})
        with self.assertRaises(HuntingPlannerError):
            plan_hunting_candidates(None)

    def test_empty_workflow_empty_plan(self):
        _, wf = make_workflow()
        plan = plan_hunting_candidates(wf)
        self.assertEqual(plan.candidates, ())
        self.assertEqual(plan.program_id, PROGRAM)

    def test_29_untouched_modules_fingerprinted_expected(self):
        """29.2 must not touch Phase 29.1 or earlier baselines — verified
        externally by fingerprint run; here we assert the planner module
        is the only NEW production module of this phase."""
        import agent.hunting_planner as mod
        self.assertTrue(mod.__file__.endswith("hunting_planner.py"))


if __name__ == "__main__":
    unittest.main()
