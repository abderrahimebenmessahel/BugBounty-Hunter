"""Phase 29.1 — Bootstrap Evidence Engine tests.

All offline. Covers the 15 required tests from the Phase 29.1 directive:
valid target / idempotency / scheme+malformed rejection / wrong-program /
out-of-scope / invalid context fail-closed / no network / translator
delegation / approval semantics preserved / deterministic ID / duplicate
prevention / cross-program isolation / cross-target isolation / regression.
"""
from __future__ import annotations

import unittest
from unittest import mock

from ingestion.transport import PROVENANCE_TOKEN_FACTORY

from agent.hunting_bootstrap import (
    BootstrapPlanningError, DEFAULT_BOOTSTRAP_RATIONALE,
    build_bootstrap_task, validate_bootstrap_target,
)
from agent.workflow_orchestration import (
    WorkflowOrchestrator, WorkflowState)
from agent.controlled_evidence import ControlledEvidenceExecutor
from agent.strategy_task_translation import StrategyTaskTranslator
from models.program import Program, Platform, ProgramStatus
from models.scope import Scope, ScopeAsset, AssetType, ScopeRestriction


def make_program(program_id="prog-291", in_scope=("example.test",),
                 out_scope=()) -> Program:
    return Program(
        program_id=program_id, name=f"P29 Program {program_id}",
        platform=Platform.BUGCROWD, status=ProgramStatus.ACTIVE,
        url="https://bugcrowd.com/p29",
        scope=Scope(
            program_id=program_id,
            in_scope=[ScopeAsset(value=a, asset_type=AssetType.DOMAIN)
                      for a in in_scope],
            out_of_scope=[ScopeAsset(value=a, asset_type=AssetType.DOMAIN)
                          for a in out_scope],
        ),
        restrictions=[ScopeRestriction.NO_DDOS])


def make_orchestrator() -> WorkflowOrchestrator:
    """Orchestrator with zero adapters + mocked authorization gate.

    Planning must never touch the executor; zero adapters proves it.
    """
    from agent.approval_gate import AuthorizationGate, AuthorizationDecision
    mock_auth_gate = mock.Mock(spec=AuthorizationGate)
    mock_auth_gate.authorize.return_value = AuthorizationDecision.AUTHORIZED
    return WorkflowOrchestrator(
        authorization_gate=mock_auth_gate,
        evidence_executor=ControlledEvidenceExecutor(adapters=[]),
    )


def make_workflow(orchestrator=None, program=None) -> tuple:
    """No-AI workflow in CREATED state — the exact G1 gap path."""
    orchestrator = orchestrator or make_orchestrator()
    program = program or make_program()
    token = PROVENANCE_TOKEN_FACTORY.create(
        "HttpBugcrowdTransport", f"p291-{program.program_id}")
    wf = orchestrator.create_workflow(
        program, generate_recommendation=False, run_analysis=False,
        provenance_token=token)
    return orchestrator, wf


TARGET = "https://example.test/"


class TestValidBootstrapPlanning(unittest.TestCase):
    def test_01_valid_in_scope_target_produces_exactly_one_task(self):
        orchestrator, wf = make_workflow()
        self.assertEqual(wf.state, WorkflowState.CREATED)
        result = orchestrator.plan_bootstrap_evidence(wf, TARGET)
        self.assertEqual(result.state, WorkflowState.PLANNED)
        bootstrap = [t for t in result.research_tasks
                     if t.task_id.startswith(
                         __import__("hashlib").md5(
                             f"bootstrap:{wf.program_id}:{TARGET}".encode()
                         ).hexdigest()[:6])]
        # Exactly one bootstrap task, deterministic translator shape
        self.assertEqual(len(result.research_tasks), 1)
        task = result.research_tasks[0]
        self.assertEqual(task.operation_category.value,
                         "http_get_evidence_check")
        self.assertEqual(task.status.value, "proposed")
        self.assertEqual(task.program_id, wf.program_id)

    def test_11_bootstrap_task_id_deterministic(self):
        translator = StrategyTaskTranslator()
        p = make_program()
        t1 = build_bootstrap_task(p, TARGET, translator=translator)
        t2 = build_bootstrap_task(p, TARGET, translator=translator)
        self.assertEqual(t1.task_id, t2.task_id)
        # Matches the translator's documented deterministic formula
        import hashlib
        expected = hashlib.md5(
            f"bootstrap:{p.program_id}:{TARGET}".encode("utf-8")
        ).hexdigest()[:16]
        self.assertEqual(t1.task_id, expected)

    def test_09_translator_actually_used(self):
        """The EXISTING translator is the task producer (delegation, not
        reimplementation)."""
        with mock.patch.object(
                StrategyTaskTranslator, "create_bootstrap_evidence_task",
                wraps=StrategyTaskTranslator().create_bootstrap_evidence_task
                ) as spy:
            orchestrator, wf = make_workflow()
            orchestrator.plan_bootstrap_evidence(wf, TARGET)
            spy.assert_called_once()


class TestIdempotency(unittest.TestCase):
    def test_02_and_12_repeated_invocation_no_duplicate(self):
        orchestrator, wf = make_workflow()
        first = orchestrator.plan_bootstrap_evidence(wf, TARGET)
        self.assertEqual(len(first.research_tasks), 1)
        self.assertEqual(first.state, WorkflowState.PLANNED)
        # Same workflow object, same target → unchanged, no duplicate
        second = orchestrator.plan_bootstrap_evidence(first, TARGET)
        self.assertIs(second, first)
        self.assertEqual(len(second.research_tasks), 1)
        # Re-invocation from the ORIGINAL CREATED workflow (restart path)
        again = orchestrator.plan_bootstrap_evidence(wf, TARGET)
        self.assertEqual(len(again.research_tasks), 1)
        self.assertEqual(again.state, WorkflowState.PLANNED)
        self.assertEqual(
            [t.task_id for t in again.research_tasks],
            [t.task_id for t in first.research_tasks])

    def test_repeated_invocation_no_state_churn(self):
        orchestrator, wf = make_workflow()
        first = orchestrator.plan_bootstrap_evidence(wf, TARGET)
        execution_history = list(first.execution_history)
        second = orchestrator.plan_bootstrap_evidence(first, TARGET)
        self.assertEqual(second.execution_history, execution_history)


class TestTargetRejections(unittest.TestCase):
    def setUp(self):
        self.orchestrator, self.wf = make_workflow()

    def test_03_invalid_scheme_rejected(self):
        for bad in ("ftp://example.test/x", "file:///etc/passwd",
                    "gopher://example.test", "not-a-scheme"):
            with self.assertRaises(BootstrapPlanningError):
                self.orchestrator.plan_bootstrap_evidence(self.wf, bad)
        # Workflow untouched
        self.assertEqual(self.wf.state, WorkflowState.CREATED)
        self.assertEqual(len(self.wf.research_tasks), 0)

    def test_04_malformed_target_rejected(self):
        for bad in ("", "   ", None, "http://", "https://", "http:///path",
                    "http://user:pass@example.test/"):
            with self.assertRaises((BootstrapPlanningError, ValueError)):
                self.orchestrator.plan_bootstrap_evidence(self.wf, bad)
        self.assertEqual(len(self.wf.research_tasks), 0)

    def test_06_out_of_scope_target_rejected(self):
        with self.assertRaises(BootstrapPlanningError):
            self.orchestrator.plan_bootstrap_evidence(
                self.wf, "https://other.test/admin")
        self.assertEqual(len(self.wf.research_tasks), 0)

    def test_explicitly_out_of_scope_asset_rejected(self):
        """Blocklist takes precedence even for a subdomain of an
        in-scope root (existing ScopeValidator semantics)."""
        orchestrator = make_orchestrator()
        program = make_program(in_scope=("example.test",),
                               out_scope=("blocked.example.test",))
        token = PROVENANCE_TOKEN_FACTORY.create(
            "HttpBugcrowdTransport", "p291-blocked")
        wf = orchestrator.create_workflow(
            program, generate_recommendation=False, run_analysis=False,
            provenance_token=token)
        with self.assertRaises(BootstrapPlanningError):
            orchestrator.plan_bootstrap_evidence(
                wf, "https://blocked.example.test/x")


class TestContextRejections(unittest.TestCase):
    def test_05_wrong_program_target_rejected(self):
        """A target authorized under program A must be rejected for
        program B (cross-program isolation at planning time)."""
        prog_a = make_program("prog-a", in_scope=("a.example.test",))
        prog_b = make_program("prog-b", in_scope=("b.example.test",))
        orchestrator, wf_b = make_workflow(program=prog_b)
        with self.assertRaises(BootstrapPlanningError):
            orchestrator.plan_bootstrap_evidence(
                wf_b, "https://a.example.test/api")
        self.assertEqual(len(wf_b.research_tasks), 0)

    def test_07_missing_or_invalid_context_fails_closed(self):
        orchestrator = make_orchestrator()
        # Non-workflow object
        with self.assertRaises(ValueError):
            orchestrator.plan_bootstrap_evidence({"state": "created"}, TARGET)
        # Workflow without program
        from agent.workflow_orchestration import ResearchWorkflow
        wf = ResearchWorkflow(
            workflow_id="wf-noprog", program_id="p", state=WorkflowState.CREATED)
        with self.assertRaises(ValueError):
            orchestrator.plan_bootstrap_evidence(wf, TARGET)
        # Program without scope
        p = Program(program_id="p-noscope", name="No Scope",
                    platform=Platform.BUGCROWD)
        token = PROVENANCE_TOKEN_FACTORY.create(
            "HttpBugcrowdTransport", "p291-noscope")
        wf2 = orchestrator.create_workflow(
            p, generate_recommendation=False, run_analysis=False,
            provenance_token=token)
        with self.assertRaises(BootstrapPlanningError):
            orchestrator.plan_bootstrap_evidence(wf2, TARGET)
        # Invalid state (EXECUTING)
        orchestrator2, wf3 = make_workflow()
        from dataclasses import replace
        wf_exec = replace(wf3, state=WorkflowState.EXECUTING)
        with self.assertRaises(ValueError):
            orchestrator2.plan_bootstrap_evidence(wf_exec, TARGET)

    def test_program_scope_consult_cannot_authorize_foreign_scope(self):
        """The planning consult is fresh per call: a scope loaded for one
        program can never authorize another program's target."""
        p1 = make_program("p1", in_scope=("one.test",))
        p2 = make_program("p2", in_scope=("two.test",))
        with self.assertRaises(BootstrapPlanningError):
            validate_bootstrap_target(p2, "https://one.test/x")
        with self.assertRaises(BootstrapPlanningError):
            validate_bootstrap_target(p1, "https://two.test/x")


class TestNoNetworkAndBoundaries(unittest.TestCase):
    def test_08_no_network_during_planning(self):
        """Structural: the bootstrap module imports no transport library;
        behavioral: planning runs with a zero-adapter executor and never
        calls collect_evidence."""
        import agent.hunting_bootstrap as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("import requests", "import socket", "import http",
                       "import urllib.request", "urlopen", "requests.get",
                       "PROVENANCE_TOKEN_FACTORY.create"):
            self.assertNotIn(banned, src)
        executor = ControlledEvidenceExecutor(adapters=[])
        with mock.patch.object(executor, "collect_evidence") as spy_exec:
            orchestrator, wf = make_workflow()
            orchestrator.evidence_executor = executor
            orchestrator.plan_bootstrap_evidence(wf, TARGET)
            spy_exec.assert_not_called()

    def test_no_provenance_minting_by_bootstrap_module(self):
        """No import/call-shaped provenance access (docstring prose naming
        the untouched mechanism is expected)."""
        import agent.hunting_bootstrap as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("from ingestion.transport import",
                       "PROVENANCE_TOKEN_FACTORY.create",
                       "ProvenanceToken(", "TrustedTransportRegistry.register"):
            self.assertNotIn(banned, src)

    def test_no_credentials_in_task_or_module(self):
        """No credential import/call shapes; tasks carry no secret-shaped
        material."""
        import agent.hunting_bootstrap as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("import getpass", "getpass.", "input(", "password=",
                       "Authorization:", "Cookie:"):
            self.assertNotIn(banned, src)
        orchestrator, wf = make_workflow()
        result = orchestrator.plan_bootstrap_evidence(wf, TARGET)
        blob = repr(result.research_tasks)
        self.assertNotIn("Bearer", blob)
        self.assertNotIn("Cookie", blob)


class TestApprovalSemanticsPreserved(unittest.TestCase):
    def test_10_existing_approval_authorization_still_required(self):
        """The bootstrap task is PROPOSED; no path executes it without
        the existing approval → authorization → execution pipeline."""
        orchestrator, wf = make_workflow()
        result = orchestrator.plan_bootstrap_evidence(wf, TARGET)
        task = result.research_tasks[0]
        # PROPOSED status enforced by ResearchTask.__post_init__
        self.assertEqual(task.status.value, "proposed")
        # Approval-carrying metadata from the translator intact
        self.assertIn("Human approval required before execution",
                      task.prerequisites)
        self.assertIn("Human approval required before execution",
                      task.restrictions)
        self.assertIn("Maximum one HTTP GET request per approved task",
                      task.restrictions)
        # Workflow is PLANNED, not approved/authorized/executing
        self.assertEqual(result.state, WorkflowState.PLANNED)
        self.assertIsNone(result.bounded_research_plan)
        self.assertEqual(result.test_case_decisions, {})
        # Existing state machine still blocks execution without approval:
        # PLANNED → await_human_approval → AWAITING_APPROVAL (not EXECUTING)
        self.assertNotEqual(result.state, WorkflowState.EXECUTING)
        with self.assertRaises(ValueError):
            orchestrator.execute_controlled_research(result)

    def test_planner_cannot_mark_task_approved(self):
        """No invocation of plan_bootstrap_evidence can produce an
        approved/authorized decision record."""
        orchestrator, wf = make_workflow()
        result = orchestrator.plan_bootstrap_evidence(wf, TARGET)
        self.assertEqual(result.task_decision, None)
        for task in result.research_tasks:
            self.assertEqual(task.status.value, "proposed")


class TestIsolation(unittest.TestCase):
    def test_13_cross_program_isolation(self):
        """Two programs, same orchestrator: each workflow only ever sees
        its own program's bootstrap tasks."""
        orchestrator = make_orchestrator()
        prog_a = make_program("prog-iso-a", in_scope=("a.example.test",))
        prog_b = make_program("prog-iso-b", in_scope=("b.example.test",))
        _, wf_a = make_workflow(orchestrator, prog_a)
        _, wf_b = make_workflow(orchestrator, prog_b)
        res_a = orchestrator.plan_bootstrap_evidence(
            wf_a, "https://a.example.test/x")
        res_b = orchestrator.plan_bootstrap_evidence(
            wf_b, "https://b.example.test/x")
        self.assertEqual(
            [t.program_id for t in res_a.research_tasks], ["prog-iso-a"])
        self.assertEqual(
            [t.program_id for t in res_b.research_tasks], ["prog-iso-b"])
        # Program B cannot plan program A's target (already covered) and
        # program A's workflow never contains B's task ID.
        ids_a = {t.task_id for t in res_a.research_tasks}
        ids_b = {t.task_id for t in res_b.research_tasks}
        self.assertNotIn(next(iter(ids_b)), ids_a)

    def test_14_cross_target_isolation(self):
        """Different targets on one workflow → distinct deterministic
        tasks, both preserved."""
        orchestrator = make_orchestrator()
        program = make_program("prog-multi", in_scope=("example.test",))
        _, wf = make_workflow(orchestrator, program)
        res = orchestrator.plan_bootstrap_evidence(
            wf, "https://example.test/page-a")
        res = orchestrator.plan_bootstrap_evidence(
            res, "https://example.test/page-b")
        ids = sorted(t.task_id for t in res.research_tasks)
        self.assertEqual(len(ids), 2)
        self.assertNotEqual(ids[0], ids[1])
        # Subdomain of an in-scope root is authorized (dot-boundary
        # semantics of the existing ScopeValidator, matching the adapter)
        res2 = orchestrator.plan_bootstrap_evidence(
            res, "https://api.example.test/x")
        self.assertEqual(len(res2.research_tasks), 3)


class TestValidationFunctionUnit(unittest.TestCase):
    def test_validate_returns_hostname(self):
        first = validate_bootstrap_target(
            make_program(), "https://example.test/deep/path?q=1")
        second = validate_bootstrap_target(
            make_program(), "https://sub.example.test")
        self.assertEqual(first.hostname, "example.test")
        self.assertEqual(second.hostname, "sub.example.test")

    def test_default_rationale_constant_matches_translator(self):
        task = build_bootstrap_task(make_program(), TARGET)
        self.assertEqual(task.rationale, DEFAULT_BOOTSTRAP_RATIONALE)
        self.assertEqual(
            task.rationale,
            "Bootstrap evidence collection for parameter discovery")

    def test_rejections_raise_bootstrap_planning_error_type(self):
        """Every rejection is the typed fail-closed error (a ValueError),
        so callers can distinguish rejection from other failures."""
        p = make_program()
        for bad in ("ftp://example.test", "", None, "https://other.test/x"):
            with self.assertRaises(BootstrapPlanningError):
                validate_bootstrap_target(p, bad)
        with self.assertRaises(BootstrapPlanningError):
            validate_bootstrap_target(None, TARGET)


if __name__ == "__main__":
    unittest.main()
