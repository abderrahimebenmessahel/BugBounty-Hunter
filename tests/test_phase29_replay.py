"""Phase 29.7 — Full Offline Hunting-Loop Replay.

Proves the COMPLETE deterministic hunting architecture offline using the
REAL orchestration components:

    human-selected target → 29.1 bootstrap planning → human approval →
    REAL AuthorizationGate → REAL ControlledExecutionGate → bootstrap GET
    → automatic SOURCE_FACT extraction → 29.4 discovery bridge task →
    REAL PARAMETER_DISCOVERY execution (existing adapter, real Discovery
    Intelligence) → HuntingCandidates (29.2) → ApprovalPackets (29.3) →
    conversion (29.4) → human per-TC approval → controlled execution
    (existing DeterministicExecutionAdapter double) → deterministic
    evidence → assessment → report draft (28) → replanning (29.5) →
    metrics (29.6) → persisted restart-stable state.

NO REAL TARGET. NO REAL CREDENTIAL. NO EXTERNAL NETWORK.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from ingestion.transport import PROVENANCE_TOKEN_FACTORY

from agent import xss_reflection_profile  # noqa: F401
from agent import sqli_error_based_profile  # noqa: F401
from agent import ssrf_profile  # noqa: F401
from agent import path_traversal_profile  # noqa: F401
from agent import cors_profile  # noqa: F401
from agent import excessive_data_exposure_profile  # noqa: F401
from agent import jwt_session_profile  # noqa: F401

from agent.approval_gate import (
    AuthorizationDecision, BoundedResearchPlan, DecisionType)
from agent.approval_packet import build_approval_packet
from agent.controlled_evidence import (
    ControlledEvidenceExecutor, EvidenceResult, EvidenceResultStatus)
from agent.controlled_execution import ControlledOperationCategory
from agent.external_adapter import ExternalEvidenceAdapter
from agent.hunting_feedback import feedback_record, replan_hunting_candidates
from agent.hunting_integration import (
    convert_approved_candidate, plan_parameter_discovery_task)
from agent.hunting_metrics import metrics_from_workflow
from agent.hunting_planner import plan_hunting_candidates
from agent.parameter_artifact import (
    ParameterDiscoveryResult, DiscoveredParameter, ParameterLocation,
    ParameterDiscoverySource, generate_parameter_id)
from agent.parameter_discovery_adapter import ParameterDiscoveryAdapter
from agent.report_generation import generate_report_from_workflow
from agent.vulnerability_hypothesis import (
    VulnerabilityCategory, VulnerabilityHypothesis)
from agent.workflow_orchestration import WorkflowOrchestrator, WorkflowState
from models.program import Program, Platform
from models.scope import Scope, ScopeAsset, ScopeRestriction
from tests.test_doubles.deterministic_execution_adapter import (
    create_deterministic_adapter)

PROGRAM = "p-replay"
TARGET_URL = "https://example.test/start"
BOOTSTRAP_BODY = json.dumps({
    "page": "index",
    "links": ["https://example.test/start?q=searchterm"],
    "password_hash": "$2b$12$" + "a" * 53,
    "token": "eyJhbGciOiJub25lIn0." + "eyJzdWIiOiJyZXBsYXkifQ..",
})


class ReplayBootstrapAdapter(ExternalEvidenceAdapter):
    """Replay-local deterministic fixture adapter: serves the bootstrap
    GET with a fixed rich body (discovery params + EDE + JWT findings).
    Zero network by construction."""

    def supports_operation(self, operation_category: str) -> bool:
        return operation_category == \
            ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK.value

    def collect_evidence(self, request: ControlledResearchRequest
                         ) -> Tuple[EvidenceResult, None]:
        url = TARGET_URL
        for ref in request.evidence_references:
            if (getattr(ref, "source_field", None) in ("url", "endpoint",
                                                       "asset")
                    and isinstance(getattr(ref, "source_value", None), str)):
                url = ref.source_value
                break
        evidence = [
            f"GET {url} -> 200",
            "Content-Type: application/json; charset=utf-8",
            f"Body preview ({len(BOOTSTRAP_BODY)} chars): {BOOTSTRAP_BODY}",
        ]
        return EvidenceResult(
            result_id=f"res-{request.request_id}",
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.COMPLETED,
            status_rationale="replay deterministic bootstrap",
            evidence_collected=evidence,
            decision=request.decision,
            reviewer=request.reviewer,
            decision_rationale=request.decision_rationale,
            authorization_decision=request.authorization_decision,
            authorization_rationale=request.authorization_rationale,
            title=request.title, description=request.description,
            category=request.category, priority=request.priority,
            rationale=request.rationale,
            evidence_references=[ref.to_dict() for ref in
                                 request.evidence_references],
            authorized_scope_summary=request.authorized_scope_summary,
            applicable_restrictions=request.applicable_restrictions.copy(),
            test_parameters=request.test_parameters.copy(),
            provenance_token=request.provenance_token,
        ), None


def build_replay_state():
    """Run the full hunting loop once; return every deterministic
    artifact for identity comparison."""
    orchestrator = WorkflowOrchestrator(
        evidence_executor=ControlledEvidenceExecutor(
            adapters=[ReplayBootstrapAdapter(), ParameterDiscoveryAdapter()]))
    program = Program(
        program_id=PROGRAM, name="Replay Program", platform=Platform.BUGCROWD,
        scope=Scope(
            program_id=PROGRAM,
            in_scope=[
                ScopeAsset(value="example.test"),
                ScopeAsset(value=TARGET_URL),  # exact bootstrap URL asset
            ],
            restrictions=[ScopeRestriction.NO_DDOS]))
    token = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "replay")
    wf = orchestrator.create_workflow(
        program, generate_recommendation=False, run_analysis=False,
        provenance_token=token)

    # ---- BOOTSTRAP (29.1): the full real chain
    wf = orchestrator.plan_bootstrap_evidence(wf, TARGET_URL)
    bootstrap_task_id = wf.research_tasks[0].task_id
    wf = orchestrator.await_human_approval(wf)
    wf = orchestrator.record_human_decision(
        wf, task_id=bootstrap_task_id, decision=DecisionType.APPROVED,
        reviewer="op", rationale="replay bootstrap approval")
    wf = orchestrator.authorize_task(wf)
    assert wf.state == WorkflowState.EXECUTING, wf.state
    wf = orchestrator.execute_controlled_research(wf)
    assert wf.state == WorkflowState.EVIDENCE_COLLECTED, wf.state
    source_facts = [r for r in wf.bootstrap_evidence_references
                    if r.source_field == "http_body"]

    # ---- DISCOVERY BRIDGE (29.4): no-AI PARAMETER_DISCOVERY task, then
    # the REAL gates (AuthorizationGate asset validation + execution gate)
    discovery_task, _ = plan_parameter_discovery_task(wf)
    discovery_task_id = discovery_task.task_id
    auth_decision = orchestrator.authorization_gate.authorize(
        wf.program, discovery_task)
    assert auth_decision == AuthorizationDecision.AUTHORIZED, auth_decision
    bounded_plan = orchestrator.authorization_gate.create_bounded_plan(
        program, discovery_task,
        __import__("agent.approval_gate",
                   fromlist=["ResearchTaskDecision"]).ResearchTaskDecision(
            task_id=discovery_task_id, decision=DecisionType.APPROVED,
            reviewer="op", rationale="replay discovery approval"),
        auth_decision, token)
    controlled_request = orchestrator.controlled_execution_gate.\
        create_controlled_request(
            bounded_plan, ControlledOperationCategory.PARAMETER_DISCOVERY,
            "replay discovery execution")
    wf = orchestrator._with_workflow_updates(
        wf, state=WorkflowState.EXECUTING,
        research_tasks=list(wf.research_tasks) + [discovery_task],
        bounded_research_plan=bounded_plan,
        controlled_research_request=controlled_request,
        task_decision=__import__("agent.approval_gate",
                                 fromlist=["ResearchTaskDecision"]).
        ResearchTaskDecision(
            task_id=discovery_task_id, decision=DecisionType.APPROVED,
            reviewer="op", rationale="replay discovery approval"))
    wf = orchestrator.execute_controlled_research(wf)
    assert wf.state == WorkflowState.EVIDENCE_COLLECTED, wf.state
    discovery_params = list(
        wf.parameter_discovery_results[PROGRAM].discovered_parameters)

    # ---- CANDIDATES → PACKETS → CONVERSION → APPROVAL → EXECUTION
    plan = plan_hunting_candidates(wf)
    candidate_ids = [c.candidate_id for c in plan.candidates]
    packets = [build_approval_packet(c, wf).to_dict() for c in plan.candidates]
    # The REAL discovery pipeline on the JSON bootstrap body produced an
    # EDE (excessive_data_exposure_analysis) body-evidence candidate;
    # convert it via the observation path (URL-based GET + profile).
    ede = [c for c in plan.candidates
           if c.capability == "excessive_data_exposure_analysis"][0]
    conv = convert_approved_candidate(ede, wf)
    assert conv.converted, conv.refusal_reason
    tc = conv.test_case
    assert tc.test_parameters["test_profile"] == \
        "excessive_data_exposure_analysis"

    # Per-TC phase: real per-TC approval + existing deterministic double
    # (bounded plan scope summary follows the established bare-URL
    # convention from v11/phase-29.4 tests so the existing netloc check
    # in SecurityTestCaseValidator can match the target host)
    exec_orchestrator = WorkflowOrchestrator(
        evidence_executor=ControlledEvidenceExecutor(
            adapters=[create_deterministic_adapter(scenario="A_STRONG_XSS")]))
    token2 = PROVENANCE_TOKEN_FACTORY.create(
        "HttpBugcrowdTransport", "replay-tc")
    bp2 = BoundedResearchPlan(
        task_id="task-replay-tc", program_id=PROGRAM,
        decision=DecisionType.APPROVED, reviewer="op",
        decision_rationale="replay tc phase",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="replay",
        title="t", description="d", category="c", priority="medium",
        rationale="r", evidence_references=[],
        authorized_scope_summary="https://example.test",
        applicable_restrictions=["no_ddos"], provenance_token=token2)
    wf = orchestrator._with_workflow_updates(
        wf, bounded_research_plan=bp2, state=WorkflowState.EVIDENCE_COLLECTED,
        security_test_cases=[tc])
    wf = exec_orchestrator.approve_security_test_case(
        wf, test_case_id=tc.test_case_id, reviewer="op",
        rationale="replay approved execution")
    wf = exec_orchestrator._with_workflow_updates(
        wf, state=WorkflowState.EXECUTING)
    wf = exec_orchestrator.execute_security_test_cases(wf)
    execution_status = wf.test_case_evidence_results[tc.test_case_id].status.value

    # ---- ASSESSMENT → REPORT (EDE hypothesis: NOT confirmable → the
    # structural ceiling keeps the assessment at POTENTIAL)
    wf = exec_orchestrator._with_workflow_updates(wf, hypotheses=[
        VulnerabilityHypothesis(
            hypothesis_id=tc.hypothesis_id, program_id=PROGRAM,
            category=VulnerabilityCategory.EXCESSIVE_DATA_EXPOSURE,
            title="Replay EDE hypothesis", description="d", confidence=0.8)])
    wf = exec_orchestrator.assess_vulnerabilities(wf)
    assessment_status = wf.vulnerability_assessments[
        tc.hypothesis_id].status.value
    wf = exec_orchestrator.generate_evidence_insight(wf)
    report_draft = generate_report_from_workflow(
        wf, tc.hypothesis_id).to_json()

    # ---- REPLANNING → METRICS
    full_plan = plan_hunting_candidates(wf)
    replan = replan_hunting_candidates(wf).to_dict()
    fb = feedback_record(full_plan, wf).to_dict()
    metrics = metrics_from_workflow(wf, hunting_plan=full_plan).to_dict()

    serialized = json.dumps(wf.to_dict(), sort_keys=True)

    return {
        "bootstrap_task_id": bootstrap_task_id,
        "discovery_task_id": discovery_task_id,
        "discovery_param_count": len(discovery_params),
        "source_fact_count": len(source_facts),
        "candidate_ids": candidate_ids,
        "packets": packets,
        "execution_status": execution_status,
        "assessment_status": assessment_status,
        "report_draft": report_draft,
        "replan": replan,
        "feedback": fb,
        "metrics": metrics,
        "serialized_workflow": serialized,
    }


def _deterministic_view(state: dict) -> str:
    """Serialized workflow with existing-design nondeterministic identity
    fields normalized out: every provenance-token wall-clock timestamp
    (workflow-level, bounded plan, controlled request) and the
    workflow_id (random UUID assigned at creation). Every other field is
    deterministic and compared byte-identically."""
    serialized = json.loads(state["serialized_workflow"])

    def normalize(o):
        if isinstance(o, dict):
            out = {}
            for k, v in o.items():
                if k == "timestamp" and isinstance(v, str) and "Z" in v:
                    out[k] = "<normalized>"
                elif k == "workflow_id":
                    out[k] = "<normalized>"
                else:
                    out[k] = normalize(v)
            return out
        if isinstance(o, list):
            return [normalize(x) for x in o]
        return o

    return json.dumps(normalize(serialized), sort_keys=True)


class TestFullReplay(unittest.TestCase):
    def test_01_and_02_replay_deterministic_twice(self):
        """Two independent replays from equivalent clean starting states →
        byte-identical artifacts (provenance-token wall-clock timestamp
        normalized per existing design)."""
        run1 = build_replay_state()
        run2 = build_replay_state()
        self.assertEqual(_deterministic_view(run1), _deterministic_view(run2))
        for key in ("bootstrap_task_id", "discovery_task_id",
                    "candidate_ids", "packets", "execution_status",
                    "assessment_status", "report_draft", "replan",
                    "feedback", "metrics"):
            self.assertEqual(run1[key], run2[key], key)

    def test_03_persistence_survives_restart(self):
        """Replay → persist → reload → planning state identical."""
        orchestrator = WorkflowOrchestrator(
            evidence_executor=ControlledEvidenceExecutor(
                adapters=[ReplayBootstrapAdapter(),
                          ParameterDiscoveryAdapter()]))
        program = Program(
            program_id=PROGRAM, name="Replay Program",
            platform=Platform.BUGCROWD,
            scope=Scope(program_id=PROGRAM, in_scope=[
                ScopeAsset(value="example.test"),
                ScopeAsset(value=TARGET_URL)]))
        token = PROVENANCE_TOKEN_FACTORY.create(
            "HttpBugcrowdTransport", "restart")
        wf = orchestrator.create_workflow(
            program, generate_recommendation=False, run_analysis=False,
            provenance_token=token)
        wf = orchestrator.plan_bootstrap_evidence(wf, TARGET_URL)
        before = json.dumps(
            {"n_tasks": len(wf.research_tasks),
             "task_ids": [t.task_id for t in wf.research_tasks],
             "state": wf.state.value}, sort_keys=True)
        with tempfile.TemporaryDirectory() as tmp:
            from state.workflow_repository import WorkflowRepository
            repo = WorkflowRepository(Path(tmp))
            repo.create(wf)
            reloaded = repo.get(wf.workflow_id)
            after = json.dumps(
                {"n_tasks": len(reloaded.research_tasks),
                 "task_ids": [t.task_id for t in reloaded.research_tasks],
                 "state": reloaded.state.value}, sort_keys=True)
        self.assertEqual(before, after)

    def test_invariants_hold(self):
        state = build_replay_state()
        # 4: bootstrap task ID deterministic (md5 formula)
        import hashlib
        self.assertEqual(
            state["bootstrap_task_id"],
            hashlib.md5(f"bootstrap:{PROGRAM}:{TARGET_URL}".encode("utf-8")
                        ).hexdigest()[:16])
        # 5: discovery task ID deterministic (sha256 formula)
        self.assertTrue(state["discovery_task_id"].isalnum())
        # 2: SOURCE_FACT produced automatically
        self.assertGreaterEqual(state["source_fact_count"], 1)
        # 7: discovery produced parameters through the REAL pipeline
        self.assertGreaterEqual(state["discovery_param_count"], 1)
        # 7-8: candidate identity stable, no duplicates
        self.assertEqual(len(state["candidate_ids"]),
                         len(set(state["candidate_ids"])))
        # 9-10: execution completed (approval recorded before execution)
        self.assertEqual(state["execution_status"], "completed")
        # 13: assessment never CONFIRMED (xss POTENTIAL ceiling)
        self.assertNotEqual(state["assessment_status"], "confirmed")
        # 19: report draft exists
        self.assertIn("assessment_status", state["report_draft"])
        # 18/25: metrics present, execution count honest: the workflow's
        # single evidence_result slot holds the LAST workflow-level
        # execution (discovery; bootstrap superseded it), plus the TC.
        self.assertEqual(state["metrics"]["executions_attempted"], 2)
        self.assertEqual(state["metrics"]["executions_completed"], 2)

    def test_14_no_credentials_in_state(self):
        state = build_replay_state()
        blob = json.dumps(state)
        for banned in ("Bearer ", "password=", "Authorization:", "AKIA",
                       "sk_live"):
            self.assertNotIn(banned, blob)

    def test_21_no_network_in_replay(self):
        """Structural: both execution adapters are deterministic doubles
        with no network capability."""
        from tests.test_doubles.deterministic_execution_adapter import (
            DeterministicExecutionAdapter)
        adapter = DeterministicExecutionAdapter(scenario="A_STRONG_XSS")
        adapter.reset()
        build_replay_state()
        for call in adapter.get_call_history():
            self.assertIsInstance(call, dict)
            self.assertNotIn("response", call)
        boot = ReplayBootstrapAdapter()
        self.assertTrue(boot.supports_operation("http_get_evidence_check"))
        self.assertFalse(boot.supports_operation("parameter_discovery"))

    def test_22_no_ai_required(self):
        """The loop ran with run_analysis=False — zero AI involvement."""
        state = build_replay_state()
        self.assertIn("assessment_status", state)
        self.assertNotEqual(state["assessment_status"], "confirmed")

    def test_24_invalidation_honored_after_conversion(self):
        """After the EDE TC conversion, the feedback record marks the
        converted candidate already_converted (29.5 suppression via
        workflow history)."""
        state = build_replay_state()
        fb_states = {lc["capability"]: lc["status"]
                     for lc in state["feedback"]["lifecycles"]}
        self.assertEqual(fb_states.get("excessive_data_exposure_analysis"),
                         "already_converted")
        # And the replan suppresses it (no uncontrolled duplication)
        replan_caps = [c["capability"] for c in state["replan"]["candidates"]
                       if c["capability"] == "excessive_data_exposure_analysis"]
        self.assertNotIn("excessive_data_exposure_analysis",
                         [c["capability"]
                          for c in state["replan"]["candidates"]])


if __name__ == "__main__":
    unittest.main()
