"""Master Phase activation tests (A1-A5).

Covers the newly connected production paths:

* A1 ``agent.research_loop_boundary.main`` -- the read-only production caller
  for the passive/semantic research chain and the RECORDED_EVIDENCE replay.
* A2 ``agent.research_campaign_planning.derive_campaign_from_surface`` --
  deterministic campaign composition over an already-derived surface.
* A3 ``workflow hunt --present`` -- honest per-candidate conversion blockers.
* A4 ``workflow replan`` -- the assessment -> requirement feedback loop.
* A5 profile auto-registration in ``agent/__init__``.

Every refusal must fail closed, and every newly connected path must be
cold-run, replayed and re-run in a fresh process with byte-equivalent output.
"""
from __future__ import annotations

import argparse
import contextlib
import importlib
import io
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent import research_loop_boundary as boundary
from agent.controlled_evidence import EvidenceResultStatus
from agent.evidence_intelligence import EvidenceInsight
from agent.external_controlled_evidence_admission import (
    ExternalAdmissionStatus, ExternalControlledEvidenceRecord, _evidence_fingerprint,
    admit_external_controlled_evidence,
)
from agent.highvalue_planner import (
    EvidenceProvenance, HighValueCandidate, HighValueCapability, HighValuePlan,
)
from agent.hunting_planner import HuntingPlan
from agent.highvalue_testcase_conversion import (
    HighValueConversionBlocker, HighValueConversionStatus,
    assess_highvalue_candidate_conversion,
)
from agent.live_authorization import validate_live_authorization
from agent.live_validation import LiveEvidenceRecord, LiveValidationStatus
from agent.mission_control import (
    MissionPlan, MissionProvenance, MissionState, MissionStateEnum,
)
from agent.offline_research_presentation import ActiveContext
from agent.passive_observation_inventory import build_passive_summary
from agent.research_campaign_planning import derive_campaign_from_surface
from agent.research_intelligence_core import (
    correlate_semantic, hypotheses_from_semantic_correlations,
)
from agent.research_state_kernel import ResearchStateRepository
from agent.semantic_evidence_binding import build_semantic_surface
from agent.vulnerability_profile import VulnerabilityProfileRegistry
from bugbounty.cli.commands import workflow as workflow_command
from ingestion.transport import PROVENANCE_TOKEN_FACTORY
from models.program import Program
from models.scope import Scope, ScopeAsset
from state.workflow_repository import WorkflowRepository
from tests.test_grand_integration import setup_program
from tests.test_observed_link_research import (
    KEY, PROGRAM, RESULT_ID, SOURCE, context, record, saved, validator,
)
from tests.test_offline_research_presentation import setup_operation
from tests.test_v12_phase12_step1 import create_xss_profile_with_exception

REPO_ROOT = Path(__file__).resolve().parent.parent
OPERATION_ID = "offline-operation"
REFUSAL = "Evidence-bound research refused: invalid or unavailable pinned input."

PROFILE_MODULES = {
    "agent.xss_reflection_profile": "xss_reflection",
    "agent.sqli_error_based_profile": "sqli_error_based",
    "agent.ssrf_profile": "ssrf_response_analysis",
    "agent.cors_profile": "cors_analysis",
    "agent.path_traversal_profile": "path_traversal_analysis",
    "agent.jwt_session_profile": "jwt_session_analysis",
    "agent.excessive_data_exposure_profile": "excessive_data_exposure_analysis",
}

# ------------------------------------------------------------------ fixtures


@pytest.fixture
def chain(tmp_path):
    """Full pinned-context chain built from synthetic retained evidence."""
    store, designation, snapshot = setup_program(tmp_path)
    links = saved(tmp_path / "evidence", record())
    return dict(tmp_path=tmp_path, store=store, designation=designation,
                snapshot=snapshot, links=links,
                scope=validator().get_scope(PROGRAM))


def cli_args(chain, **changes):
    """Build the boundary CLI argument list for a chain."""
    snapshot = chain["snapshot"]
    values = dict(
        snapshot_root=str(chain["tmp_path"] / "snapshots"),
        observed_link_root=str(chain["tmp_path"] / "evidence"),
        operation_id=OPERATION_ID, program_id=PROGRAM, platform="other",
        snapshot_id=snapshot.snapshot_id,
        scope_fingerprint=snapshot.scope_fingerprint,
        source_result_id=RESULT_ID, source_result_digest=KEY, source_url=SOURCE,
    )
    values.update(changes)
    args = []
    for key, value in values.items():
        flag = "--" + key.replace("_", "-")
        if value is True:
            args.append(flag)               # store_true flag
        elif value is False or value is None:
            continue
        else:
            args.append("{}={}".format(flag, value))
    return args


def run_boundary(argv):
    """Invoke the boundary CLI in this process."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = boundary.main(argv)
    return code, out.getvalue(), err.getvalue()


def run_boundary_process(argv):
    """Invoke the boundary CLI in a fresh interpreter."""
    proc = subprocess.run([sys.executable, "-B", "-m", "agent.research_loop_boundary", *argv],
                          cwd=str(REPO_ROOT), capture_output=True, text=True)
    return proc.returncode, proc.stdout, proc.stderr


class _Evidence:
    """Minimal evidence-result stand-in (same shape as the Phase 47 fixture)."""

    result_id = "result-master"
    controlled_request_id = "request-master"
    program_id = PROGRAM
    status = EvidenceResultStatus.COMPLETED
    evidence_collected = ("safe",)

    def to_dict(self):
        return {"result_id": self.result_id,
                "controlled_request_id": self.controlled_request_id,
                "program_id": self.program_id, "status": self.status.value,
                "evidence_collected": list(self.evidence_collected)}


EXTERNAL_URL = "https://alpha.test/first-observation"


def admit_external(chain, directory, program_id=PROGRAM, scope=None):
    """Admit one synthetic Phase 31 external record; never touches a target."""
    scope = scope if scope is not None else chain["scope"]
    auth = validate_live_authorization(
        program_id, "test-master-activation", "http_get_evidence", "alpha.test",
        "auth-ref-master", allowed_paths=("/first-observation",),
        permitted_methods=frozenset({"GET"}), max_requests=1,
        human_approval_recorded=True, expiration_epoch=200, current_epoch=100)
    provenance = PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "prov-master")
    request = SimpleNamespace(request_id="request-master", program_id=program_id,
                              provenance_token=provenance,
                              test_parameters={"test_case_id": "test-master-activation"})
    mission = MissionState(MissionPlan("mission-master", program_id, EXTERNAL_URL,
                                       "alpha.test", MissionProvenance.LIVE_REAL,
                                       {"requests": 1}, ("one request",), "operator-master"),
                           MissionStateEnum.EXECUTABLE, ())
    live = LiveEvidenceRecord("bbh-live-validation-v1", auth.auth_id, program_id,
                              "test-master-activation", "http_get_evidence", EXTERNAL_URL,
                              "GET", LiveValidationStatus.VERIFIED_LIVE.value, 1, 1,
                              {"scope": "authorized"}, "completed", ("safe",))
    evidence = _Evidence()
    record = ExternalControlledEvidenceRecord.create(
        program_id=program_id, scope=scope, asset_value="alpha.test",
        target_url=EXTERNAL_URL, method="GET",
        test_case_id="test-master-activation", controlled_request_id="request-master",
        mission_id="mission-master", authorization=auth, approval_reference="approval-master",
        execution_epoch=100, provenance=provenance, evidence_result_id=evidence.result_id,
        live_evidence=live, evidence_fingerprint=_evidence_fingerprint(evidence),
        response_status="200", safe_response_metadata={"Content-Type": "text/plain"},
        bounded_preview="safe", valid_until_epoch=200)
    repo = ResearchStateRepository(Path(directory), program_id)
    decision = admit_external_controlled_evidence(
        repository=repo, record=record, scope=scope, authorization=auth, mission=mission,
        controlled_request=request, evidence_result=evidence, live_evidence=live,
        current_epoch=100)
    return decision, repo, record


def mutate_record_file(repo, mutate):
    """Rewrite the persisted research-state JSON for a single repository."""
    path = repo.path
    payload = json.loads(path.read_text(encoding="utf-8"))
    mutate(payload)
    path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")


# ------------------------------------------------------------- A1 positive


def test_boundary_cli_derives_requirements_and_stops(chain):
    code, out, err = run_boundary(cli_args(chain))
    assert code == 0, err
    payload = json.loads(out)
    assert payload["schema_version"] == "bbh-research-boundary-presentation-v1"
    result = payload["boundary"]
    assert result["program_id"] == PROGRAM
    assert result["boundary"] == "STOP"
    assert result["authorization_implied"] is False
    assert result["snapshot_id"] == chain["snapshot"].snapshot_id
    assert result["requirement_categories"]
    # The boundary emits requirements only: no task, no approval, no request.
    for forbidden in ("tasks", "approvals", "authorizations", "requests", "candidates"):
        assert forbidden not in result
    assert payload["semantic_artifact_ids"] == []


def test_boundary_cli_publishes_when_asked(chain):
    root = chain["tmp_path"]
    code, out, err = run_boundary(cli_args(
        chain, summary_root=str(root / "summaries"), binding_root=str(root / "bindings")))
    assert code == 0, err
    assert (root / "summaries").is_dir()
    assert (root / "bindings").is_dir()
    published = [item.name for item in sorted((root / "summaries").iterdir())]
    assert published, "the summary store must persist the derived summary"


def test_boundary_cli_refuses_masqueraded_fixture_sources(chain):
    """A retained record is not an admissible research source context."""
    active = ActiveContext(chain["designation"], chain["snapshot"])
    with pytest.raises(boundary.BoundaryViolation):
        # The raw ObservedLinkSet is not an ObservedLinkResearchContext.
        boundary.derive_evidence_bound_research(
            active_context=active, program_id=PROGRAM, sources=(record(),),
            snapshot_store=chain["store"], observed_link_store=chain["links"],
            scope_validator=active._private_validator(), operation_id=OPERATION_ID)
    with pytest.raises(boundary.BoundaryViolation):
        # A plain mapping cannot masquerade as a retained source either.
        boundary.derive_evidence_bound_research(
            active_context=active, program_id=PROGRAM,
            sources=({"program_id": PROGRAM, "expected_source_result_id": RESULT_ID},),
            snapshot_store=chain["store"], observed_link_store=chain["links"],
            scope_validator=active._private_validator(), operation_id=OPERATION_ID)


# ------------------------------------------------------------- A1 refusals


@pytest.mark.parametrize("mutation", [
    pytest.param({"program_id": "foreign-program"}, id="wrong-program"),
    pytest.param({"platform": "hackerone"}, id="wrong-platform"),
    pytest.param({"snapshot_id": "0" * 64}, id="wrong-snapshot"),
    pytest.param({"scope_fingerprint": "1" * 64}, id="wrong-scope-fingerprint"),
    pytest.param({"operation_id": "never-bound"}, id="unbound-operation"),
    pytest.param({"source_result_id": "other-result"}, id="wrong-source-result-id"),
    pytest.param({"source_result_digest": "2" * 64}, id="missing-retained-record"),
])
def test_boundary_cli_refuses_invalid_pinned_input(chain, tmp_path, mutation):
    if "source_result_digest" in mutation:
        # Point at an empty link store so the retained record is genuinely absent.
        mutation["observed_link_root"] = str(tmp_path / "empty")
    code, out, err = run_boundary(cli_args(chain, **mutation))
    assert code == 2
    assert out == ""                      # no partial output
    assert err.strip() == REFUSAL
    # Untrusted values are never echoed back to the operator.
    for leaked in (RESULT_ID, SOURCE, chain["snapshot"].snapshot_id):
        assert leaked not in err


def test_boundary_cli_refuses_wrong_source_digest(chain):
    code, out, err = run_boundary(
        cli_args(chain, source_result_digest="a" * 64))
    assert code == 2 and out == "" and err.strip() == REFUSAL


def _tamper_url(payload):
    payload["observations"][0]["observed_url"] = "https://alpha.test/tampered"


def _corrupt_record(payload):
    payload["observations"][0]["source_result_digest"] = "3" * 64


@pytest.mark.parametrize("mutator", [pytest.param(_tamper_url, id="tampered-bytes"),
                                     pytest.param(_corrupt_record, id="corrupted-digest")])
def test_boundary_cli_refuses_tampered_retained_evidence(chain, mutator):
    path = Path(chain["links"].path_for(KEY))
    payload = json.loads(path.read_text(encoding="utf-8"))
    mutator(payload)
    path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    code, out, err = run_boundary(cli_args(chain))
    assert code == 2 and out == "" and err.strip() == REFUSAL


def test_boundary_cli_refuses_malformed_retained_evidence(chain):
    path = Path(chain["links"].path_for(KEY))
    path.write_text("{this is not json", encoding="utf-8")
    code, out, err = run_boundary(cli_args(chain))
    assert code == 2 and out == "" and err.strip() == REFUSAL


def test_boundary_cli_refuses_foreign_scope_validator(chain):
    """A validator for a different program does not satisfy precondition 5."""
    active = ActiveContext(chain["designation"], chain["snapshot"])
    foreign = validator(program="other-program", hosts=("other.test",))
    with pytest.raises(boundary.BoundaryViolation):
        boundary.derive_evidence_bound_research(
            active_context=active, program_id=PROGRAM, sources=(context(),),
            snapshot_store=chain["store"], observed_link_store=chain["links"],
            scope_validator=foreign, operation_id=OPERATION_ID)


def test_boundary_cli_refuses_approval_as_authorization(chain):
    """The boundary result cannot be turned into permission by construction."""
    code, out, _ = run_boundary(cli_args(chain))
    result = json.loads(out)["boundary"]
    assert result["authorization_implied"] is False
    assert result["boundary"] == "STOP"
    # The same derivation through the API keeps the invariant.
    active = ActiveContext(chain["designation"], chain["snapshot"])
    api = boundary.derive_evidence_bound_research(
        active_context=active, program_id=PROGRAM, sources=(context(),),
        snapshot_store=chain["store"], observed_link_store=chain["links"],
        scope_validator=active._private_validator(), operation_id=OPERATION_ID)
    assert api.authorization_implied is False and api.boundary == "STOP"


# ------------------------------------------------------- A1 replay / determinism


def test_boundary_cli_replay_is_byte_identical(chain):
    first = run_boundary(cli_args(chain))
    second = run_boundary(cli_args(chain))
    assert first == second
    assert first[0] == 0


def test_boundary_cli_fresh_process_replay_is_byte_identical(chain):
    args = cli_args(chain)
    one = run_boundary_process(args)
    two = run_boundary_process(args)
    assert one[0] == two[0] == 0, (one[2], two[2])
    assert one[1] == two[1]
    # The fresh-process output must equal the in-process output.
    in_process = run_boundary(args)
    assert in_process[1] == one[1]


def test_boundary_cli_fresh_process_refusal_fails_closed(chain):
    one = run_boundary_process(cli_args(chain, program_id="foreign-program"))
    two = run_boundary_process(cli_args(chain, program_id="foreign-program"))
    assert one[0] == two[0] == 2
    assert one[1] == two[1] == ""
    assert one[2].strip() == REFUSAL


# ------------------------------------------- A1 RECORDED_EVIDENCE replay path


def test_admitted_external_evidence_replays_into_the_surface(chain, tmp_path):
    decision, repo, _record = admit_external(chain, tmp_path / "evidence_repository")
    assert decision.status is ExternalAdmissionStatus.ADMITTED

    args = cli_args(chain, evidence_repository=str(repo.directory))
    code, out, err = run_boundary(args)
    assert code == 0, err
    payload = json.loads(out)
    assert len(payload["semantic_artifact_ids"]) == 1
    with_evidence = payload["boundary"]["surface_id"]

    # Without the repository the surface differs: the artifact really entered it.
    plain = json.loads(run_boundary(cli_args(chain))[1])
    assert plain["boundary"]["surface_id"] != with_evidence

    # Replay is byte-identical, also in a fresh process.
    assert run_boundary(args)[1] == out
    process = run_boundary_process(args)
    assert process[0] == 0 and process[1] == out, process[2]


def test_admitted_external_evidence_never_completes_a_pattern(chain, tmp_path):
    """A recorded GET baseline is one node; no pattern fires on it alone."""
    _decision, repo, _record = admit_external(chain, tmp_path / "evidence_repository")
    args = cli_args(chain, evidence_repository=str(repo.directory))
    payload = json.loads(run_boundary(args)[1])
    assert payload["boundary"]["authorization_implied"] is False

    active = ActiveContext(chain["designation"], chain["snapshot"])
    summary = build_passive_summary(active_context=active,
                                    observed_link_store=chain["links"], sources=(context(),))
    surface = build_semantic_surface(active_context=active, summary=summary)
    # A passive baseline establishes no vulnerability correlation.
    assert correlate_semantic(surface) == ()
    assert hypotheses_from_semantic_correlations(()) == ()


def test_forged_admitted_evidence_is_refused(chain, tmp_path):
    _decision, repo, _record = admit_external(chain, tmp_path / "evidence_repository")
    mutate_record_file(repo, lambda payload: payload["records"][0].update(
        response_status="500", target_url="https://alpha.test/other"))
    code, out, err = run_boundary(cli_args(chain, evidence_repository=str(repo.directory)))
    assert code == 2 and out == "" and err.strip() == REFUSAL


def test_duplicate_persisted_evidence_is_refused(chain, tmp_path):
    _decision, repo, _record = admit_external(chain, tmp_path / "evidence_repository")
    mutate_record_file(repo, lambda payload: payload["records"].append(
        dict(payload["records"][0])))
    code, out, err = run_boundary(cli_args(chain, evidence_repository=str(repo.directory)))
    assert code == 2 and out == "" and err.strip() == REFUSAL


def test_cross_program_evidence_repository_is_refused(chain, tmp_path):
    """A foreign program's admitted record must never replay in this context."""
    foreign_scope = validator(program="foreign-program", hosts=("alpha.test",)
                              ).get_scope("foreign-program")
    _decision, foreign_repo, _record = admit_external(
        chain, tmp_path / "foreign_repository", program_id="foreign-program",
        scope=foreign_scope)
    # Masquerade: the foreign record is placed inside the in-program repository
    # the boundary is asked to replay.  The record keeps its own program id.
    foreign = json.loads(foreign_repo.path.read_text(encoding="utf-8"))
    repo = ResearchStateRepository(tmp_path / "in_program_repository", PROGRAM)
    repo.path.parent.mkdir(parents=True, exist_ok=True)
    repo.path.write_text(json.dumps({"schema": foreign["schema"], "program_id": PROGRAM,
                                     "events": foreign["events"],
                                     "records": foreign["records"]},
                                    sort_keys=True), encoding="utf-8")
    code, out, err = run_boundary(cli_args(chain, evidence_repository=str(repo.directory)))
    assert code == 2 and out == "" and err.strip() == REFUSAL


def test_corrupted_evidence_repository_is_refused(chain, tmp_path):
    _decision, repo, _record = admit_external(chain, tmp_path / "evidence_repository")
    repo.path.write_text("{corrupted", encoding="utf-8")
    code, out, err = run_boundary(cli_args(chain, evidence_repository=str(repo.directory)))
    assert code == 2 and out == "" and err.strip() == REFUSAL


def test_rejected_evidence_record_is_not_replayed(chain, tmp_path):
    """A record that was rejected rather than admitted produces no artifact."""
    from agent.external_controlled_evidence_admission import (
        ExternalAdmissionStatus as Status, ExternalRejectionReason, _digest,
    )
    _decision, repo, record = admit_external(chain, tmp_path / "evidence_repository")
    rejected = record.to_record(Status.REJECTED, ExternalRejectionReason.DUPLICATE.value)
    rejected["record_id"] = ("rejection-" + record.record_id + "-"
                             + ExternalRejectionReason.DUPLICATE.value)
    material = dict(rejected)
    material.pop("fingerprint", None)
    rejected["fingerprint"] = _digest(material)
    # Retain only the rejection: the replay path must select on status, not shape.
    mutate_record_file(repo, lambda payload: payload.update(records=[rejected]))

    args = cli_args(chain, evidence_repository=str(repo.directory))
    code, out, err = run_boundary(args)
    assert code == 0, err
    assert json.loads(out)["semantic_artifact_ids"] == []


# ------------------------------------------------------ A2 campaign composition


def test_campaign_from_surface_is_honest_when_no_pattern_completes(chain):
    active = ActiveContext(chain["designation"], chain["snapshot"])
    summary = build_passive_summary(active_context=active,
                                    observed_link_store=chain["links"], sources=(context(),))
    surface = build_semantic_surface(active_context=active, summary=summary)
    first = derive_campaign_from_surface(program_id=PROGRAM, surface=surface)
    second = derive_campaign_from_surface(program_id=PROGRAM, surface=surface)

    data = first.to_dict()
    assert data["execution_authorized"] is False
    assert data["decisions"] == []
    assert [item["action_class"] for item in data["actions"]] == ["reassess_opportunity"]
    assert data["stopping_conditions"]
    assert all(item["execution_authorized"] is False for item in data["actions"])
    # Deterministic, byte-stable replay.
    assert first.to_dict() == second.to_dict()
    assert first.to_json() == second.to_json()


def test_campaign_builder_rejects_cross_program_opportunities():
    from agent.capability_aware_test_construction import Capability
    from agent.research_campaign_planning import build_campaign
    from agent.research_intelligence_core import (
        EvidenceStrength, ResearchCost, ResearchOpportunity,
    )
    foreign = ResearchOpportunity(
        "opp-foreign", "foreign-program", "shyp-foreign", None,
        Capability.PARAMETER_POLLUTION, EvidenceStrength.CORRELATED, (0, 0, 0, 0),
        ("cross-program probe",), ResearchCost.LOW, (), None, "needs_more_evidence")
    with pytest.raises(ValueError, match="cross-program"):
        build_campaign(PROGRAM, (foreign,))


def test_campaign_flag_matches_the_boundary_surface(chain, tmp_path):
    code, out, err = run_boundary(cli_args(chain, campaign=True))
    assert code == 0, err
    payload = json.loads(out)
    plan = payload["campaign_plan"]
    assert plan["execution_authorized"] is False
    assert plan["actions"]
    # The campaign surface is the boundary surface: one derivation, one identity.
    plain = json.loads(run_boundary(cli_args(chain))[1])
    assert plain["boundary"]["surface_id"] == payload["boundary"]["surface_id"]
    # Fresh-process replay of the campaign path is byte-identical.
    process = run_boundary_process(cli_args(chain, campaign=True))
    assert process[0] == 0 and process[1] == out, process[2]


# ----------------------------------------------------------- A3 hunt --present


def _workflow(program_id="present-program"):
    program = Program(program_id, "Present",
                      scope=Scope(program_id=program_id,
                                  in_scope=[ScopeAsset(value="example.test")]))
    from agent.workflow_orchestration import WorkflowOrchestrator
    return WorkflowOrchestrator().create_workflow(program, generate_recommendation=False,
                                                  run_analysis=False)


def _candidate(program_id):
    return HighValueCandidate(
        candidate_id="hv-master", program_id=program_id,
        capability=HighValueCapability.PARAMETER_POLLUTION,
        target_reference="https://api.example.test/recorded",
        evidence_references=("recorded:url-master",), reason="offline candidate",
        required_authorization="none", authorization_details=(),
        execution_route="http_get_evidence_check", expected_request_count=1,
        invalidation_conditions=("scope loss",),
        provenance_class=EvidenceProvenance.SIMULATED_OFFLINE)


@pytest.fixture
def cli(tmp_path, monkeypatch):
    from agent.workflow_orchestration import WorkflowOrchestrator
    repo = WorkflowRepository(tmp_path / "workflows")
    orchestrator = WorkflowOrchestrator()
    workflow = _workflow()
    repo.create(workflow)
    monkeypatch.setattr(workflow_command, "load_workflow_repo", lambda *a, **kw: repo)
    monkeypatch.setattr(workflow_command, "load_workflow_orchestrator", lambda *a, **kw: orchestrator)
    monkeypatch.setattr(workflow_command, "get_workflows_dir", lambda *a, **kw: tmp_path / "workflows")
    monkeypatch.setattr(workflow_command, "load_settings", lambda *a, **kw: object())
    return workflow, repo, orchestrator, tmp_path


def hunt_args(workflow, **changes):
    values = dict(workflow_id=workflow.workflow_id, target=None,
                  plan_parameter_discovery=False, present=True, select_candidate=None,
                  operator=None, mission_id=None, json=True)
    values.update(changes)
    return argparse.Namespace(**values)


def test_present_emits_honest_conversion_assessments(cli, monkeypatch, capsys):
    workflow, repo, _orchestrator, _tmp = cli
    candidate = _candidate(workflow.program_id)
    plan = HighValuePlan("bbh-highvalue-v1", workflow.program_id, (candidate,))
    monkeypatch.setattr(workflow_command, "plan_high_value_candidates", lambda wf: plan)
    monkeypatch.setattr(workflow_command, "plan_hunting_candidates",
                        lambda wf: HuntingPlan("bbh-hunting-v1", wf.program_id, ()))
    assert workflow_command.cmd_workflow_hunt(hunt_args(workflow)) == 0

    payload = json.loads(capsys.readouterr().out)
    assessments = payload["high_value_conversion_assessments"]
    assert len(assessments) == 1
    only = assessments[0]
    assert only["status"] == HighValueConversionStatus.NOT_CONVERTIBLE_YET.value
    assert only["test_case_id"] is None
    assert only["required_binding"] == "HighValueCandidate:" + candidate.candidate_id
    assert only["blocker"]


def test_present_reports_no_assessments_for_an_empty_plan(cli, monkeypatch, capsys):
    workflow, _repo, _orchestrator, _tmp = cli
    empty = HighValuePlan("bbh-highvalue-v1", workflow.program_id, ())
    monkeypatch.setattr(workflow_command, "plan_high_value_candidates", lambda wf: empty)
    monkeypatch.setattr(workflow_command, "plan_hunting_candidates",
                        lambda wf: HuntingPlan("bbh-hunting-v1", wf.program_id, ()))
    assert workflow_command.cmd_workflow_hunt(hunt_args(workflow)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["high_value_conversion_assessments"] == []


def test_present_never_reaches_the_network(cli, monkeypatch):
    workflow, _repo, _orchestrator, _tmp = cli
    plan = HighValuePlan("bbh-highvalue-v1", workflow.program_id,
                         (_candidate(workflow.program_id),))
    monkeypatch.setattr(workflow_command, "plan_high_value_candidates", lambda wf: plan)
    monkeypatch.setattr(workflow_command, "plan_hunting_candidates",
                        lambda wf: HuntingPlan("bbh-hunting-v1", wf.program_id, ()))
    with monkeypatch.context() as isolated:
        isolated.setattr("agent.http_get_evidence_adapter.requests.get",
                         lambda *a, **kw: (_ for _ in ()).throw(AssertionError("network reached")))
        isolated.setattr("agent.controlled_execution.ControlledExecutionGate.__init__",
                         lambda self, *a, **kw: (_ for _ in ()).throw(
                             AssertionError("execution surface reached")))
        assert workflow_command.cmd_workflow_hunt(hunt_args(workflow)) == 0


# ------------------------------------------------------------- A4 replan loop


def replan_args(workflow, **changes):
    values = dict(workflow_id=workflow.workflow_id, json=True)
    values.update(changes)
    return argparse.Namespace(**values)


def test_replan_refuses_without_evidence_insights(cli, capsys):
    workflow, _repo, _orchestrator, _tmp = cli
    with pytest.raises(SystemExit) as excinfo:
        workflow_command.cmd_workflow_replan(replan_args(workflow))
    assert excinfo.value.code == 1
    assert "No evidence insights" in capsys.readouterr().err


def test_replan_returns_analyzed_and_consumes_the_insight(cli, capsys):
    from agent.workflow_orchestration import WorkflowState
    workflow, repo, orchestrator, _tmp = cli
    insight = EvidenceInsight(program_id=workflow.program_id, facts="recorded baseline",
                              observations="one parameter observed",
                              information_gaps="no behavioural evidence",
                              restrictions="passive GET only",
                              evidence=["recorded:url-master"], confidence=0.4)
    completed = orchestrator._with_workflow_updates(
        workflow, state=WorkflowState.COMPLETED, evidence_insights=[insight])
    repo.update(completed)

    assert workflow_command.cmd_workflow_replan(replan_args(completed)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["workflow_id"] == completed.workflow_id
    assert payload["state"] == WorkflowState.ANALYZED.value
    assert payload["unprocessed_evidence_insight_ids"] == []
    assert payload["processed_evidence_insight_count"] == 1

    # The persisted workflow is the one the loop now continues from.
    persisted = repo.get(completed.workflow_id)
    assert persisted.state is WorkflowState.ANALYZED
    assert insight.insight_id in persisted.processed_evidence_insight_ids


def test_replan_refuses_foreign_program_insight(cli):
    from agent.workflow_orchestration import WorkflowState
    workflow, repo, orchestrator, _tmp = cli
    foreign = EvidenceInsight(program_id="other-program", facts="x", observations="y",
                              information_gaps="z", restrictions="r", evidence=[],
                              confidence=0.1)
    completed = orchestrator._with_workflow_updates(
        workflow, state=WorkflowState.COMPLETED, evidence_insights=[foreign])
    repo.update(completed)
    with pytest.raises(ValueError):
        orchestrator.replan_from_evidence(completed)


def test_replan_parser_is_registered():
    from bugbounty.cli.main import build_parser
    args = build_parser().parse_args(["workflow", "replan", "wf-replan", "--json"])
    assert args.func is workflow_command.cmd_workflow_replan


# ------------------------------------------------- A5 profile auto-registration


@pytest.fixture
def production_profiles():
    """Every production profile registered, with the registry restored afterwards.

    The registry is process-global and some legacy tests clear it; this fixture
    snapshots and restores so this module cannot perturb another one.
    """
    import agent  # noqa: F401 -- ensures the auto-registration import has run
    for module_name, profile_id in PROFILE_MODULES.items():
        if not VulnerabilityProfileRegistry.is_registered(profile_id):
            # A prior test cleared the process-global registry; reloading the
            # production module re-runs its registration.  Fail-closed by design.
            importlib.reload(sys.modules[module_name])
    snapshot = dict(VulnerabilityProfileRegistry._profiles)
    yield tuple(sorted(VulnerabilityProfileRegistry.all_profile_ids()))
    VulnerabilityProfileRegistry._profiles.clear()
    VulnerabilityProfileRegistry._profiles.update(snapshot)


def test_all_seven_profiles_are_registered(production_profiles):
    assert set(production_profiles) == set(PROFILE_MODULES.values())


def test_registered_profiles_are_fail_closed(production_profiles):
    """A profile only supports a hypothesis whose evidence carries its markers."""
    from agent.vulnerability_hypothesis import VulnerabilityCategory, VulnerabilityHypothesis
    for profile_id in production_profiles:
        profile = VulnerabilityProfileRegistry._profiles[profile_id]
        for category in VulnerabilityCategory:
            hypothesis = VulnerabilityHypothesis(
                hypothesis_id="hyp-probe", program_id=PROGRAM, category=category,
                title="probe", description="probe")
            insight = EvidenceInsight(program_id=PROGRAM, facts="generic",
                                      observations="none", information_gaps="none",
                                      restrictions="none", evidence=(), confidence=0.0)
            # Generic evidence supports no hypothesis, for every profile.
            assert profile.assess_evidence_support(insight, hypothesis) is False
            # Contradiction is a bool either way: it argues against, never for.
            assert isinstance(profile.assess_evidence_contradiction(insight, hypothesis), bool)
        # A registered profile declares a closed surface of its own.
        assert profile.supported_operation_categories
        assert profile.supported_hypothesis_categories


def test_ssrf_profile_never_supports_a_foreign_category(production_profiles):
    """The SSRF ceiling is POTENTIAL and only for its own category."""
    import agent.ssrf_profile as ssrf_profile
    from agent.vulnerability_hypothesis import (
        VulnerabilityCategory, VulnerabilityHypothesis,
    )
    profile = VulnerabilityProfileRegistry._profiles["ssrf_response_analysis"]
    assert profile is ssrf_profile.SSRF_RESPONSE_PROFILE
    foreign = VulnerabilityHypothesis(hypothesis_id="hyp-x", program_id=PROGRAM,
                                      category=VulnerabilityCategory.OPEN_REDIRECT,
                                      title="redirect", description="redirect")
    insight = EvidenceInsight(program_id=PROGRAM, facts="metadata",
                              observations="none", information_gaps="none",
                              restrictions="none", evidence=(), confidence=0.0,
                              extracted_metadata={"ssrf_indicator": "https://probe.test/x"})
    assert profile.assess_evidence_support(insight, foreign) is False


def test_registry_still_rejects_duplicate_registration(production_profiles):
    import agent.ssrf_profile as ssrf_profile
    with pytest.raises(ValueError):
        VulnerabilityProfileRegistry.register(ssrf_profile.SSRF_RESPONSE_PROFILE)


def test_profile_analyzer_failure_stays_failed():
    """An analyzer exception must never inflate a result (unchanged boundary).

    The failing profile is exercised directly: registering it would mutate the
    process-global registry, so it is never registered.
    """
    from agent.vulnerability_hypothesis import (
        VulnerabilityCategory, VulnerabilityHypothesis,
    )
    failing = create_xss_profile_with_exception()
    with pytest.raises(ValueError):
        failing.evidence_analyzer("<html></html>", "bbh_test_marker")
    hypothesis = VulnerabilityHypothesis(
        hypothesis_id="hyp-probe", program_id=PROGRAM,
        category=VulnerabilityCategory.CROSS_SITE_SCRIPTING,
        title="probe", description="probe")
    generic = EvidenceInsight(program_id=PROGRAM, facts="generic", observations="none",
                              information_gaps="none", restrictions="none", evidence=[],
                              confidence=0.0)
    assert failing.assess_evidence_support(generic, hypothesis) is False


# ------------------------------------------------- isolation / frozen invariants


def test_boundary_module_has_no_execution_or_network_surface():
    source = Path(boundary.__file__).read_text(encoding="utf-8")
    for banned in ("import requests", "import httpx", "import socket", "import dns",
                   "import urllib", "subprocess", "os.system",
                   "ControlledExecutionGate(", "HttpGetEvidenceAdapter(",
                   "LiveValidationRunner(", "PROVENANCE_TOKEN_FACTORY",
                   "workflow_orchestration", "WorkflowOrchestrator", "mission_control"):
        assert banned not in source, banned


def test_boundary_cli_introduces_no_new_engine_or_abstraction():
    """A1 is one entry point over the existing chain, not a second engine."""
    source = Path(boundary.__file__).read_text(encoding="utf-8")
    for banned in ("class ResearchTask", "class ResearchPlan", "class PassiveCrawler",
                   "def crawl", "def fetch", "def execute", "def authorize"):
        assert banned not in source, banned


def test_phase31_frozen_artifacts_are_byte_identical():
    proc = subprocess.run([sys.executable, "-B",
                           str(REPO_ROOT / "tools" / "check_phase31_frozen_fingerprints.py")],
                          cwd=str(REPO_ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert "PHASE31_FROZEN_CHECK PASSED: 6 artifacts match" in proc.stdout


def test_activation_files_are_additive_to_the_architecture():
    """No frozen Phase 31 file is modified and no second engine is introduced."""
    for module_name in ("agent.research_campaign_planning", "agent.highvalue_testcase_conversion"):
        module = __import__(module_name, fromlist=["__file__"])
        source = Path(module.__file__).read_text(encoding="utf-8")
        for banned in ("class ResearchTask(", "def execute", "ControlledExecutionGate(",
                       "import requests", "import socket"):
            assert banned not in source, (module_name, banned)


def test_setup_operation_fixture_remains_available():
    """The canonical pinned-context fixture still resolves unchanged."""
    assert callable(setup_operation)
    assert callable(setup_program)
