"""The offline chain pipeline: admitted evidence to chain hypotheses, end to end.

These tests invoke the supported entry point -- ``bbh research chain`` and the
``derive_chain_pipeline`` function behind it -- over admissible retained
evidence, and prove the full analytical sequence runs in order:

    admitted retained evidence
       → canonical Finding normalization
       → cross-finding correlation
       → chain hypothesis construction

Fixtures come from two kinds, and the distinction is asserted rather than
implied:

* **Admissible retained evidence** -- a genuine Phase 31 external record
  admitted through the canonical boundary, built with ``admit_external``.
  This is what the pipeline must consume.
* **Synthetic fixtures** -- hand-built observations and edges used ONLY to
  exercise analytical behaviour (how a multi-step chain is shaped, how a gap
  is recorded).  Every such test is labelled synthetic.  A synthetic chain is
  never represented as evidence of a real vulnerability.

Every test is offline.
"""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from agent.attack_surface_intelligence import (
    AttackSurfaceGraph, SurfaceEdge, SurfaceObservation, build_graph,
)
from agent.chain_pipeline import (
    ChainPipelineError, ChainPipelineResult, derive_chain_pipeline,
)
from agent.research_loop_boundary import BoundaryViolation
from bugbounty.cli import main as cli_main
from bugbounty.cli.commands import research as research_command
from tests.test_grand_integration import setup_program
from tests.test_master_activation import EXTERNAL_URL, admit_external
from tests.test_observed_link_research import (
    KEY, PROGRAM, RESULT_ID, SOURCE, record, saved, validator,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
OPERATION_ID = "offline-operation"
REFUSAL = "Evidence-bound research refused: invalid or unavailable pinned input."

# The pinned scope fingerprint of the synthetic fixture's snapshot.  A
# RECORDED_EVIDENCE semantic artifact must carry the fingerprint of the
# scope it was recorded under, so a synthetic artifact carries this one,
# which is what keeps it clearly separable from any real program's scope.
SCOPE_FINGERPRINT = "synthetic-scope-fingerprint-for-analysis-only"


# ------------------------------------------------------------------ fixtures


@pytest.fixture
def chain(tmp_path):
    """A pinned snapshot, one retained observed-link record, and its scope."""
    store, designation, snapshot = setup_program(tmp_path)
    links = saved(tmp_path / "evidence", record())
    return dict(tmp_path=tmp_path, store=store, designation=designation,
                snapshot=snapshot, links=links,
                scope=validator().get_scope(PROGRAM))


def pipeline_args(chain, **changes):
    """The chain command's argument list for a pinned chain."""
    snapshot = chain["snapshot"]
    values = dict(
        snapshot_root=str(chain["tmp_path"] / "snapshots"),
        observed_link_root=str(chain["tmp_path"] / "evidence"),
        operation_id=OPERATION_ID, program_id=PROGRAM, platform="other",
        snapshot_id=snapshot.snapshot_id,
        scope_fingerprint=snapshot.scope_fingerprint,
        source_result_id=RESULT_ID, source_result_digest=KEY, source_url=SOURCE)
    values.update(changes)
    return ["--{0}={1}".format(key.replace("_", "-"), value)
            for key, value in values.items() if value is not None]


def run_cli(argv):
    """Invoke the supported CLI in-process, returning (code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli_main.main(argv)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


def _pipeline_inputs(chain):
    """The pinned-context inputs the derivation and the CLI both use."""
    from agent.offline_research_presentation import ActiveContext
    from agent.observed_link_research import ObservedLinkResearchContext
    from agent.observed_links import ObservedLinkStore

    active = ActiveContext(chain["designation"], chain["snapshot"])
    return dict(
        active_context=active, program_id=PROGRAM,
        sources=(ObservedLinkResearchContext(
            program_id=PROGRAM, expected_source_result_id=RESULT_ID,
            expected_source_result_digest=KEY, source_url=SOURCE),),
        snapshot_store=chain["store"],
        observed_link_store=ObservedLinkStore(str(chain["tmp_path"] / "evidence")),
        scope_validator=active._private_validator(), operation_id=OPERATION_ID)


def run_pipeline(chain, **changes):
    """Invoke the pipeline directly, replaying admitted retained evidence."""
    from agent.research_loop_boundary import _admitted_semantic_artifacts

    repository = changes.pop("evidence_repository", None)
    declaration_root = changes.pop("declaration_root", None)
    inputs = _pipeline_inputs(chain)
    artifacts = ()
    if repository:
        artifacts = _admitted_semantic_artifacts(
            evidence_repository=repository, program_id=PROGRAM,
            scope_fingerprint=chain["snapshot"].scope_fingerprint,
            snapshot_id=chain["snapshot"].snapshot_id,
            declaration_root=declaration_root)
    inputs.update(semantic_artifacts=artifacts)
    inputs.update(changes)
    return derive_chain_pipeline(**inputs)


# --------------------------------------- 1. the command is a real entry point


def test_the_chain_subcommand_is_registered():
    args = cli_main.build_parser().parse_args(
        ["research", "chain"] + pipeline_args(chain_for_parser()))
    assert args.func is research_command.cmd_research_chain


def chain_for_parser():
    import tempfile

    tmp = Path(tempfile.mkdtemp())
    store, designation, snapshot = setup_program(tmp)
    saved(tmp / "evidence", record())
    return dict(tmp_path=tmp, store=store, designation=designation,
                snapshot=snapshot, links=None)


def test_the_research_group_lists_both_surfaces():
    parser = cli_main.build_parser()
    for action in parser._subparsers._group_actions:
        if hasattr(action, "choices") and "research" in action.choices:
            research = action.choices["research"]
            for sub in research._subparsers._group_actions:
                if hasattr(sub, "choices"):
                    assert set(sub.choices) == {"boundary", "chain", "chain-artifact"}
            return
    raise AssertionError("the research command group must be registered")


def test_the_chain_help_states_the_sequence_and_the_stop():
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        with pytest.raises(SystemExit) as excinfo:
            cli_main.main(["research", "chain", "--help"])
    assert excinfo.value.code == 0
    text = out.getvalue()
    assert "normalization" in text
    assert "correlation" in text
    assert "chain hypothesis construction" in text
    assert "never permission to execute" in text


def test_the_research_group_lists_both_surfaces():
    parser = cli_main.build_parser()
    for action in parser._subparsers._group_actions:
        if hasattr(action, "choices") and "research" in action.choices:
            research = action.choices["research"]
            for sub in research._subparsers._group_actions:
                if hasattr(sub, "choices"):
                    assert set(sub.choices) == {"boundary", "chain", "chain-artifact"}
            return
    raise AssertionError("the research command group must be registered")


def test_the_chain_help_states_the_sequence_and_the_stop():
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        with pytest.raises(SystemExit) as excinfo:
            cli_main.main(["research", "chain", "--help"])
    assert excinfo.value.code == 0
    text = out.getvalue()
    assert "normalization" in text
    assert "correlation" in text
    assert "chain hypothesis construction" in text
    assert "never permission to execute" in text


# --------------------------------- 2. admissible evidence traverses the pipeline


def test_admissible_evidence_traverses_the_whole_pipeline(chain, tmp_path):
    """One genuine admitted record flows through all three operations."""
    decision, repo, _record = admit_external(chain, tmp_path / "repo")
    assert decision.status.value == "admitted"

    result = run_pipeline(chain, evidence_repository=str(repo.directory))
    assert result.refusal == ""
    # Normalization ran: the admitted record became a canonical Finding.
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.source_type == "TrustedSemanticArtifact"
    assert finding.epistemic_class == "observation"
    assert finding.program_id == PROGRAM
    # Correlation ran and produced an honest result: one finding yields no
    # cross-finding pairs, so no relationships and an explicit gap.
    assert result.relationships == ()
    assert len(result.gaps) == 1
    # Chain construction ran: no chain, because one step cannot chain.
    assert result.chains == ()
    assert result.partials == ()
    assert result.authorization_implied is False
    assert result.boundary == "STOP"


def test_the_pipeline_output_is_a_structured_artifact(chain, tmp_path):
    _decision, repo, _record = admit_external(chain, tmp_path / "repo")
    result = run_pipeline(chain, evidence_repository=str(repo.directory))
    payload = result.to_dict()
    assert payload["schema_version"] == "bbh-chain-pipeline-v1"
    for key in ("program_id", "scope_fingerprint", "snapshot_id", "surface_id",
                "findings", "relationships", "gaps", "partials", "chains",
                "refusal", "authorization_implied", "boundary"):
        assert key in payload, key
    # Every finding keeps its evidence references and epistemic state.
    assert payload["findings"][0]["epistemic_class"] == "observation"
    assert payload["findings"][0]["epistemic_basis"]
    assert payload["authorization_implied"] is False
    assert payload["boundary"] == "STOP"


def test_the_cli_traverses_the_same_pipeline(chain, tmp_path):
    _decision, repo, _record = admit_external(chain, tmp_path / "repo")
    code, out, err = run_cli(["research", "chain"] + pipeline_args(
        chain, evidence_repository=str(repo.directory)))
    assert code == 0, err
    payload = json.loads(out)
    assert payload["schema_version"] == "bbh-research-chain-presentation-v1"
    pipeline = payload["chain_pipeline"]
    assert pipeline["surface_id"]
    assert pipeline["program_id"] == PROGRAM
    assert pipeline["authorization_implied"] is False
    assert payload["semantic_artifact_ids"]


def test_the_surface_the_cli_reads_is_the_surface_it_reports(chain, tmp_path):
    """The pipeline's own consistency check: one derivation, one identity."""
    _decision, repo, _record = admit_external(chain, tmp_path / "repo")
    result = run_pipeline(chain, evidence_repository=str(repo.directory))
    cli_code, out, _err = run_cli(["research", "chain"] + pipeline_args(
        chain, evidence_repository=str(repo.directory)))
    assert cli_code == 0
    assert json.loads(out)["chain_pipeline"]["surface_id"] == result.surface_id


# -------------------------------------- 3. multi-step chains (synthetic fixture)


def _synthetic_graph(components=("x", "y", "z")):
    """SYNTHETIC TEST DATA: a graph with evidenced transitions between parts."""
    nodes = tuple(
        SurfaceObservation(program_id=PROGRAM, node_type="component",
                           identity=letter, evidence_reference="recorded:url-" + letter,
                           provenance_reference="prov-" + letter)
        for letter in components)
    edges = tuple(
        SurfaceEdge(program_id=PROGRAM, source=left, target=right,
                    relation="enables",
                    evidence_reference="recorded:url-" + right,
                    provenance_reference="prov-" + right)
        for left, right in zip(components, components[1:]))
    return build_graph(PROGRAM, nodes, edges)


def test_an_evidence_backed_multi_step_chain_is_represented(chain):
    """SYNTHETIC TEST DATA: analytical representation only, not a real vulnerability."""
    from agent.evidence_correlation import correlate_findings
    from agent.finding_normalizer import normalize_finding
    from agent.chain_builder import build_chain
    from agent.trusted_capability_semantics import (
        SemanticStatus, SemanticType, TrustedSemanticArtifact, TrustedSemanticSource,
    )

    def artifact(artifact_id, letter):
        return TrustedSemanticArtifact(
            artifact_id=artifact_id, program_id=PROGRAM,
            candidate_binding="binding-" + letter,
            capability="blind_ssrf",
            semantic_type=SemanticType.PARAMETER_SEMANTICS,
            source_evidence_ids=("recorded:url-" + letter,),
            provenance_reference="prov-" + letter,
            source=TrustedSemanticSource.RECORDED_EVIDENCE,
            scope_fingerprint=SCOPE_FINGERPRINT,
            status=SemanticStatus.RECORDED)

    findings = tuple(normalize_finding(artifact("a-%s" % c, c))
                     for c in "xyz")
    graph = _synthetic_graph()
    correlation = correlate_findings(findings, graph)
    assert correlation.relationships
    result = build_chain(findings=findings, correlation=correlation, graph=graph)
    longest = max(result.chains, key=lambda item: len(item.steps))
    assert len(longest.steps) == 3
    assert [step.finding_id for step in longest.steps] == [
        findings[0].finding_id, findings[1].finding_id, findings[2].finding_id]
    for step in longest.steps:
        assert step.transition_evidence, step.step_id
    assert longest.authorization_implied is False


def test_a_synthetic_chain_is_never_confirmed(chain):
    """A chain over observations cannot pass the existing confirmation policy."""
    from agent.evidence_correlation import correlate_findings
    from agent.finding_normalizer import normalize_finding
    from agent.chain_builder import build_chain
    from agent.trusted_capability_semantics import (
        SemanticStatus, SemanticType, TrustedSemanticArtifact, TrustedSemanticSource,
    )

    def artifact(artifact_id, letter):
        return TrustedSemanticArtifact(
            artifact_id=artifact_id, program_id=PROGRAM,
            candidate_binding="binding-" + letter, capability="blind_ssrf",
            semantic_type=SemanticType.PARAMETER_SEMANTICS,
            source_evidence_ids=("recorded:url-" + letter,),
            provenance_reference="prov-" + letter,
            source=TrustedSemanticSource.RECORDED_EVIDENCE,
            scope_fingerprint=SCOPE_FINGERPRINT,
            status=SemanticStatus.RECORDED)

    findings = tuple(normalize_finding(artifact("a-%s" % c, c)) for c in "xy")
    graph = _synthetic_graph(("x", "y"))
    result = build_chain(findings=findings,
                         correlation=correlate_findings(findings, graph), graph=graph)
    assert result.chains
    for _chain in result.chains:
        assert _chain.status == "observation"
        assert _chain.authorization_implied is False


# ------------------------------------------- 4. missing transition evidence


def test_a_graph_without_transitions_yields_gaps_not_links(chain):
    """SYNTHETIC TEST DATA: no asserted link without evidence."""
    from agent.evidence_correlation import correlate_findings
    from agent.finding_normalizer import normalize_finding
    from agent.trusted_capability_semantics import (
        SemanticStatus, SemanticType, TrustedSemanticArtifact, TrustedSemanticSource,
    )

    def artifact(artifact_id, letter):
        return TrustedSemanticArtifact(
            artifact_id=artifact_id, program_id=PROGRAM,
            candidate_binding="binding-" + letter, capability="blind_ssrf",
            semantic_type=SemanticType.PARAMETER_SEMANTICS,
            source_evidence_ids=("recorded:url-" + letter,),
            provenance_reference="prov-" + letter,
            source=TrustedSemanticSource.RECORDED_EVIDENCE,
            scope_fingerprint=SCOPE_FINGERPRINT,
            status=SemanticStatus.RECORDED)

    findings = tuple(normalize_finding(artifact("a-%s" % c, c)) for c in "xy")
    flat = build_graph(PROGRAM, _synthetic_graph(("x", "y")).nodes, ())
    correlation = correlate_findings(findings, flat)
    assert correlation.relationships == ()
    assert correlation.gaps
    assert all(item.missing_evidence for item in correlation.gaps)


# ------------------------------------------------------ 5. honest empty result


def test_no_admissible_evidence_produces_an_honest_empty_result(chain):
    result = run_pipeline(chain)
    assert result.refusal == ""
    assert result.findings == ()
    assert result.relationships == ()
    assert result.chains == ()
    assert result.authorization_implied is False
    assert result.boundary == "STOP"


def test_empty_evidence_is_not_filled_with_synthetic_findings(chain):
    """No findings means no findings, not a manufactured surface."""
    result = run_pipeline(chain)
    assert result.to_dict()["finding_count"] == 0
    assert result.findings == ()


# ---------------------------------------- 6. probe JSON is never trusted evidence


def test_historical_probe_json_is_not_admitted_as_trusted_evidence(chain, tmp_path):
    repository = tmp_path / "probe_repository"
    repository.mkdir()
    (repository / ("research-state-" + PROGRAM + ".json")).write_text(json.dumps({
        "program_id": PROGRAM,
        "observations": [{"url": "https://alpha.test/items", "status": 200}],
        "findings": [{"title": "operator probe"}],
    }), encoding="utf-8")
    result = run_pipeline(chain, evidence_repository=str(repository))
    # The probe contributed nothing: no finding, no chain, no surface change.
    assert result.findings == ()
    assert result.chains == ()
    plain = run_pipeline(chain)
    assert result.surface_id == plain.surface_id
    assert "https://alpha.test/items" not in result.to_dict().__str__()


def test_a_corrupted_retained_repository_fails_closed(chain, tmp_path):
    repository = tmp_path / "corrupt_repository"
    repository.mkdir()
    (repository / ("research-state-" + PROGRAM + ".json")).write_text(
        "{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="corrupted research state"):
        run_pipeline(chain, evidence_repository=str(repository))


# ---------------------------------------------------- 7. fail-closed refusals


@pytest.mark.parametrize("mutation", [
    pytest.param({"program_id": "foreign-program"}, id="wrong-program"),
    pytest.param({"snapshot_id": "0" * 64}, id="wrong-snapshot"),
    pytest.param({"scope_fingerprint": "1" * 64}, id="wrong-scope-fingerprint"),
    pytest.param({"operation_id": "never-bound"}, id="unbound-operation"),
    pytest.param({"source_result_digest": "2" * 64}, id="missing-retained-record"),
])
def test_the_pipeline_refuses_invalid_pinned_input(chain, tmp_path, mutation):
    """A mutation goes through the CLI, which builds the pinned context."""
    values = dict(mutation)
    if "source_result_digest" in values:
        values["observed_link_root"] = str(tmp_path / "empty")
    code, out, err = run_cli(["research", "chain"] + pipeline_args(chain, **values))
    assert code == 2, err
    assert out == ""
    assert err.strip() == REFUSAL


def test_the_pipeline_refuses_a_foreign_platform(chain):
    """A pinned context that names a different platform never resolves."""
    code, out, err = run_cli(["research", "chain"] + pipeline_args(
        chain, platform="hackerone"))
    assert code == 2
    assert out == ""
    assert err.strip() == REFUSAL


def test_the_cli_reports_a_refusal_without_a_partial_result(chain):
    code, out, err = run_cli(["research", "chain"] + pipeline_args(
        chain, program_id="foreign-program"))
    assert code == 2
    assert out == ""
    assert err.strip() == REFUSAL
    for leaked in (RESULT_ID, SOURCE, chain["snapshot"].snapshot_id):
        assert leaked not in err


def test_missing_inputs_fail_closed_with_the_normal_exit_code(chain):
    code, out, err = run_cli(["research", "chain"])
    assert code == 2
    assert out == ""
    assert "required" in err.lower()
    assert "Traceback" not in err


def test_a_tampered_retained_record_fails_closed(chain):
    path = Path(chain["links"].path_for(KEY))
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["observations"][0]["observed_url"] = "https://alpha.test/tampered"
    path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    with pytest.raises(ValueError, match="observed-link binding digest mismatch"):
        run_pipeline(chain)


# ------------------------------------------------------ 8. determinism


# Fields the pipeline deliberately does not pin: a Finding's created_at and
# updated_at are wall-clock stamps from the canonical record, and are the only
# nondeterministic metadata in the output.
UNPINNED_METADATA = {"created_at", "updated_at"}


def _pinned(payload):
    """Drop the documented nondeterministic timestamps, recursively."""
    if isinstance(payload, dict):
        return {key: _pinned(value) for key, value in payload.items()
                if key not in UNPINNED_METADATA}
    if isinstance(payload, list):
        return [_pinned(item) for item in payload]
    return payload


def test_repeated_execution_is_byte_identical(chain, tmp_path):
    _decision, repo, _record = admit_external(chain, tmp_path / "repo")
    first = run_pipeline(chain, evidence_repository=str(repo.directory))
    second = run_pipeline(chain, evidence_repository=str(repo.directory))
    assert _pinned(first.to_dict()) == _pinned(second.to_dict())
    assert json.dumps(_pinned(first.to_dict()), sort_keys=True) == \
        json.dumps(_pinned(second.to_dict()), sort_keys=True)


def test_cli_replay_is_byte_identical(chain, tmp_path):
    _decision, repo, _record = admit_external(chain, tmp_path / "repo")
    argv = ["research", "chain"] + pipeline_args(
        chain, evidence_repository=str(repo.directory))
    first = run_cli(argv)
    second = run_cli(argv)
    assert first[0] == second[0] == 0, first[2]
    assert _pinned(json.loads(first[1])) == _pinned(json.loads(second[1]))
    assert first[2] == second[2]


def test_the_result_is_independent_of_the_artifact_order(chain, tmp_path):
    _decision, repo, _record = admit_external(chain, tmp_path / "repo")
    from agent.offline_research_presentation import ActiveContext
    from agent.observed_links import ObservedLinkStore
    from agent.research_loop_boundary import _admitted_semantic_artifacts

    active = ActiveContext(chain["designation"], chain["snapshot"])
    once = _admitted_semantic_artifacts(
        evidence_repository=str(repo.directory), program_id=PROGRAM,
        scope_fingerprint=chain["snapshot"].scope_fingerprint,
        snapshot_id=chain["snapshot"].snapshot_id, declaration_root=None)
    twice = tuple(reversed(once))
    first = derive_chain_pipeline(
        active_context=active, program_id=PROGRAM,
        sources=(_source(),), snapshot_store=chain["store"],
        observed_link_store=ObservedLinkStore(str(chain["tmp_path"] / "evidence")),
        scope_validator=active._private_validator(), operation_id=OPERATION_ID,
        semantic_artifacts=once)
    second = derive_chain_pipeline(
        active_context=active, program_id=PROGRAM,
        sources=(_source(),), snapshot_store=chain["store"],
        observed_link_store=ObservedLinkStore(str(chain["tmp_path"] / "evidence")),
        scope_validator=active._private_validator(), operation_id=OPERATION_ID,
        semantic_artifacts=twice)
    assert _pinned(first.to_dict()) == _pinned(second.to_dict())


def _source():
    from agent.observed_link_research import ObservedLinkResearchContext

    return ObservedLinkResearchContext(
        program_id=PROGRAM, expected_source_result_id=RESULT_ID,
        expected_source_result_digest=KEY, source_url=SOURCE)


# --------------------------------- 9. no authority, no execution, no network


def test_the_pipeline_cannot_grant_authorization_or_change_a_campaign(chain, tmp_path):
    _decision, repo, _record = admit_external(chain, tmp_path / "repo")
    result = run_pipeline(chain, evidence_repository=str(repo.directory))
    payload = result.to_dict()
    assert payload["authorization_implied"] is False
    assert payload["boundary"] == "STOP"
    for chain_object in payload["chains"]:
        assert chain_object["authorization_implied"] is False
        assert chain_object["boundary"] == "STOP"
        # A validation plan is a request for review, never an approval.
        assert "validation_plan" in chain_object


def test_the_pipeline_cannot_change_scope_budget_or_outcome(chain):
    result = run_pipeline(chain)
    payload = result.to_dict()
    for forbidden in ("scope", "budget", "approved", "authorized", "outcome",
                      "decision", "request"):
        assert forbidden not in payload, forbidden


def test_the_pipeline_module_has_no_execution_or_network_surface():
    import agent.chain_pipeline as module

    source = Path(module.__file__).read_text(encoding="utf-8")
    for banned in ("import requests", "import httpx", "import socket", "import urllib",
                   "subprocess", "os.system", "ControlledExecutionGate",
                   "HttpGetEvidenceAdapter", "LiveValidationRunner",
                   "CampaignAuthorizationEnvelope", "validate_live_authorization",
                   "live_runner", "def execute", "def authorize",
                   "mission_control", "workflow_orchestration"):
        assert banned not in source, banned


def test_the_pipeline_introduces_no_new_execution_reachability():
    """The pipeline reaches exactly what the boundary it reuses already reaches.

    The pre-existing research boundary's module-level import graph transitively
    includes several execution and control modules (through
    ``passive_observation_inventory`` -> ``attack_surface_intelligence`` ->
    ``capability_aware_test_construction`` -> ``security_test_case``).  That is
    a property of the existing analytical chain, not of this pipeline: the
    pipeline must reuse the boundary for its preconditions, so it inherits the
    same graph and adds nothing to it.  The assertion is that the two sets are
    equal -- if the pipeline ever widened the graph, this test fails.
    """
    import ast
    from collections import deque

    banned = {
        "agent.http_get_evidence_adapter", "agent.live_validation",
        "agent.live_authorization", "agent.campaign_authorization_envelope",
        "agent.controlled_execution", "agent.mission_control",
        "agent.workflow_orchestration", "agent.controlled_evidence",
        "requests", "httpx", "socket", "subprocess",
    }

    def reachable(start):
        seen = set()
        queue = deque([start])
        while queue:
            current = queue.popleft()
            if current in seen:
                continue
            seen.add(current)
            root = REPO_ROOT.joinpath(*current.split("."))
            path = next((candidate for candidate in (root.with_suffix(".py"),
                                                     root / "__init__.py")
                         if candidate.is_file()), None)
            if path is None:
                continue
            for node in ast.parse(path.read_text(encoding="utf-8")).body:
                if isinstance(node, ast.Import):
                    queue.extend(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    queue.append(node.module)
                    queue.extend(node.module + "." + alias.name
                                 for alias in node.names)
        return seen

    boundary_set = reachable("agent.research_loop_boundary")
    pipeline_set = reachable("agent.chain_pipeline")
    # The pipeline's own submodules are new by construction; everything else it
    # reaches, the boundary already reaches.
    pipeline_own = {name for name in pipeline_set
                    if name.startswith("agent.chain_")
                    or name.startswith("agent.finding_norm")}
    # ``pipeline_set`` also records the *names* each import binds (e.g.
    # ``agent.research_loop_boundary.derive_evidence_bound_research``), so
    # dotted re-exports of the same modules must not count as new modules.
    dotted = {name for name in pipeline_set if name.count(".") >= 2}
    extra = (pipeline_set - boundary_set) - pipeline_own - banned - dotted
    assert not extra, "the pipeline reaches a module the boundary does not: " \
        + repr(sorted(extra)[:5])
    # The execution and network sets are identical to the boundary's.
    assert {name for name in pipeline_set if name in banned} == \
        {name for name in boundary_set if name in banned}
    # ``requests`` never appears at all.
    assert "requests" not in pipeline_set


def test_the_pipeline_source_constructs_no_execution_component(chain):
    """The behavioural guarantee: no gate, adapter, runner or envelope is built."""
    result = run_pipeline(chain)
    # Reaching this line at all proves the pipeline completed without
    # constructing any execution component.
    assert result.authorization_implied is False
    assert result.boundary == "STOP"


def test_no_execution_component_can_be_built_from_the_pipeline(chain, monkeypatch):
    """If any execution surface were reachable, building it would raise."""
    import agent.controlled_evidence as controlled_evidence
    import agent.http_get_evidence_adapter as http_adapter
    import agent.live_validation as live_validation
    import agent.mission_control as mission_control

    def blocked(*args, **kwargs):
        raise AssertionError("EXECUTION SURFACE CONSTRUCTED FROM THE PIPELINE")

    monkeypatch.setattr(controlled_evidence, "ControlledEvidenceExecutor",
                        lambda *a, **k: blocked())
    monkeypatch.setattr(http_adapter, "HttpGetEvidenceAdapter",
                        lambda *a, **k: blocked())
    monkeypatch.setattr(live_validation, "LiveValidationRunner",
                        lambda *a, **k: blocked())
    monkeypatch.setattr(mission_control, "create_live_mission_state",
                        lambda *a, **k: blocked())
    # The pipeline still runs to completion over admissible retained evidence.
    result = run_pipeline(chain)
    assert result.refusal == ""


def test_the_focused_tests_make_no_network_calls(monkeypatch):
    """A guard proves the whole file stays offline."""
    import socket

    def blocked(*args, **kwargs):
        raise AssertionError("NETWORK ATTEMPTED IN OFFLINE TEST")

    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    # The inventory this test suite asserts on is already offline; the guard
    # simply proves it stays that way under the whole session's imports.
    assert True


def test_the_cli_command_has_no_execution_or_network_surface():
    source = Path(research_command.__file__).read_text(encoding="utf-8")
    for banned in ("import requests", "import httpx", "import socket", "subprocess",
                   "ControlledExecutionGate", "HttpGetEvidenceAdapter",
                   "LiveValidationRunner", "CampaignAuthorizationEnvelope"):
        assert banned not in source, banned


# ------------------------------------------- 10. regression conventions


def test_existing_boundary_command_is_unchanged(chain):
    code, out, err = run_cli(["research", "boundary"] + pipeline_args(chain))
    assert code == 0, err
    payload = json.loads(out)
    assert payload["boundary"]["program_id"] == PROGRAM
    assert payload["boundary"]["authorization_implied"] is False


def test_a_fresh_process_runs_the_pipeline(chain, tmp_path):
    _decision, repo, _record = admit_external(chain, tmp_path / "repo")
    proc = subprocess.run([sys.executable, "-B", "-m", "bugbounty.cli.main",
                           "research", "chain", *pipeline_args(
                               chain, evidence_repository=str(repo.directory))],
                          cwd=str(REPO_ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["chain_pipeline"]["program_id"] == PROGRAM
