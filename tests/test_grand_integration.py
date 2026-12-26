"""Grand Integration Phase tests.

Sixteen required categories, all offline and deterministic.  These prove the
provenance-bound research path is one coherent chain, that it cannot reach
execution, and that it never promotes a structural fact into a security
semantic.
"""
import dataclasses
import hashlib
import json
import socket
import subprocess
import sys
from pathlib import Path
from unittest import mock
from agent.phase64_campaign_integrity import scope_fingerprint

import pytest

from agent.offline_research_presentation import ActiveContext
from agent.offline_snapshots import (
    OperationBinding, ProgramScopeSnapshot, SnapshotConflictError, SnapshotError,
    SnapshotStore, SnapshotValidationError,
)
from agent.observed_link_research import ObservedLinkResearchContext
from agent.observed_links import ObservedLinkStore
from agent.passive_evidence_requirements import (
    SEMANTIC_GAP_CATEGORIES, PassiveResearchPlan, PassiveResearchPlanStore,
    build_passive_research_plan,
)
from agent.passive_observation_inventory import (
    PassiveResearchSummary, PassiveSummaryStore, build_passive_summary,
)
from agent.research_loop_boundary import (
    BoundaryResult, BoundaryViolation, ResearchLoopBoundary,
    derive_evidence_bound_research,
)
from agent.semantic_evidence_binding import (
    SemanticBindingStore, SemanticEvidenceBinding, build_semantic_binding,
    build_semantic_surface,
)
from agent.provenance_identity import (
    ProvenanceClass, analysis_result_identity, evidence_insight_identity,
)
from agent.attack_surface_intelligence import (
    SemanticEvidenceGap, SemanticStatus, SemanticSurfaceGraph,
)
from agent.research_intelligence_core import correlate_semantic
from agent.analyst import AnalysisResult
from agent.evidence_intelligence import EvidenceInsight
from agent.vulnerability_intelligence import VulnerabilityIntelligence
from agent.vulnerability_knowledge import (
    ReasoningInsight, VulnerabilityKnowledgePattern, VulnerabilityReasoningEngine,
)
from agent.vulnerability_intelligence import VulnerabilityCategory
from models.program import Program
from tests.test_observed_link_research import (
    PROGRAM, KEY, RESULT_ID, SOURCE, context, record, saved, validator,
)
from tests.test_offline_research_presentation import setup_operation

OPERATION = "offline-operation"


def setup_program(root, program_id=PROGRAM, hosts=("alpha.test",)):
    """Capture and pin a scope snapshot for an arbitrary program id."""
    scope = validator(program=program_id, hosts=hosts).get_scope(program_id)
    material = json.dumps(scope.to_dict(), sort_keys=True,
                          separators=(",", ":")).encode()
    # The snapshot still captures the FULL published bytes; the DIGEST is the
    # identity form, so a re-read never moves the pin.
    snapshot = ProgramScopeSnapshot.capture(
        program_id=program_id, platform="other", scope_json=material,
        expected_scope_fingerprint=scope_fingerprint(scope),
        origin_kind="explicit-scope-capture", origin_record_id="synthetic-program",
    )
    store = SnapshotStore(root / "snapshots")
    store.publish_snapshot(snapshot)
    designation = store.bind_operation(
        OPERATION, expected_program_id=program_id, expected_platform="other",
        expected_snapshot_id=snapshot.snapshot_id,
        expected_scope_fingerprint=snapshot.scope_fingerprint,
    )
    return store, designation, snapshot


@pytest.fixture
def chain(tmp_path):
    """Full retained-evidence chain pinned to one operation."""
    store, designation, snapshot = setup_program(tmp_path)
    links = saved(tmp_path / "evidence", record())
    active = ActiveContext(designation, snapshot)
    summary = build_passive_summary(active_context=active, observed_link_store=links,
                                    sources=(context(),))
    surface = build_semantic_surface(active_context=active, summary=summary)
    return dict(tmp_path=tmp_path, store=store, designation=designation,
                snapshot=snapshot, links=links, active=active, summary=summary,
                surface=surface)


# ---------------------------------------------------------------- 1. focused

def test_focused_producer_emits_structural_fact_and_honest_gaps(chain):
    surface = chain["surface"]
    statuses = {o.semantic_status for o in surface.observations}
    assert statuses == {SemanticStatus.STRUCTURAL_FACT}
    assert {o.node_type for o in surface.observations} == {"parameter"}
    assert len(surface.gaps) > 0
    assert all(g.status == "not_established" for g in surface.gaps)
    binding = build_semantic_binding(active_context=chain["active"], summary=chain["summary"])
    envelope = binding.to_dict()
    assert envelope["authorization_implied"] is False
    assert envelope["vulnerability_confirmed"] is False
    assert envelope["execution_ready"] is False
    assert envelope["boundary"] == "STOP"


# ------------------------------------------------------- 2. semantic vocabulary

def test_semantic_gap_categories_are_honest_requirements(chain):
    plan = build_passive_research_plan(active_context=chain["active"],
                                       summary=chain["summary"],
                                       semantic_surface=chain["surface"])
    categories = {r.to_dict()["category"] for r in plan.requirements}
    assert categories & SEMANTIC_GAP_CATEGORIES
    for requirement in plan.requirements:
        data = requirement.to_dict()
        # A requirement describes missing evidence, never an exploit to run.
        assert "run" not in data["completion_criterion"].lower()
        assert data["status"] == "unresolved"


def test_structural_plan_is_byte_identical_to_pre_semantic_form(chain):
    active, summary = chain["active"], chain["summary"]
    plain = build_passive_research_plan(active_context=active, summary=summary)
    assert "semantic_dependencies" not in plain.to_dict()
    assert plain.semantic_requirement_count == 0
    # The same derivation reached without a surface must not change identity.
    assert build_passive_research_plan(active_context=active, summary=summary
                                       ).payload_json == plain.payload_json


# ------------------------------------------------------------- 3. determinism

def test_determinism_two_derivations_are_byte_identical(chain):
    active, summary = chain["active"], chain["summary"]
    first = build_semantic_surface(active_context=active, summary=summary)
    second = build_semantic_surface(active_context=active, summary=summary)
    assert first.surface_id == second.surface_id
    plan_a = build_passive_research_plan(active_context=active, summary=summary,
                                         semantic_surface=first)
    plan_b = build_passive_research_plan(active_context=active, summary=summary,
                                         semantic_surface=second)
    assert plan_a.payload_json == plan_b.payload_json


# ------------------------------------------------------- 4. fresh-process replay

FRESH_PROCESS_SCRIPT = """
import json, sys
sys.path.insert(0, ".")
from tests.test_grand_integration import setup_program, load_chain
print(load_chain(sys.argv[1]).hex())
"""


def load_chain(root):
    from tests.test_observed_link_research import context, record, saved
    from agent.offline_research_presentation import ActiveContext
    from agent.passive_observation_inventory import build_passive_summary
    from agent.semantic_evidence_binding import build_semantic_surface
    from agent.passive_evidence_requirements import build_passive_research_plan
    store, designation, snapshot = setup_program(Path(root))
    links = saved(Path(root) / "evidence", record())
    active = ActiveContext(designation, snapshot)
    summary = build_passive_summary(active_context=active, observed_link_store=links,
                                    sources=(context(),))
    surface = build_semantic_surface(active_context=active, summary=summary)
    plan = build_passive_research_plan(active_context=active, summary=summary,
                                       semantic_surface=surface)
    return plan.payload_json


@pytest.mark.parametrize("kind", ["plan", "surface"])
def test_fresh_process_replay_is_byte_identical(chain, tmp_path, kind):
    root = tmp_path / "replay"
    root.mkdir()
    # Rebuild the retained evidence under the replay root.
    store, designation, snapshot = setup_program(root)
    saved(root / "evidence", record())
    in_process = load_chain(str(root))
    out = subprocess.run(
        [sys.executable, "-c", FRESH_PROCESS_SCRIPT, str(root)],
        capture_output=True, text=True, cwd=str(Path.cwd()), timeout=120)
    assert out.returncode == 0, out.stderr
    assert bytes.fromhex(out.stdout.strip()) == in_process


# ---------------------------------------------------- 5/6. cross-program / scope

def test_cross_scope_surface_is_refused(tmp_path):
    left = tmp_path / "left"
    right = tmp_path / "right"
    l_store, l_desig, l_snap = setup_program(left)
    r_store, r_desig, r_snap = setup_program(right, hosts=("beta.test",))
    l_links = saved(left / "evidence", record())
    l_active = ActiveContext(l_desig, l_snap)
    summary = build_passive_summary(active_context=l_active, observed_link_store=l_links,
                                    sources=(context(),))
    surface = build_semantic_surface(active_context=l_active, summary=summary)
    r_active = ActiveContext(r_desig, r_snap)
    with pytest.raises(SnapshotError):
        build_passive_research_plan(active_context=r_active, summary=summary,
                                    semantic_surface=surface)


def test_cross_program_summary_is_refused(chain, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    o_store, o_desig, o_snap = setup_program(other, program_id="research-b")
    o_active = ActiveContext(o_desig, o_snap)
    with pytest.raises(SnapshotError):
        build_passive_research_plan(active_context=o_active, summary=chain["summary"])


# ---------------------------------------------------- 7. provenance corruption

def test_tampered_summary_is_refused(chain):
    raw = json.loads(chain["summary"].payload_json.decode("utf-8"))
    raw["counts"]["observations"] += 100
    tampered_bytes = json.dumps(raw, sort_keys=True).encode("utf-8")
    active = chain["active"]
    with pytest.raises(SnapshotError):
        PassiveResearchSummary(tampered_bytes)
    with pytest.raises(SnapshotError):
        build_passive_research_plan(active_context=active,
                                    summary=PassiveResearchSummary(tampered_bytes))


def test_tampered_plan_payload_is_refused(chain):
    raw = json.loads(build_passive_research_plan(
        active_context=chain["active"], summary=chain["summary"]).payload_json.decode())
    raw["authorization_implied"] = True
    with pytest.raises(SnapshotError):
        PassiveResearchPlan(json.dumps(raw, sort_keys=True).encode(), chain["summary"])


def _trusted_artifact(program_id=PROGRAM):
    from agent.trusted_capability_semantics import (
        SemanticType, TrustedSemanticArtifact, TrustedSemanticSource,
    )
    return TrustedSemanticArtifact(
        artifact_id="ta-" + "a" * 12, program_id=program_id,
        candidate_binding="HighValueCandidate:synthetic",
        capability="synthetic-capability", semantic_type=SemanticType.PRINCIPAL_PAIR,
        source_evidence_ids=("evidence-1",),
        provenance_reference="phase44:synthetic-fingerprint",
        source=TrustedSemanticSource.TRUSTED_TEST_FIXTURE)


def test_binding_replay_requires_the_same_artifacts(chain):
    artifact = _trusted_artifact()
    binding = build_semantic_binding(active_context=chain["active"],
                                     summary=chain["summary"],
                                     semantic_artifacts=(artifact,))
    assert binding.semantic_artifact_ids
    with pytest.raises(SnapshotError):
        # Replay without the artifacts that were admitted at build time.
        SemanticEvidenceBinding(binding.payload_json, chain["summary"], ())


# ------------------------------------------- 8. AI missing-provenance / id() fix

def test_analysis_result_identity_is_content_derived_not_memory():
    a = AnalysisResult(program_id=PROGRAM, facts="f", observations="o",
                       information_gaps="g", restrictions="r",
                       areas_of_interest="a", confidence=0.5)
    b = AnalysisResult(program_id=PROGRAM, facts="f", observations="o",
                       information_gaps="g", restrictions="r",
                       areas_of_interest="a", confidence=0.5)
    assert analysis_result_identity(a) == analysis_result_identity(b)


def test_evidence_insight_identity_is_content_derived_not_memory():
    a = EvidenceInsight(program_id=PROGRAM, facts="f", observations="o",
                        information_gaps="g", restrictions="r", confidence=0.5)
    b = EvidenceInsight(program_id=PROGRAM, facts="f", observations="o",
                        information_gaps="g", restrictions="r", confidence=0.5)
    assert evidence_insight_identity(a) == evidence_insight_identity(b)


def test_no_memory_address_or_uuid_in_live_provenance():
    program = Program(program_id=PROGRAM, name="T", platform="other",
                      url="https://alpha.test")
    analysis = AnalysisResult(program_id=PROGRAM,
                              facts="Login endpoint exposes a server header.",
                              observations="Missing security header X-Frame-Options and CSP.",
                              information_gaps="Missing authentication details for the admin area.",
                              restrictions="scope only", areas_of_interest="auth",
                              confidence=0.8, evidence=["evidence-string-1"])
    candidates = VulnerabilityIntelligence().generate_candidates(
        program=program, analysis_result=analysis)
    assert candidates, "fixture should produce at least one candidate"
    for candidate in candidates:
        notes = candidate.provenance_notes
        assert "provenance_class=" in notes
        assert "0x" not in notes, "memory address leaked into provenance"
        assert candidate.evidence_references, (
            "candidate derived from AI output must record its grounding")
        serialized = json.dumps(dataclasses.asdict(candidate))
        assert "0x" not in serialized
        # AI-produced candidates are proposals, never authoritative evidence.
        assert candidate.verification_required is True


def test_reasoning_insight_ids_stable_across_repeated_runs():
    program = Program(program_id=PROGRAM, name="T", platform="other",
                      url="https://alpha.test")
    insight = EvidenceInsight(program_id=PROGRAM,
                              facts="User profile contains object id: 12345.",
                              observations="obs", information_gaps="g",
                              restrictions="r", confidence=0.7)
    pattern = VulnerabilityKnowledgePattern(
        knowledge_id="kp-test-object-ref",
        vulnerability_category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
        name="Object Reference Pattern",
        description="Pattern detecting object references",
        indicators=["object id"],
        provenance_notes="test fixture",
    )
    engine = VulnerabilityReasoningEngine([pattern])
    first = engine.reason_about_evidence(program=program, evidence_insight=insight)
    second = engine.reason_about_evidence(program=program, evidence_insight=insight)
    assert [i.insight_id for i in first] == [i.insight_id for i in second]
    assert first, "fixture should produce at least one reasoning insight"


def test_ai_vs_deterministic_provenance_class_stamping():
    program = Program(program_id=PROGRAM, name="T", platform="other",
                      url="https://alpha.test")
    analysis = AnalysisResult(program_id=PROGRAM,
                              facts="Server header reveals technology versions.",
                              observations="Missing security header X-Frame-Options.",
                              information_gaps="Missing authentication on admin area.",
                              restrictions="r", areas_of_interest="a", confidence=0.6)
    candidates = VulnerabilityIntelligence().generate_candidates(program=program,
                                                                analysis_result=analysis)
    assert candidates
    labels = {c.provenance_notes.split()[-1] for c in candidates}
    assert "provenance_class=" + ProvenanceClass.AI_ANALYSIS.value in labels


# ------------------------------------------------- 9. semantic overclaim refusal

def test_non_parameter_node_cannot_become_a_structural_fact():
    from agent.attack_surface_intelligence import SemanticObservation
    with pytest.raises(ValueError):
        SemanticObservation(
            program_id=PROGRAM, scope_fingerprint="f" * 64, snapshot_id="s" * 64,
            node_type="object_identifier", identity="obj-1",
            semantic_status=SemanticStatus.STRUCTURAL_FACT,
            evidence_class="retained_observed_link",
            derivation_rule="rule", derivation_rule_version="v1",
            source_reference_id="r" * 64, source_result_digest="d" * 64,
            evidence_origin="retained_observed_link")


def test_correlate_semantic_refuses_untrusted_nodes(chain):
    from agent.research_intelligence_core import correlate_semantic
    surface = chain["surface"]
    # Every observation is a structural fact, so correlation must yield nothing
    # rather than promoting parameters into security semantics.
    correlations = correlate_semantic(surface)
    assert correlations == ()


# --------------------------------------------------- 10. human approval boundary

def test_boundary_result_creates_no_task_and_no_authorization(chain):
    result = derive_evidence_bound_research(
        active_context=chain["active"], program_id=PROGRAM, sources=(context(),),
        snapshot_store=chain["store"], observed_link_store=chain["links"],
        scope_validator=validator(), operation_id=OPERATION)
    assert type(result) is BoundaryResult
    assert result.authorization_implied is False
    assert result.boundary == "STOP"
    assert result.provenance_class == ProvenanceClass.DETERMINISTIC_EVIDENCE_BOUND.value
    # A research requirement is not an executable task and not permission.
    assert not hasattr(result, "task") and not hasattr(result, "tasks")


def test_boundary_preconditions_all_refuse(chain):
    base = dict(active_context=chain["active"], program_id=PROGRAM,
                sources=(context(),), snapshot_store=chain["store"],
                observed_link_store=chain["links"], scope_validator=validator(),
                operation_id=OPERATION)
    cases = {
        "program": dict(program_id="other"),
        "operation": dict(operation_id="other-op"),
        "context": dict(active_context=None),
        "validator": dict(scope_validator=None),
        "sources": dict(sources=[context()]),
    }
    for label, overrides in cases.items():
        kwargs = dict(base)
        kwargs.update(overrides)
        with pytest.raises(BoundaryViolation):
            derive_evidence_bound_research(**kwargs)


# -------------------------------------------------- 11. authorization separation

def test_requirements_cannot_authorize_execution(chain):
    plan = build_passive_research_plan(active_context=chain["active"],
                                       summary=chain["summary"],
                                       semantic_surface=chain["surface"])
    serialized = json.dumps(plan.to_dict())
    for term in ("authorized", "permission", "approved", "executable"):
        # The plan may honestly say it carries no authority; it must never claim any.
        assert f'"authorization_implied": true' not in serialized
    assert plan.to_dict()["authorization_implied"] is False
    assert plan.to_dict()["boundary"] == "STOP"


# ------------------------------------------------------- 12. execution boundary

EXECUTION_MODULES = (
    "agent.controlled_execution", "agent.live_authorization",
    "agent.live_scope_gate", "agent.live_validation", "agent.mission_control",
    "agent.http_get_evidence_adapter",
)


def test_boundary_module_imports_no_execution_path():
    """The boundary must not reference any execution module, statically.

    Checked by source inspection rather than by importing and deleting modules:
    mutating ``sys.modules`` here would corrupt class identity for every later
    test that holds a reference to the execution layer.
    """
    import inspect
    import agent.research_loop_boundary as boundary_module
    source = inspect.getsource(boundary_module)
    for module in EXECUTION_MODULES:
        assert module not in source, f"boundary references execution module {module}"
    for name, obj in list(vars(boundary_module).items()):
        if inspect.ismodule(obj):
            assert obj.__name__ not in EXECUTION_MODULES, (
                f"boundary imports execution module {obj.__name__}")


# ------------------------------------------------------- 13. Nextcloud negative

def test_nextcloud_style_evidence_yields_gaps_not_promotion(chain):
    """The canonical negative case: no v1->v2 promotion, no fake ActiveContext."""
    surface = chain["surface"]
    # Nothing in the passive surface may be promoted to a trusted semantic.
    assert not [o for o in surface.observations
                if o.semantic_status == SemanticStatus.TRUSTED_SEMANTIC]
    # And the plan must not create hypotheses from structural facts alone.
    from agent.research_intelligence_core import (
        hypotheses_from_semantic_correlations, correlate_semantic,
    )
    correlations = correlate_semantic(surface)
    hypotheses = hypotheses_from_semantic_correlations(correlations)
    assert correlations == () and hypotheses == ()
    # Fresh context must be constructed explicitly; none is synthesized.
    assert build_semantic_surface(active_context=chain["active"],
                                  summary=chain["summary"]).snapshot_id \
        == chain["snapshot"].snapshot_id


# ------------------------------------------------------------- 14. no network

class _NoNetwork:
    """Fail any socket creation or DNS resolution."""

    def __enter__(self):
        self._real = (socket.socket, socket.create_connection, socket.getaddrinfo)

        def refuse(*a, **kw):
            raise AssertionError("network access attempted during offline derivation")

        self._patches = [
            mock.patch.object(socket, "socket", side_effect=refuse),
            mock.patch.object(socket, "create_connection", side_effect=refuse),
            mock.patch.object(socket, "getaddrinfo", side_effect=refuse),
        ]
        for p in self._patches:
            p.start()
        return self

    def __exit__(self, *a):
        for p in reversed(self._patches):
            p.stop()


def test_zero_network_under_socket_guard(chain, monkeypatch):
    monkeypatch.chdir(chain["tmp_path"])
    with _NoNetwork():
        result = derive_evidence_bound_research(
            active_context=chain["active"], program_id=PROGRAM,
            sources=(context(),), snapshot_store=chain["store"],
            observed_link_store=chain["links"], scope_validator=validator(),
            operation_id=OPERATION)
    assert result.plan_id


# ------------------------------------------------------ 15. credential absence

CREDENTIAL_TERMS = ("password", "secret", "api_key", "apikey", "token", "bearer")


def test_no_credential_material_in_any_emitted_artifact(chain):
    binding = build_semantic_binding(active_context=chain["active"],
                                     summary=chain["summary"])
    plan = build_passive_research_plan(active_context=chain["active"],
                                       summary=chain["summary"],
                                       semantic_surface=chain["surface"])
    blobs = [binding.payload_json, plan.payload_json, chain["summary"].payload_json]
    for blob in blobs:
        text = blob.decode("utf-8").lower()
        for term in CREDENTIAL_TERMS:
            assert term not in text, f"credential term {term!r} in emitted artifact"


# --------------------------------------------------------- 16. Phase31 frozen

FROZEN_MANIFEST = Path("tools/phase31_frozen_fingerprints.json")


def test_phase31_frozen_modules_unchanged():
    assert FROZEN_MANIFEST.is_file(), "frozen manifest missing"
    manifest = json.loads(FROZEN_MANIFEST.read_text(encoding="utf-8"))
    artifacts = manifest["artifacts"]
    assert isinstance(artifacts, dict) and artifacts
    for path, expected in artifacts.items():
        resolved = Path(path)
        assert resolved.is_file(), f"frozen module missing: {path}"
        digest = hashlib.sha256(resolved.read_bytes()).hexdigest().upper()
        assert digest == expected, f"frozen module modified: {path}"
    assert len(artifacts) >= 6


def test_phase31_frozen_checker_reports_six():
    out = subprocess.run([sys.executable, "tools/check_phase31_frozen_fingerprints.py"],
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    assert "6 artifacts match" in out.stdout


# ------------------------------------------------- 17. store replay round-trip

def test_plan_store_replay_requires_the_same_surface(chain):
    store_dir = chain["tmp_path"] / "plans"
    plan_store = PassiveResearchPlanStore(store_dir)
    summary_store = PassiveSummaryStore(str(chain["tmp_path"] / "summaries"))
    summary_store.publish(chain["summary"])
    published = plan_store.publish(build_passive_research_plan(
        active_context=chain["active"], summary=chain["summary"],
        semantic_surface=chain["surface"]))
    loaded = plan_store.load(published.plan_id, snapshot_store=chain["store"],
                             designation=chain["designation"],
                             summary_store=summary_store,
                             summary_id=chain["summary"].summary_id,
                             semantic_surface=chain["surface"])
    assert loaded.payload_json == published.payload_json
    # Replay that omits the surface must fail closed.
    with pytest.raises(SnapshotError):
        plan_store.load(published.plan_id, snapshot_store=chain["store"],
                        designation=chain["designation"], summary_store=summary_store,
                        summary_id=chain["summary"].summary_id)


def test_binding_store_round_trip(chain):
    store = SemanticBindingStore(str(chain["tmp_path"] / "bindings"))
    summary_store = PassiveSummaryStore(str(chain["tmp_path"] / "summaries"))
    summary_store.publish(chain["summary"])
    binding = build_semantic_binding(active_context=chain["active"],
                                     summary=chain["summary"])
    published = store.publish(binding)
    loaded = store.load(published.surface_id, snapshot_store=chain["store"],
                        designation=chain["designation"], summary_store=summary_store,
                        summary_id=chain["summary"].summary_id)
    assert loaded.surface_id == published.surface_id
    assert loaded.provenance_class == ProvenanceClass.DETERMINISTIC_EVIDENCE_BOUND.value


# -------------------------------------------- 18. orchestrator wiring + symmetry

def test_orchestrator_records_boundary_result_and_round_trips(chain):
    from agent.workflow_orchestration import (
        ResearchWorkflow, WorkflowOrchestrator, WorkflowState,
    )
    program = Program(program_id=PROGRAM, name="T", platform="other",
                      url="https://alpha.test")
    workflow = ResearchWorkflow(program=program, program_id=PROGRAM,
                                state=WorkflowState.ANALYZED)
    orchestrator = WorkflowOrchestrator()
    updated = orchestrator.derive_evidence_bound_research(
        workflow, active_context=chain["active"], sources=(context(),),
        snapshot_store=chain["store"], observed_link_store=chain["links"],
        scope_validator=validator(), operation_id=OPERATION,
        summary_store=PassiveSummaryStore(str(chain["tmp_path"] / "summaries")),
        binding_store=SemanticBindingStore(str(chain["tmp_path"] / "bindings")))
    assert updated.evidence_bound_research is not None
    assert workflow.evidence_bound_research is None  # immutability preserved
    restored = ResearchWorkflow.from_dict(updated.to_dict())
    assert restored.evidence_bound_research == updated.evidence_bound_research
    assert "evidence_bound_research_derived" in restored.execution_history
