"""Offline synthetic duplicate-parameter campaign (spec sections 31, 32, 37).

THE PURPOSE.  Spec section 31: prove that when the next real campaign produces
legitimate duplicate-parameter evidence, the architecture is ALREADY capable of
consuming it through the whole deterministic pipeline without another
implementation phase.  This module builds an explicitly synthetic evidence
fixture that legitimately satisfies the ``duplicate_parameter_semantics``
evidence contract, then runs the complete chain:

    synthetic evidence
    -> evidence admission (producer, origin-isolated)
    -> trusted semantic producer
    -> semantic surface
    -> duplicate_parameter correlation
    -> deterministic hypothesis
    -> HighValueCandidate
    -> exact missing evidence analysis
    -> ResearchRequirement / PassiveResearchPlan
    -> SecurityTestCase representation boundary (refuses)

THE ISOLATION.  Spec section 32: every synthetic input is marked
``SYNTHETIC_TEST_ONLY``.  The producers route it to ``TRUSTED_TEST_FIXTURE``
provenance with a ``synthetic-test-only:`` reference, never to
``RECORDED_EVIDENCE``.  A synthetic record that would classify as verified
Phase 31 evidence is REFUSED rather than degraded.  Synthetic evidence is never
real evidence, never a finding, never a vulnerability, never an authorization.

THE HONESTY GUARD.  Spec section 44: a synthetic correlation proves architecture
only.  It must not inflate the readiness gate, so
``campaign_readiness()["patterns_reachable_from_passive_evidence"]`` is asserted
to remain empty even after this whole campaign runs.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agent.attack_surface_intelligence import SemanticStatus
from agent.authorized_operation_capabilities import (
    requirement_for_semantic_type,
)
from agent.passive_evidence_requirements import build_passive_research_plan
from agent.passive_observation_inventory import build_passive_summary
from agent.research_intelligence_core import (
    candidate_from_hypothesis, correlate_semantic,
    hypotheses_from_semantic_correlations,
)
from agent.semantic_evidence_binding import (
    build_semantic_binding, build_semantic_surface,
)
from agent.semantic_vocabulary_contract import (
    campaign_readiness, missing_from_vocabulary,
)
from agent.trusted_capability_semantics import (
    TrustedSemanticSource, SemanticType,
)
from agent.trusted_semantic_producers import (
    DUPLICATE_CAPABILITY, DuplicateParameterBinding, ProducerRefusal,
    SYNTHETIC_MARKER, SYNTHETIC_ORIGIN, derive_duplicate_parameter_semantics,
    derive_recorded_request_representation,
)
from agent.offline_research_presentation import ActiveContext
from tests.test_grand_integration import setup_program
from tests.test_observed_link_research import PROGRAM, context, record, saved

TARGET = "https://alpha.test/items?page"
RECORD_ID = "external-evidence-synthetic00000000000d"
RESULT_ID = "synthetic-result"

REPO_ROOT = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------- fixtures

@pytest.fixture
def campaign(tmp_path):
    """One pinned scope, one parameter-bearing endpoint, one passive summary."""
    store, designation, snapshot = setup_program(tmp_path)
    links = saved(tmp_path / "links", record(urls=(TARGET,)))
    active = ActiveContext(designation, snapshot)
    summary = build_passive_summary(active_context=active,
                                    observed_link_store=links, sources=(context(),))
    endpoint_id = summary.to_dict()["inventory"][0]["endpoint_id"]
    return {
        "tmp_path": tmp_path,
        "store": store,
        "designation": designation,
        "snapshot": snapshot,
        "active": active,
        "summary": summary,
        "scope": snapshot.scope_fingerprint,
        "snapshot_id": snapshot.snapshot_id,
        "endpoint_id": endpoint_id,
    }


def synthetic_record(campaign, **over):
    """A record explicitly marked SYNTHETIC_TEST_ONLY (never real evidence).

    It deliberately does NOT carry ``status="admitted"`` with the external
    evidence schema, because that would be a synthetic record masquerading as
    verified Phase 31 evidence (spec section 32).
    """
    base = {
        "record_id": RECORD_ID,
        "program_id": PROGRAM,
        "scope_fingerprint": campaign["scope"][:16],
        "target_url": TARGET,
        "method": "GET",
        "response_status": 200,
        "evidence_result_id": RESULT_ID,
        "synthetic_marker": SYNTHETIC_MARKER,
    }
    base.update(over)
    material = {k: v for k, v in base.items() if k != "fingerprint"}
    base["fingerprint"] = hashlib.sha256(
        json.dumps(material, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()[:16]
    return base


def duplicate_binding(campaign, **over):
    base = dict(
        program_id=PROGRAM,
        target_url=TARGET,
        parameter_name="page",
        submitted_occurrences=2,
        bound_occurrence="last",
        record_id=RECORD_ID,
        evidence_result_id=RESULT_ID,
        endpoint_id=campaign["endpoint_id"],
        synthetic_marker=SYNTHETIC_MARKER,
    )
    base.update(over)
    return DuplicateParameterBinding(**base)


def representation(campaign, **over):
    """The request-representation structural fact, origin-isolated as synthetic."""
    rec = over.pop("record", None) or synthetic_record(campaign)
    return derive_recorded_request_representation(
        rec, campaign["scope"], campaign["snapshot_id"],
        subject_override=campaign["endpoint_id"],
        synthetic_marker=SYNTHETIC_MARKER)


def duplicate_artifact(campaign, **over):
    rec = over.pop("record", None) or synthetic_record(campaign)
    binding = over.pop("binding", None) or duplicate_binding(campaign)
    return derive_duplicate_parameter_semantics(
        rec, binding, campaign["scope"], campaign["snapshot_id"])


def full_surface(campaign):
    """The synthetic campaign surface: representation + duplicate semantic."""
    artifact = duplicate_artifact(campaign)
    rep = representation(campaign)
    surface = build_semantic_surface(
        active_context=campaign["active"], summary=campaign["summary"],
        semantic_artifacts=(artifact,), recorded_structure=(rep,))
    return surface, artifact, rep


# ---------------------------------------------- 31. the synthetic campaign

class TestOfflineSyntheticCampaign:
    """The complete offline chain, proven end to end."""

    def test_baseline_retained_evidence_produces_no_correlation(self, campaign):
        """Before the synthetic evidence, the honest state is zero correlation."""
        surface = build_semantic_surface(active_context=campaign["active"],
                                         summary=campaign["summary"])
        statuses = {o.semantic_status for o in surface.observations}
        assert statuses == {SemanticStatus.STRUCTURAL_FACT}
        assert correlate_semantic(surface) == ()
        categories = {g.category for g in surface.gaps}
        assert "duplicate_parameter_semantics_unavailable" in categories

    def test_synthetic_evidence_establishes_the_trusted_semantic(self, campaign):
        artifact = duplicate_artifact(campaign)
        assert artifact.semantic_type is SemanticType.DUPLICATE_PARAMETER_SEMANTICS
        assert artifact.capability == DUPLICATE_CAPABILITY
        assert artifact.source is TrustedSemanticSource.TRUSTED_TEST_FIXTURE
        assert artifact.provenance_reference.startswith("synthetic-test-only:")
        assert artifact.status.name == "RECORDED"
        # A synthetic artifact is still scope-pinned, so it cannot leak into
        # another program's surface.
        assert artifact.scope_fingerprint == campaign["scope"]

    def test_the_surface_binds_three_nodes_with_correct_trust(self, campaign):
        surface, _artifact, _rep = full_surface(campaign)
        by_type = {o.node_type: o for o in surface.observations}
        assert set(by_type) == {"parameter", "request_representation",
                                "duplicate_parameter_semantics"}
        assert by_type["parameter"].semantic_status is SemanticStatus.STRUCTURAL_FACT
        assert (by_type["request_representation"].semantic_status
                is SemanticStatus.STRUCTURAL_FACT)
        dup = by_type["duplicate_parameter_semantics"]
        assert dup.semantic_status is SemanticStatus.TRUSTED_SEMANTIC
        assert dup.evidence_class == "trusted_semantic_artifact"
        assert dup.evidence_origin == "trusted_test_fixture"
        assert dup.derivation_rule == "admitted_trusted_semantic_artifact"

    def test_synthetic_and_structural_origins_are_distinguishable(self, campaign):
        surface, _artifact, _rep = full_surface(campaign)
        origins = {o.node_type: o.evidence_origin for o in surface.observations}
        assert origins["request_representation"] == SYNTHETIC_ORIGIN
        assert origins["parameter"] == "retained_observed_link"
        assert origins["duplicate_parameter_semantics"] == "trusted_test_fixture"

    def test_the_duplicate_parameter_pattern_correlates(self, campaign):
        surface, _artifact, _rep = full_surface(campaign)
        correlations = correlate_semantic(surface)
        assert len(correlations) == 1
        only = correlations[0]
        assert only.pattern == "duplicate_parameter"
        assert only.capability.value == "parameter_pollution"
        assert only.program_id == PROGRAM
        assert only.scope_fingerprint == campaign["scope"]
        assert only.snapshot_id == campaign["snapshot_id"]
        assert len(only.node_identities) == 3
        assert only.evidence_references, "a correlation must carry evidence"

    def test_a_deterministic_hypothesis_follows(self, campaign):
        surface, _artifact, _rep = full_surface(campaign)
        correlations = correlate_semantic(surface)
        hypotheses = hypotheses_from_semantic_correlations(correlations)
        assert len(hypotheses) == 1
        only = hypotheses[0]
        assert only.capability.value == "parameter_pollution"
        assert only.program_id == PROGRAM
        assert only.status == "supported"
        assert only.supporting_evidence, "a hypothesis must cite its evidence"
        # The hypothesis is anchored to the correlation, not to a guess.
        assert any("semantic:" in ref for ref in only.supporting_evidence)

    def test_a_high_value_candidate_preserves_its_lineage(self, campaign):
        surface, _artifact, _rep = full_surface(campaign)
        hypothesis = hypotheses_from_semantic_correlations(
            correlate_semantic(surface))[0]
        candidate = candidate_from_hypothesis(hypothesis, TARGET)
        assert candidate is not None
        assert candidate.program_id == PROGRAM
        assert candidate.target_reference == TARGET
        assert candidate.evidence_references, "candidate must cite evidence"
        # Synthetic provenance is named, never presented as live.
        assert "simulated" in candidate.provenance_class.value.lower()
        assert candidate.human_approval_required is True
        assert candidate.expected_request_count is None or \
            candidate.expected_request_count >= 1

    def test_remaining_gaps_become_exact_research_requirements(self, campaign):
        surface, _artifact, _rep = full_surface(campaign)
        plan = build_passive_research_plan(active_context=campaign["active"],
                                           summary=campaign["summary"],
                                           semantic_surface=surface)
        categories = {r.to_dict()["category"] for r in plan.requirements}
        # The resolved semantic is gone from the requirements; the unresolved
        # ones remain as precise, answerable questions.
        assert "duplicate_parameter_semantics_unavailable" not in categories
        assert categories, "an honest campaign still has open questions"
        for requirement in plan.requirements:
            data = requirement.to_dict()
            assert data["status"] == "unresolved"
            assert data["source_references"], "a requirement must cite evidence"
        # The plan never implies authorization for any of it.
        assert plan.to_dict()["authorization_implied"] is False

    def test_the_requirement_names_the_exact_future_operation(self, campaign):
        """Spec section 9: the missing semantic maps to one capability."""
        requirement = requirement_for_semantic_type(
            "duplicate_parameter_semantics", "duplicate_parameter")
        assert requirement is not None
        data = requirement.to_dict()
        assert data["capability_id"] == "controlled_duplicate_parameter_observation"
        assert "duplicate_parameter" in data["anchored_pattern"]
        assert data["max_requests"] == 1
        # The requirement carries no target, no credential, no dispatch.
        for key in ("target_url", "hostname", "credential", "authorization_reference"):
            assert key not in data, key
        assert data["redirect_policy"] == "refuse"

    def test_the_binding_replays_byte_identically(self, campaign):
        artifact = duplicate_artifact(campaign)
        rep = representation(campaign)
        binding = build_semantic_binding(
            active_context=campaign["active"], summary=campaign["summary"],
            semantic_artifacts=(artifact,), recorded_structure=(rep,))
        reloaded = build_semantic_binding(
            active_context=campaign["active"], summary=campaign["summary"],
            semantic_artifacts=(artifact,), recorded_structure=(rep,))
        assert binding.payload_json == reloaded.payload_json
        assert binding.surface_id == reloaded.surface_id
        # Replay without the admitted artifacts must refuse: the re-derived
        # surface would no longer carry the trusted node.
        from agent.offline_snapshots import SnapshotError
        from agent.semantic_evidence_binding import SemanticEvidenceBinding
        with pytest.raises(SnapshotError):
            SemanticEvidenceBinding(binding.payload_json, binding.source_summary,
                                    (), (rep,))


# ------------------------------------------ 32. synthetic / real isolation

class TestSyntheticRealIsolation:
    """Spec section 32: the two origins are distinguishable and enforced."""

    def test_a_synthetic_record_is_never_classified_as_phase31_evidence(self, campaign):
        from agent.trusted_semantic_sources import classify_phase31_controlled_external
        with pytest.raises(ValueError):
            classify_phase31_controlled_external(synthetic_record(campaign))

    def test_a_synthetic_record_disguised_as_admitted_is_refused(self, campaign):
        """The strongest isolation: a synthetic record that WOULD pass the real
        classifier is refused, so synthetic input can never become real evidence."""
        disguised = synthetic_record(campaign, status="admitted",
                                     schema_version="bbh-external-controlled-evidence-v1",
                                     provenance_classification="execution_authorized")
        with pytest.raises(ValueError) as excinfo:
            derive_recorded_request_representation(
                disguised, campaign["scope"], campaign["snapshot_id"],
                synthetic_marker=SYNTHETIC_MARKER)
        assert ProducerRefusal.SYNTHETIC_ORIGIN_CONFLICT.value in str(excinfo.value)

    def test_a_real_record_carrying_the_marker_is_refused(self, campaign):
        """A real, verifiable record must not be relabelled synthetic."""
        real = synthetic_record(campaign, status="admitted",
                                schema_version="bbh-external-controlled-evidence-v1",
                                provenance_classification="execution_authorized")
        del real["synthetic_marker"]
        material = {k: v for k, v in real.items() if k != "fingerprint"}
        real["fingerprint"] = hashlib.sha256(
            json.dumps(material, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()[:16]
        with pytest.raises(ValueError) as excinfo:
            derive_duplicate_parameter_semantics(
                real, duplicate_binding(campaign), campaign["scope"],
                campaign["snapshot_id"])
        assert ProducerRefusal.SYNTHETIC_ORIGIN_CONFLICT.value in str(excinfo.value)

    def test_a_wrong_marker_value_is_refused(self, campaign):
        with pytest.raises(ValueError) as excinfo:
            duplicate_binding(campaign, synthetic_marker="SYNTHETIC")
        assert ProducerRefusal.SYNTHETIC_ORIGIN_CONFLICT.value in str(excinfo.value)

    def test_an_unmarked_binding_requires_verified_phase31_evidence(self, campaign):
        """Without the marker the record must pass the real classifier.  A
        marker-carrying record is refused as an origin conflict before that; a
        clean but unverified record is refused by the classifier itself."""
        with pytest.raises(ValueError) as excinfo:
            derive_duplicate_parameter_semantics(
                synthetic_record(campaign),
                duplicate_binding(campaign, synthetic_marker=""),
                campaign["scope"], campaign["snapshot_id"])
        assert ProducerRefusal.SYNTHETIC_ORIGIN_CONFLICT.value in str(excinfo.value)

        clean = synthetic_record(campaign)
        del clean["synthetic_marker"]
        with pytest.raises(ValueError) as excinfo:
            derive_duplicate_parameter_semantics(
                clean, duplicate_binding(campaign, synthetic_marker=""),
                campaign["scope"], campaign["snapshot_id"])
        assert "verified Phase 31 controlled external evidence" in str(excinfo.value)

    def test_a_synthetic_artifact_cannot_be_replayed_as_recorded_evidence(self, campaign):
        """The persisted replay path only mints RECORDED_EVIDENCE from the
        external schema and only under a real candidate binding; a synthetic
        duplicate semantic has no route in and is refused."""
        from agent.trusted_semantic_sources import replay_admitted_semantics
        from agent.research_state_kernel import ResearchStateRepository
        repo = ResearchStateRepository(str(campaign["tmp_path"] / "empty-repo"), PROGRAM)
        with pytest.raises(ValueError):
            replay_admitted_semantics(
                repo, PROGRAM, "DuplicateParameterSemantics:" + "0" * 16,
                DUPLICATE_CAPABILITY, campaign["scope"])


# ---------------------------------------- producer refusal matrix (spec 37)

class TestProducerRefusals:
    """The producer emits nothing unless the evidence contract is satisfied."""

    def test_fewer_than_two_occurrences_refuses(self, campaign):
        with pytest.raises(ValueError) as excinfo:
            duplicate_binding(campaign, submitted_occurrences=1)
        assert ProducerRefusal.NOT_AN_AUTHORIZED_DUPLICATE.value in str(excinfo.value)

    @pytest.mark.parametrize("occurrence", ["second", "unknown", "FIRST", "either"])
    def test_an_ambiguous_bound_occurrence_refuses(self, campaign, occurrence):
        with pytest.raises(ValueError) as excinfo:
            duplicate_binding(campaign, bound_occurrence=occurrence)
        assert ProducerRefusal.AMBIGUOUS_BINDING.value in str(excinfo.value)

    @pytest.mark.parametrize("occurrence", ["first", "last", "combined"])
    def test_the_three_unambiguous_answers_are_accepted(self, campaign, occurrence):
        artifact = duplicate_artifact(
            campaign, binding=duplicate_binding(campaign, bound_occurrence=occurrence))
        assert artifact.semantic_type is SemanticType.DUPLICATE_PARAMETER_SEMANTICS

    def test_cross_program_binding_refuses(self, campaign):
        binding = duplicate_binding(campaign)
        foreign = dict(synthetic_record(campaign), program_id="other-program")
        with pytest.raises(ValueError) as excinfo:
            derive_duplicate_parameter_semantics(
                foreign, binding, campaign["scope"], campaign["snapshot_id"])
        assert ProducerRefusal.BINDING_RECORD_MISMATCH.value in str(excinfo.value)

    @pytest.mark.parametrize("field,value", [
        ("record_id", "external-evidence-other0000000000000"),
        ("evidence_result_id", "other-result"),
        ("target_url", "https://alpha.test/other?page"),
    ])
    def test_binding_record_disagreement_refuses(self, campaign, field, value):
        rec = synthetic_record(campaign)
        binding = duplicate_binding(campaign, **{field: value})
        with pytest.raises(ValueError) as excinfo:
            derive_duplicate_parameter_semantics(
                rec, binding, campaign["scope"], campaign["snapshot_id"])
        assert ProducerRefusal.BINDING_RECORD_MISMATCH.value in str(excinfo.value)

    def test_scope_mismatch_refuses(self, campaign):
        with pytest.raises(ValueError) as excinfo:
            derive_duplicate_parameter_semantics(
                synthetic_record(campaign), duplicate_binding(campaign),
                "0" * 16, campaign["snapshot_id"])
        assert ProducerRefusal.SCOPE_MISMATCH.value in str(excinfo.value)

    @pytest.mark.parametrize("field", ["program_id", "target_url", "parameter_name",
                                       "bound_occurrence", "record_id",
                                       "evidence_result_id", "endpoint_id"])
    def test_incomplete_identity_refuses(self, campaign, field):
        kwargs = {field: ""}
        with pytest.raises(ValueError):
            duplicate_binding(campaign, **kwargs)

    def test_a_binding_is_not_a_trusted_semantic_by_itself(self, campaign):
        """Structurally-similar but unbound input establishes nothing."""
        from agent.attack_surface_intelligence import SemanticObservation
        with pytest.raises(ValueError):
            SemanticObservation(
                program_id=PROGRAM, scope_fingerprint=campaign["scope"],
                snapshot_id=campaign["snapshot_id"],
                node_type="duplicate_parameter_semantics",
                identity="tsem-fabricated000000",
                semantic_status=SemanticStatus.TRUSTED_SEMANTIC,
                evidence_class="ai_statement",
                derivation_rule="invented", derivation_rule_version="v0",
                source_reference_id="ai:guess", source_result_digest="ai:guess",
                evidence_origin="ai_statement")


# -------------------------------------- gap consistency (spec 14, section 19)

class TestGapConsistency:
    """A surface must never say a semantic is both established and unavailable."""

    def test_the_resolved_gap_is_suppressed_for_that_parameter_only(self, campaign):
        baseline = build_semantic_surface(active_context=campaign["active"],
                                          summary=campaign["summary"])
        assert any(g.category == "duplicate_parameter_semantics_unavailable"
                   for g in baseline.gaps)
        surface, _artifact, _rep = full_surface(campaign)
        remaining = [g for g in surface.gaps
                     if g.category == "duplicate_parameter_semantics_unavailable"]
        assert remaining == [], "the resolved semantic must not also be a gap"

    def test_the_producer_and_the_surface_name_the_same_parameter(self, campaign):
        """The anchor contract: the artifact resolves the parameter node the
        structural loop actually created, not a similarly-named one."""
        from agent.trusted_semantic_producers import parameter_anchor
        artifact = duplicate_artifact(campaign)
        structural = build_semantic_surface(
            active_context=campaign["active"], summary=campaign["summary"])
        param_nodes = {o.identity for o in structural.observations
                       if o.node_type == "parameter"}
        anchor = artifact.candidate_binding.split(":", 1)[1]
        assert anchor == parameter_anchor(
            PROGRAM, campaign["endpoint_id"], "page")
        assert anchor in param_nodes

    def test_an_unanchored_artifact_is_refused(self, campaign):
        """Spec section 24: correlation matches by semantic type, so a binding
        anchored at a parameter the surface does not observe must be refused at
        binding time.  Otherwise its evidence would attach to an unrelated
        parameter node (cross-parameter contamination)."""
        binding = duplicate_binding(campaign, parameter_name="session")
        artifact = duplicate_artifact(campaign, binding=binding)
        from agent.offline_snapshots import SnapshotValidationError
        with pytest.raises(SnapshotValidationError) as excinfo:
            build_semantic_surface(
                active_context=campaign["active"], summary=campaign["summary"],
                semantic_artifacts=(artifact,),
                recorded_structure=(representation(campaign),))
        assert "resolves no observed parameter" in str(excinfo.value)


# ------------------------------- 41/44. the honesty guard around the campaign

class TestReadinessGateIsNotInflated:
    """Spec 44: a synthetic correlation proves architecture only."""

    def test_the_readiness_gate_still_reports_zero_reachable_patterns(self, campaign):
        full_surface(campaign)  # the whole synthetic campaign runs
        readiness = campaign_readiness()
        assert readiness["patterns_reachable_from_passive_evidence"] == []
        assert tuple(readiness["violations"]) == ()

    def test_duplicate_parameter_semantics_is_still_missing_from_the_vocabulary(self):
        assert "duplicate_parameter_semantics" in missing_from_vocabulary()

    def test_the_capability_registry_still_validates(self):
        from agent.authorized_operation_capabilities import (
            CAPABILITIES, validate_capabilities)
        # The registry grows as the hunt registers new read primitives; the
        # invariant that matters is that every entry still validates.
        assert len(CAPABILITIES) >= 12
        assert "controlled_authenticated_endpoint_observation" in {
            item.capability_id for item in CAPABILITIES}
        assert validate_capabilities() == ()


# ------------------------------------- 12. the execution boundary (spec 12)

class TestSecurityTestCaseRepresentationRefuses:
    """The tail of the chain: representation yes, execution no."""

    def test_the_requirement_carries_no_dispatch_path(self, campaign):
        from agent import authorized_operation_capabilities as mod
        data = requirement_for_semantic_type(
            "duplicate_parameter_semantics", "duplicate_parameter").to_dict()
        for key in ("target_url", "hostname", "credential_reference",
                    "authorization_reference", "approval_reference"):
            assert key not in data, key
        symbols = [n for n in dir(mod)
                   if "dispatch" in n.lower() or "execute" in n.lower()]
        assert symbols == [], "no symbol may turn a requirement into a request"

    def test_approval_text_never_satisfies_authorization(self, campaign):
        """Spec section 10/11: approval and authorization are independent."""
        requirement = requirement_for_semantic_type(
            "duplicate_parameter_semantics", "duplicate_parameter")
        data = requirement.to_dict()
        approval = " ".join(data["approval_requirements"])
        authorization = " ".join(data["authorization_requirements"])
        assert "approv" in approval.lower()
        assert "authoriz" in authorization.lower()
        # Approval asks the operator; authorization asks an independent gate.
        assert "authoriz" not in approval.lower(), \
            "approval must not imply authorization"
        assert "approv" not in authorization.lower(), \
            "authorization must not imply approval"

    def test_a_case_without_provenance_is_refused(self, campaign):
        from agent.security_test_case import (
            SecurityTestCase, SecurityTestCaseOrigin, SecurityTestCaseValidator,
            TestCaseValidationStatus)
        from agent.controlled_evidence import ControlledOperationCategory
        case = SecurityTestCase(
            test_case_id="tc-synthetic-0000000000000000",
            program_id=PROGRAM, hypothesis_id="shyp-0000000000000000",
            strategy_id="s-1", task_id="t-1", evidence_result_id=RESULT_ID,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            test_objective="observe", test_parameters={},
            authorized_scope_summary="", applicable_restrictions=[],
            evidence_references=[],
            scope_match=None, validation_status=TestCaseValidationStatus.PENDING,
            validation_rationale="", generated_by="synthetic-campaign-test",
            generation_timestamp="1970-01-01T00:00:00Z",
            provenance_notes="SYNTHETIC_TEST_ONLY",
            case_origin=SecurityTestCaseOrigin.VULNERABILITY_HYPOTHESIS,
            source_binding="")
        validator = SecurityTestCaseValidator()
        # No evidence references and no real hypothesis object: the
        # representation refuses rather than degrading.
        assert validator.validate(case, hypothesis=None) is \
            TestCaseValidationStatus.INVALID_MISSING_PROVENANCE


# ------------------------------- 33. the real fixture stays intact (spec 33)

class TestRealFixtureIntegrity:
    def test_the_historical_surface_is_still_reproducible(self):
        path = REPO_ROOT / "data" / "spec4" / "bindings" / "surf-a860588e5301e806.json"
        if not path.exists():
            pytest.skip("historical binding not retained in this checkout")
        data = json.loads(path.read_text())
        surface = data["surface"]
        # The real retained evidence still produces exactly what it legitimately
        # establishes: no synthetic semantics were added to it.
        node_types = {o["node_type"] for o in surface["observations"]}
        assert "duplicate_parameter_semantics" not in node_types
        assert data["execution_ready"] is False
        assert data["vulnerability_confirmed"] is False


# ---------------------- 37/24. cross-process deterministic replay (spec 37)

_REPLAY_RUNNER = '''
import hashlib, json, sys
sys.path.insert(0, {repo!r})
from pathlib import Path
from tests.test_synthetic_duplicate_parameter_campaign import (
    TARGET, RECORD_ID, RESULT_ID, synthetic_record, duplicate_binding,
    representation, duplicate_artifact, full_surface)
from tests.test_grand_integration import setup_program
from tests.test_observed_link_research import PROGRAM, context, record, saved
from agent.offline_research_presentation import ActiveContext
from agent.passive_observation_inventory import build_passive_summary
from agent.research_intelligence_core import correlate_semantic

root = Path(sys.argv[1])
store, designation, snapshot = setup_program(root)
links = saved(root / "links", record(urls=(TARGET,)))
active = ActiveContext(designation, snapshot)
summary = build_passive_summary(active_context=active, observed_link_store=links,
                                sources=(context(),))
campaign = {{"scope": snapshot.scope_fingerprint, "snapshot_id": snapshot.snapshot_id,
            "active": active, "summary": summary,
            "endpoint_id": summary.to_dict()["inventory"][0]["endpoint_id"]}}
surface, artifact, rep = full_surface(campaign)
correlations = correlate_semantic(surface)
print(json.dumps({{"surface_id": surface.surface_id,
                   "artifact_id": artifact.artifact_id,
                   "rep_id": rep.identity,
                   "correlations": [c.correlation_id for c in correlations],
                   "node_count": len(surface.observations)}}))
'''


class TestCrossProcessReplay:
    """Spec 37 case 24: the same synthetic campaign in a fresh interpreter."""

    def test_the_campaign_is_byte_identical_in_a_fresh_process(self, tmp_path):
        script = tmp_path / "replay_campaign.py"
        script.write_text(_REPLAY_RUNNER.format(repo=str(REPO_ROOT)))
        env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}
        result = subprocess.run(
            [sys.executable, str(script), str(tmp_path)],
            capture_output=True, text=True, env=env, timeout=180)
        assert result.returncode == 0, result.stderr[-2000:]
        out = json.loads(result.stdout.strip().splitlines()[-1])
        assert out["correlations"], "the fresh process must also correlate"

        # Same inputs in THIS process must derive the same identities.
        store, designation, snapshot = setup_program(tmp_path / "second")
        links = saved(tmp_path / "second" / "links", record(urls=(TARGET,)))
        active = ActiveContext(designation, snapshot)
        summary = build_passive_summary(active_context=active,
                                        observed_link_store=links, sources=(context(),))
        campaign = {"scope": snapshot.scope_fingerprint,
                    "snapshot_id": snapshot.snapshot_id, "active": active,
                    "summary": summary,
                    "endpoint_id": summary.to_dict()["inventory"][0]["endpoint_id"]}
        surface, artifact, rep = full_surface(campaign)
        assert surface.surface_id == out["surface_id"]
        assert artifact.artifact_id == out["artifact_id"]
        assert rep.identity == out["rep_id"]
        assert len(surface.observations) == out["node_count"]
