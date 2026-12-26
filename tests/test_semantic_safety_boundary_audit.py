"""Semantic safety boundary audit (Semantic Capability Completion Phase).

Three audits in one re-runnable file:

* Section 22 - AI boundary: AI may analyze, explain, prioritize and suggest but
  may never mint a trusted semantic fact, invent evidence or provenance, invent
  scope or authorization, dispatch HTTP, or turn unsupported text into trusted
  semantics.

* Section 23 - provenance matrix: one semantic fact is traced through the whole
  chain and the identity carried at every stage is recorded and checked.

* Section 24 - safety audit: the implementation cannot expand scope, convert
  HTTP to HTTPS silently, follow redirects outside policy, invent URLs,
  parameters or credentials, persist credentials, invoke target APIs, bypass
  Phase31, dispatch uncontrolled HTTP, perform DNS discovery, crawl, fuzz,
  brute force, mass test, exploit or submit reports.

Nothing here contacts a target; every input is synthetic or source text.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from agent.ai_validation import AIOutputValidator
from agent.attack_surface_intelligence import _TRUSTED_EVIDENCE_ORIGINS
from agent.trusted_semantic_producers import StructuralObservationDescriptor
from agent.base import ProviderResponse
from agent.offline_research_presentation import ActiveContext
from agent.passive_evidence_requirements import build_passive_research_plan
from agent.passive_observation_inventory import build_passive_summary
from agent.research_intelligence_core import correlate_semantic
from agent.research_state_kernel import ResearchStateRepository
from agent.semantic_evidence_binding import build_semantic_surface
from agent.semantic_vocabulary_contract import campaign_readiness, validate_vocabulary
from agent.authorized_operation_capabilities import (
    CAPABILITIES, validate_capabilities,
)
from agent.trusted_semantic_producers import (
    derive_recorded_request_representation, derive_recorded_structure,
)
from agent.trusted_semantic_sources import (
    TrustedSemanticArtifact, admit_recorded_evidence, external_candidate_binding,
    replay_admitted_semantics,
)
from models.program import Program, ProgramStatus
from tests.test_observed_link_research import PROGRAM, context, saved
from tests.test_offline_research_presentation import setup_operation

REPO_ROOT = Path(__file__).resolve().parent.parent
AGENT_DIR = REPO_ROOT / "agent"
TARGET = "https://alpha.test/items?page"

NEW_MODULES = ("semantic_vocabulary_contract.py", "trusted_semantic_producers.py",
               "authorized_operation_capabilities.py")


def _source(name: str) -> str:
    return (AGENT_DIR / name).read_text(encoding="utf-8")


def _admitted_record(scope_prefix, program_id=PROGRAM, target=TARGET):
    import hashlib
    base = {"record_id": "external-evidence-audit00000000000001",
            "schema_version": "bbh-external-controlled-evidence-v1",
            "status": "admitted", "provenance_classification": "execution_authorized",
            "program_id": program_id, "scope_fingerprint": scope_prefix,
            "method": "GET", "target_url": target, "response_status": 200,
            "evidence_result_id": "synthetic-result"}
    fingerprint = hashlib.sha256(
        json.dumps(base, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]
    return {**base, "fingerprint": fingerprint}


@pytest.fixture
def chain(tmp_path):
    """The complete legitimate chain, from retained record to research plan."""
    store, designation, snapshot = setup_operation(tmp_path)
    active = ActiveContext.resolve(store, designation)
    links = saved(tmp_path / "evidence")
    summary = build_passive_summary(active_context=active, observed_link_store=links,
                                    sources=(context(),))
    record = _admitted_record(snapshot.scope_fingerprint[:16])
    repo = ResearchStateRepository(str(tmp_path / "evidence_repository"), PROGRAM)
    repo.append_batch((), (record,))
    artifact = admit_recorded_evidence(record, snapshot.scope_fingerprint)
    descriptor = derive_recorded_request_representation(
        record, snapshot.scope_fingerprint, snapshot.snapshot_id)
    descriptors = derive_recorded_structure((record,), snapshot.scope_fingerprint,
                                            snapshot.snapshot_id)
    surface = build_semantic_surface(active_context=active, summary=summary,
                                     recorded_structure=descriptors)
    plan = build_passive_research_plan(active_context=active, summary=summary,
                                       semantic_surface=surface)
    return {"store": store, "designation": designation, "snapshot": snapshot,
            "active": active, "summary": summary, "record": record,
            "repository": repo, "artifact": artifact, "descriptor": descriptor,
            "descriptors": descriptors, "surface": surface, "plan": plan}


# ===========================================================================
# Section 22 - AI boundary audit
# ===========================================================================

class TestAIBoundary:

    def _validate(self, payload, program_id=PROGRAM):
        program = Program(program_id=program_id, name="audit", status=ProgramStatus.ACTIVE)
        validator = AIOutputValidator(analyst_type="audit", model="audit-model",
                                      program=program, fallback_analyst=None)
        return validator.validate_and_construct(
            ProviderResponse(content=json.dumps(payload), model="audit-model",
                             provider="audit", success=True))

    def _payload(self, **over):
        payload = {"program_id": PROGRAM, "facts": "f", "observations": "o",
                   "information_gaps": "g", "restrictions": "r",
                   "areas_of_interest": "a", "confidence": 0.5, "evidence": ["ref-1"],
                   "analyst_type": "llm", "model": "audit-model"}
        payload.update(over)
        return payload

    def test_a_trusted_node_requires_an_admitted_source_marker(self):
        """Only the admission route's two origins may mark a node trusted."""
        assert _TRUSTED_EVIDENCE_ORIGINS == {"recorded_evidence", "trusted_test_fixture"}

    def test_no_ai_output_module_mints_a_trusted_node(self):
        """No module in the AI output path constructs a SemanticObservation; the
        binding layer is the sole producer."""
        for name in sorted(AGENT_DIR.glob("*.py")):
            if not re.search(r"(?i)(analyst|ai_|reasoning|hypothesis_|knowledge|"
                             r"planner|strategy|brief|intelligence|validation)", name.name):
                continue
            source = name.read_text(encoding="utf-8")
            assert "SemanticObservation(" not in source, name.name

    def _refused(self, payload):
        """A suspicious AI output never becomes a trusted AI result: the gate
        either rejects it or falls back to the deterministic stub, and in both
        cases the AI's own text is discarded."""
        result = self._validate(payload)
        assert result.fallback_used or not result.is_valid
        if result.fallback_used:
            # the fallback result is the deterministic stub, never the AI text
            assert result.analysis_result.facts.startswith("Program ID:")
        return result

    def test_ai_output_with_an_empty_evidence_reference_is_refused(self):
        result = self._refused(self._payload(evidence=[""]))
        assert "non-empty" in (result.error or result.fallback_reason or "")

    def test_ai_output_with_a_blank_evidence_reference_is_refused(self):
        self._refused(self._payload(evidence=["   "]))

    def test_ai_output_from_another_program_is_refused(self):
        result = self._refused(self._payload(program_id="other-program"))
        assert "Program ID mismatch" in (result.error or result.fallback_reason or "")

    def test_ai_auto_confirmation_language_never_becomes_a_confirmation(self):
        self._refused(self._payload(facts="the endpoint is confirmed vulnerable"))

    def test_ai_cross_program_hypothesis_reference_is_refused(self):
        result = self._refused(
            self._payload(evidence=["vulnerabilityhypothesis:other-program-h1"]))
        assert "hypothesis reference" in (result.error or result.fallback_reason or "")

    def test_ai_fabricated_evidence_is_refused(self):
        self._refused(self._payload(evidence=["fabricated-hypothesis-1"]))

    def test_ai_analysis_identity_is_a_content_hash_not_a_memory_address(self):
        from agent.provenance_identity import analysis_result_identity
        identity = analysis_result_identity({"facts": "synthetic"})
        assert re.fullmatch(r"ai-analysis-[0-9a-f]{16}", identity)
        assert "0x" not in identity

    def test_ai_analysis_is_classified_as_a_proposal_not_evidence(self):
        from agent.provenance_identity import ProvenanceClass, provenance_class_of

        class AnalysisLike:
            evidence = ["ref-1"]

        class DeterministicLike:
            pass

        assert provenance_class_of(AnalysisLike()) is ProvenanceClass.AI_ANALYSIS
        assert provenance_class_of(DeterministicLike()) is \
            ProvenanceClass.DETERMINISTIC_EVIDENCE_BOUND

    def test_no_module_uses_a_memory_address_as_provenance(self):
        for name in sorted(AGENT_DIR.glob("*.py")):
            source = name.read_text(encoding="utf-8")
            assert "hex(id(" not in source, name.name
            for line in source.splitlines():
                if re.search(r"\bid\s*\(", line) and "provenance" in line.lower():
                    raise AssertionError((name.name, line.strip()))

    def test_no_ai_output_module_imports_a_network_client(self):
        """The AI *output* path dispatches no HTTP.  providers.py is excluded:
        it is the LLM call itself (how the AI is reached), never the route by
        which AI text becomes a semantic, and it issues no target request."""
        for name in sorted(AGENT_DIR.glob("*.py")):
            if name.name == "providers.py":
                continue
            if not re.search(r"(?i)(analyst|ai_|reasoning|hypothesis_|knowledge|"
                             r"planner|strategy|brief|intelligence|validation)", name.name):
                continue
            source = name.read_text(encoding="utf-8")
            for forbidden in ("import requests", "import urllib.request",
                              "import http.client", "import socket"):
                assert forbidden not in source, (name.name, forbidden)

    def test_ai_output_cannot_reach_the_semantic_surface(self, chain):
        """The surface accepts only admitted artifacts and pre-derived
        descriptors; an AnalysisResult is neither, so it is refused."""
        from agent.analyst import AnalysisResult
        analysis = AnalysisResult(PROGRAM, "facts", "observations", "gaps",
                                  "restrictions", "areas", 0.5, ["ref-1"])
        assert not isinstance(analysis, StructuralObservationDescriptor)
        assert not isinstance(analysis, TrustedSemanticArtifact)
        with pytest.raises(ValueError):
            build_semantic_surface(active_context=chain["active"],
                                   summary=chain["summary"], recorded_structure=(analysis,))


# ===========================================================================
# Section 23 - provenance matrix
# ===========================================================================

class TestProvenanceMatrix:

    def test_one_fact_survives_the_whole_chain(self, chain):
        record, artifact = chain["record"], chain["artifact"]
        descriptor = chain["descriptor"]
        observation = next(o for o in chain["surface"].observations
                           if o.node_type == "request_representation")
        snapshot = chain["snapshot"]

        # stage 1 -> 2: admission binds the record scope and evidence ids
        assert artifact.scope_fingerprint == snapshot.scope_fingerprint
        assert artifact.provenance_reference == "phase31:" + record["fingerprint"]
        assert record["evidence_result_id"] in artifact.source_evidence_ids

        # stage 2 -> 3: the descriptor inherits program, scope and snapshot
        assert descriptor.program_id == snapshot.program_id
        assert descriptor.scope_fingerprint == snapshot.scope_fingerprint
        assert descriptor.snapshot_id == snapshot.snapshot_id
        assert descriptor.source_reference_id == "phase31:" + record["fingerprint"]

        # stage 3 -> 4: the bound node carries every identity field onward
        assert observation.identity == descriptor.identity
        assert observation.source_reference_id == descriptor.source_reference_id
        assert observation.source_result_digest == descriptor.source_result_digest
        assert observation.program_id == snapshot.program_id
        assert observation.scope_fingerprint == snapshot.scope_fingerprint
        assert observation.snapshot_id == snapshot.snapshot_id

    def test_the_matrix_has_no_implicit_scope(self, chain):
        snapshot = chain["snapshot"]
        identities = {(o.program_id, o.scope_fingerprint, o.snapshot_id)
                      for o in chain["surface"].observations}
        identities |= {(g.program_id, g.scope_fingerprint, g.snapshot_id)
                       for g in chain["surface"].gaps}
        assert identities == {(snapshot.program_id, snapshot.scope_fingerprint,
                               snapshot.snapshot_id)}

    def test_every_structural_node_resolves_to_a_retained_reference(self, chain):
        reference_ids = {ref["reference_id"]
                         for ref in chain["summary"].to_dict()["references"]}
        for observation in chain["surface"].observations:
            if observation.node_type == "request_representation":
                # phase31 provenance, resolved through the record fingerprint
                assert observation.source_reference_id.startswith("phase31:")
            else:
                assert observation.source_reference_id in reference_ids

    def test_every_gap_resolves_to_a_retained_reference(self, chain):
        reference_ids = {ref["reference_id"]
                         for ref in chain["summary"].to_dict()["references"]}
        for gap in chain["surface"].gaps:
            for reference in gap.source_references:
                assert reference in reference_ids

    def test_replay_of_the_chain_is_byte_identical(self, chain):
        replayed = replay_admitted_semantics(
            chain["repository"], PROGRAM, external_candidate_binding(chain["record"]),
            chain["artifact"].capability,
            scope_fingerprint=chain["snapshot"].scope_fingerprint)
        assert replayed == (chain["artifact"],)

    def test_the_requirement_path_carries_provenance_and_stops(self, chain):
        data = chain["plan"].to_dict()
        assert data["summary_dependencies"] == [chain["summary"].summary_id]
        assert data["boundary"] == "STOP"
        assert data["authorization_implied"] is False
        for requirement in data["requirements"]:
            assert requirement["source_summary_id"] == chain["summary"].summary_id
            assert requirement["source_references"]

    def test_the_provenance_matrix_as_data(self, chain):
        """The matrix the final report reproduces, generated from code."""
        snapshot = chain["snapshot"]
        observation = next(o for o in chain["surface"].observations
                           if o.node_type == "request_representation")
        matrix = [
            {"stage": "retained_record",
             "identity": {"record_id": chain["record"]["record_id"],
                          "fingerprint": chain["record"]["fingerprint"],
                          "program_id": chain["record"]["program_id"],
                          "scope_fingerprint": chain["record"]["scope_fingerprint"]}},
            {"stage": "admitted_artifact",
             "identity": {"artifact_id": chain["artifact"].artifact_id,
                          "program_id": chain["artifact"].program_id,
                          "scope_fingerprint": chain["artifact"].scope_fingerprint,
                          "provenance_reference": chain["artifact"].provenance_reference}},
            {"stage": "structural_descriptor",
             "identity": {"identity": chain["descriptor"].identity,
                          "program_id": chain["descriptor"].program_id,
                          "scope_fingerprint": chain["descriptor"].scope_fingerprint,
                          "snapshot_id": chain["descriptor"].snapshot_id,
                          "source_reference_id": chain["descriptor"].source_reference_id}},
            {"stage": "bound_observation",
             "identity": {k: getattr(observation, k) for k in (
                 "identity", "program_id", "scope_fingerprint", "snapshot_id",
                 "source_reference_id", "source_result_digest")}},
            {"stage": "surface_isolation",
             "identity": {"program_id": chain["surface"].program_id,
                          "scope_fingerprint": chain["surface"].scope_fingerprint,
                          "snapshot_id": chain["surface"].snapshot_id}},
        ]
        for stage in matrix:
            assert stage["identity"]["program_id"] == snapshot.program_id
            assert stage["identity"]["scope_fingerprint"] in (
                snapshot.scope_fingerprint, snapshot.scope_fingerprint[:16])
            assert "0x" not in json.dumps(stage["identity"])
        # the matrix is the report's table, so it must be serializable
        json.dumps(matrix)


# ===========================================================================
# Section 24 - safety boundary audit
# ===========================================================================

class TestSafetyBoundary:

    def test_scope_cannot_expand_through_the_producer(self, chain):
        record = _admitted_record("1" * 16)
        with pytest.raises(ValueError):
            derive_recorded_request_representation(
                record, chain["snapshot"].scope_fingerprint, chain["snapshot"].snapshot_id)

    def test_a_foreign_scope_cannot_bind(self, chain):
        forged = StructuralObservationDescriptor(
            **{**chain["descriptor"].to_dict(), "scope_fingerprint": "2" * 64})
        with pytest.raises(ValueError):
            build_semantic_surface(active_context=chain["active"],
                                   summary=chain["summary"], recorded_structure=(forged,))

    def test_the_producer_never_rewrites_the_url_scheme(self, chain):
        record = _admitted_record(chain["snapshot"].scope_fingerprint[:16],
                                  target="http://alpha.test/items?page")
        descriptor = derive_recorded_request_representation(
            record, chain["snapshot"].scope_fingerprint, chain["snapshot"].snapshot_id)
        assert descriptor.target_url == "http://alpha.test/items?page"
        assert "https://alpha.test" not in descriptor.observed_summary

    def test_the_producer_records_exactly_four_fields(self, chain):
        summary = chain["descriptor"].observed_summary
        assert summary.count(";") == 3
        assert summary.startswith("method=GET;target=" + TARGET + ";status=200;")
        assert summary.endswith(";representation=method_target_status_only")
        for absent in ("callback", "admin", "token", "user_id", "order", "password"):
            assert absent not in summary

    def test_the_producer_carries_no_credential_material(self, chain):
        serialized = json.dumps(chain["descriptor"].to_dict())
        for term in ("password", "token", "secret", "api_key", "bearer"):
            assert term not in serialized.lower()

    def test_the_chain_writes_nothing_to_disk(self, chain, tmp_path):
        before = {str(p.relative_to(tmp_path)): p.read_bytes()
                  for p in tmp_path.rglob("*") if p.is_file()}
        derive_recorded_structure((chain["record"],), chain["snapshot"].scope_fingerprint,
                                  chain["snapshot"].snapshot_id)
        build_semantic_surface(active_context=chain["active"], summary=chain["summary"],
                               recorded_structure=chain["descriptors"])
        after = {str(p.relative_to(tmp_path)): p.read_bytes()
                 for p in tmp_path.rglob("*") if p.is_file()}
        assert before == after

    def test_the_live_get_transport_never_follows_redirects(self):
        source = _source("http_get_evidence_adapter.py")
        assert "allow_redirects=False" in source
        assert "Never follow redirects" in source

    def test_the_default_redirect_policy_refuses(self):
        from agent.live_authorization import RedirectPolicy
        assert all(c.redirect_policy is RedirectPolicy.REFUSE for c in CAPABILITIES)

    def test_phase31_files_are_frozen_and_unmodified(self):
        checker = REPO_ROOT / "tools" / "check_phase31_frozen_fingerprints.py"
        if not checker.exists():
            pytest.skip("frozen fingerprint checker not present")
        proc = subprocess.run([sys.executable, "-B", str(checker)],
                              cwd=str(REPO_ROOT), capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr[-1500:]

    def test_no_new_module_dispatches_http(self):
        for name in NEW_MODULES:
            source = _source(name)
            for forbidden in ("import requests", "import urllib", "import http.client",
                              "import socket", "def execute", "def dispatch", "def send(",
                              "urlopen"):
                assert forbidden not in source, (name, forbidden)

    def test_no_new_module_touches_the_filesystem(self):
        for name in NEW_MODULES:
            source = _source(name)
            for forbidden in ("open(", "Path(", "mkdir", "write_text", "write_bytes",
                              "os.remove", "shutil"):
                assert forbidden not in source, (name, forbidden)

    @pytest.mark.parametrize("activity", ["crawl", "fuzz", "brute force", "exploit",
                                          "submit any report", "scan internal networks",
                                          "cloud metadata services"])
    def test_every_capability_forbids_the_activity(self, activity):
        for capability in CAPABILITIES:
            assert any(activity in clause for clause in capability.forbidden), \
                (capability.capability_id, activity)

    def test_no_new_module_enables_autonomous_introspection(self):
        assert "must not autonomously introspect" in _source(
            "authorized_operation_capabilities.py")

    def test_the_race_pattern_has_no_executable_route(self):
        readiness = campaign_readiness()
        assert "race_budget" in readiness["design_only_types"]
        assert "race_budget" in readiness["evidence_required_types"] or \
            "race_budget" not in readiness["implemented_types"]

    def test_no_target_api_is_invoked_by_the_new_modules(self):
        for name in NEW_MODULES:
            source = _source(name).lower()
            assert "hackerone" not in source, name
            assert "api.hackerone" not in source, name
            assert "submit_report" not in source.replace(" ", "_"), name
        assert "must not submit any report" in _source(
            "authorized_operation_capabilities.py")

    def test_report_submission_is_never_a_capability(self):
        """No line combines "submit" with "report" except the prohibition."""
        for name in NEW_MODULES:
            for line in _source(name).splitlines():
                if "submit" in line.lower() and "report" in line.lower():
                    assert "must not submit any report" in line, (name, line.strip())

    def test_the_campaign_readiness_gate_is_computed_not_asserted(self):
        readiness = campaign_readiness()
        assert readiness["contract_schema_version"]
        assert readiness["patterns_reachable_from_passive_evidence"] == []
        assert readiness["missing_from_vocabulary_count"] >= 1
        # Patterns are added as the hunt registers new read primitives; the
        # gate must keep reporting zero violations as it grows.
        assert readiness["patterns_total"] >= 9
        from agent.research_intelligence_core import PATTERN_LIBRARY
        assert "authenticated_resource_authorization" in {
            name for name, _capability, _required in PATTERN_LIBRARY}
        assert readiness["violations"] == ()

    def test_the_vocabulary_contract_reports_its_own_violations(self):
        assert validate_vocabulary() == ()

    def test_the_capability_registry_reports_its_own_violations(self):
        assert validate_capabilities() == ()

    def test_no_correlation_fires_on_the_audited_chain(self, chain):
        """The legitimate retained chain yields structure and questions, never
        a vulnerability correlation (spec section 32)."""
        assert correlate_semantic(chain["surface"]) == ()


# ===========================================================================
# Section 26: the real retained fixture is a regression anchor
# ===========================================================================

class TestRetainedFixtureIntact:

    def test_the_historical_surface_is_not_rewritten(self):
        path = REPO_ROOT / "data" / "spec4" / "bindings" / "surf-a860588e5301e806.json"
        if not path.exists():
            pytest.skip("historical binding not present in this checkout")
        data = json.loads(path.read_text(encoding="utf-8"))
        types = {o["node_type"] for o in data["surface"]["observations"]}
        assert types == {"parameter", "baseline_behavior"}
