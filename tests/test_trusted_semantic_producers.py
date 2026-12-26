"""Trusted semantic producer tests (Semantic Capability Completion Phase).

Spec section 25 requires, for every new semantic type, at minimum these cases:
positive, insufficient, ambiguous, wrong scope, wrong program, wrong snapshot,
tampered evidence, missing provenance, replay, fresh-process replay, duplicate
input, malformed input, unauthorized operation, approval without authorization,
authorization without approval, AI-originated unsupported claim, structural-only
false positive and cross-pattern contamination.

Cases 13-15 (approval/authorization separation) belong to the capability
contract layer and are asserted in test_authorized_operation_capabilities.py;
the cases here cover the producer and its binding into the semantic surface.

All evidence here is synthetic (spec section 26 allows synthetic fixtures to
validate producer contracts, never presented as real).
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

import pytest

from agent.attack_surface_intelligence import (
    SemanticObservation, SemanticStatus, derive_semantic_signals,
)
from agent.offline_research_presentation import ActiveContext
from agent.passive_observation_inventory import build_passive_summary
from agent.research_intelligence_core import correlate_semantic
from agent.semantic_evidence_binding import (
    SemanticEvidenceBinding, build_semantic_binding, build_semantic_surface,
)
from agent.trusted_semantic_producers import (
    DERIVATION_RULE, DERIVATION_RULE_VERSION, EVIDENCE_CLASS,
    StructuralObservationDescriptor, ProducerRefusal,
    derive_recorded_request_representation, derive_recorded_structure,
)
from tests.test_observed_link_research import PROGRAM, context, saved
from tests.test_offline_research_presentation import setup_operation

REPO_ROOT = Path(__file__).resolve().parent.parent

# An endpoint the retained passive summary actually inventories.
TARGET = "https://alpha.test/items?page"
# The page source itself: retained, but never an inventoried link, so a record
# anchored here must suppress no gap at all.
SOURCE_URL = "https://alpha.test/source"

_REPLAY_RUNNER = """
import json, sys
from agent.passive_observation_inventory import PassiveResearchSummary
from agent.semantic_evidence_binding import SemanticEvidenceBinding
from agent.trusted_semantic_producers import StructuralObservationDescriptor
payload = open(sys.argv[1], 'rb').read()
summary = open(sys.argv[2], 'rb').read()
descriptors = tuple(StructuralObservationDescriptor(**d) for d in json.load(open(sys.argv[3])))
binding = SemanticEvidenceBinding(payload, PassiveResearchSummary(summary), (), descriptors)
print(binding.surface_id)
"""


def evidence_record(target_url=TARGET, method="GET", status=200,
                    record_id="external-evidence-synthetic000000000001",
                    program_id=PROGRAM, scope_prefix=None,
                    admission_status="admitted",
                    provenance_class="execution_authorized",
                    schema_version="bbh-external-controlled-evidence-v1",
                    **over):
    """One structurally valid admitted Phase 31 controlled external record.

    ``status`` is the observed response status; the record's own admission
    status, provenance class and schema version are separate knobs so a test
    can downgrade any one of them independently.
    """
    base = {
        "record_id": record_id,
        "schema_version": schema_version,
        "status": admission_status,
        "provenance_classification": provenance_class,
        "program_id": program_id,
        "scope_fingerprint": scope_prefix,
        "method": method,
        "target_url": target_url,
        "response_status": status,
        "evidence_result_id": "synthetic-result",
    }
    base.update(over)
    base.pop("fingerprint", None)
    base["fingerprint"] = sha256(json.dumps(base, sort_keys=True,
                                            separators=(",", ":")).encode()).hexdigest()[:16]
    return base


@pytest.fixture
def bundle(tmp_path):
    """A pinned context plus its retained passive summary (synthetic)."""
    store, designation, snapshot = setup_operation(tmp_path)
    active = ActiveContext.resolve(store, designation)
    links = saved(tmp_path / "evidence")
    summary = build_passive_summary(active_context=active, observed_link_store=links,
                                    sources=(context(),))
    return {"store": store, "designation": designation, "snapshot": snapshot,
            "active": active, "links": links, "summary": summary,
            "scope": snapshot.scope_fingerprint, "snapshot_id": snapshot.snapshot_id}


def _descriptors(bundle, records):
    return derive_recorded_structure(tuple(records), bundle["scope"], bundle["snapshot_id"])


def _surface(bundle, descriptors=()):
    return build_semantic_surface(active_context=bundle["active"],
                                  summary=bundle["summary"], recorded_structure=descriptors)


def _endpoint_ids(bundle):
    return {item["observed_url"]: item["endpoint_id"]
            for item in bundle["summary"].to_dict()["inventory"]}


# ---------------------------------------------------------------------------
# 1. positive evidence case
# ---------------------------------------------------------------------------

class TestPositiveEvidence:

    def test_one_record_produces_one_structural_observation(self, bundle):
        descriptor = derive_recorded_request_representation(
            evidence_record(scope_prefix=bundle["scope"][:16]), bundle["scope"],
            bundle["snapshot_id"])
        assert descriptor.node_type == "request_representation"
        assert descriptor.derivation_rule == DERIVATION_RULE
        assert descriptor.derivation_rule_version == DERIVATION_RULE_VERSION
        assert descriptor.evidence_class == EVIDENCE_CLASS
        assert descriptor.evidence_origin == EVIDENCE_CLASS
        assert descriptor.target_url == TARGET
        assert descriptor.program_id == PROGRAM
        assert descriptor.scope_fingerprint == bundle["scope"]
        assert descriptor.snapshot_id == bundle["snapshot_id"]

    def test_the_observation_states_exactly_what_it_does_not_know(self, bundle):
        descriptor = derive_recorded_request_representation(
            evidence_record(scope_prefix=bundle["scope"][:16]), bundle["scope"],
            bundle["snapshot_id"])
        assert descriptor.observed_summary == ("method=GET;target=" + TARGET
                                               + ";status=200"
                                               + ";representation=method_target_status_only")

    def test_identity_is_content_derived_and_deterministic(self, bundle):
        record = evidence_record(scope_prefix=bundle["scope"][:16])
        first = derive_recorded_request_representation(record, bundle["scope"], bundle["snapshot_id"])
        second = derive_recorded_request_representation(record, bundle["scope"], bundle["snapshot_id"])
        assert first.identity == second.identity
        assert first.identity.startswith("reqrep-")

    def test_two_methods_for_one_url_keep_separate_lineage(self, bundle):
        prefix = bundle["scope"][:16]
        get = derive_recorded_request_representation(evidence_record(scope_prefix=prefix),
                                                     bundle["scope"], bundle["snapshot_id"])
        post = derive_recorded_request_representation(
            evidence_record(method="POST", scope_prefix=prefix,
                            record_id="external-evidence-synthetic000000000002"),
            bundle["scope"], bundle["snapshot_id"])
        assert get.identity != post.identity

    def test_binding_emits_one_structural_fact_node(self, bundle):
        surface = _surface(bundle, _descriptors(bundle, (evidence_record(
            scope_prefix=bundle["scope"][:16]),)))
        nodes = [o for o in surface.observations if o.node_type == "request_representation"]
        assert len(nodes) == 1
        node = nodes[0]
        assert node.semantic_status is SemanticStatus.STRUCTURAL_FACT
        assert node.program_id == PROGRAM
        assert node.scope_fingerprint == bundle["scope"]
        assert node.snapshot_id == bundle["snapshot_id"]
        assert node.evidence_origin == EVIDENCE_CLASS

    def test_gap_is_suppressed_for_the_matching_endpoint_alone(self, bundle):
        target_endpoint = _endpoint_ids(bundle)[TARGET]
        record = evidence_record(scope_prefix=bundle["scope"][:16])
        before = _surface(bundle)
        after = _surface(bundle, _descriptors(bundle, (record,)))
        before_rr = {g.subject_id for g in before.gaps
                     if g.category == "request_representation_unavailable"}
        after_rr = {g.subject_id for g in after.gaps
                    if g.category == "request_representation_unavailable"}
        assert target_endpoint in before_rr
        assert target_endpoint not in after_rr
        # every other endpoint still raises the question
        assert before_rr - after_rr == {target_endpoint}

    def test_a_source_level_anchor_suppresses_nothing(self, bundle):
        """The record's target is the page source, which the passive inventory
        does not contain; the observation binds but no gap is suppressed."""
        record = evidence_record(SOURCE_URL, scope_prefix=bundle["scope"][:16])
        before = _surface(bundle)
        after = _surface(bundle, _descriptors(bundle, (record,)))
        assert len(after.observations) == len(before.observations) + 1
        before_rr = {g.subject_id for g in before.gaps
                     if g.category == "request_representation_unavailable"}
        after_rr = {g.subject_id for g in after.gaps
                    if g.category == "request_representation_unavailable"}
        assert before_rr == after_rr

    def test_no_correlation_fires_on_structure_alone(self, bundle):
        surface = _surface(bundle, _descriptors(bundle, (evidence_record(
            scope_prefix=bundle["scope"][:16]),)))
        assert correlate_semantic(surface) == ()

    def test_no_signal_fires_on_structure_alone(self, bundle):
        surface = _surface(bundle, _descriptors(bundle, (evidence_record(
            scope_prefix=bundle["scope"][:16]),)))
        assert derive_semantic_signals(surface) == ()


# ---------------------------------------------------------------------------
# 2. insufficient evidence  /  3. ambiguous evidence
# ---------------------------------------------------------------------------

class TestInsufficientAndAmbiguous:

    @pytest.mark.parametrize("missing", ["method", "target_url", "response_status"])
    def test_missing_required_field_refuses(self, bundle, missing):
        record = evidence_record(scope_prefix=bundle["scope"][:16])
        record.pop(missing)
        with pytest.raises(ValueError):
            derive_recorded_request_representation(record, bundle["scope"], bundle["snapshot_id"])

    @pytest.mark.parametrize("blank", ["", "   "])
    def test_blank_required_field_refuses(self, bundle, blank):
        with pytest.raises(ValueError):
            derive_recorded_request_representation(
                evidence_record(status=blank, scope_prefix=bundle["scope"][:16]),
                bundle["scope"], bundle["snapshot_id"])

    def test_an_unrelated_pinned_scope_refuses(self, bundle):
        with pytest.raises(ValueError) as exc:
            derive_recorded_request_representation(
                evidence_record(scope_prefix=bundle["scope"][:16]), "0" * 64,
                bundle["snapshot_id"])
        assert ProducerRefusal.SCOPE_MISMATCH.value in str(exc.value)

    def test_scope_identity_is_the_sixteen_char_record_prefix(self, bundle):
        """The record's scope digest is the 16-char prefix of the pinned
        fingerprint, so a pinned scope carrying that prefix IS the same scope."""
        prefix = bundle["scope"][:16]
        descriptor = derive_recorded_request_representation(
            evidence_record(scope_prefix=prefix), prefix + "a" * 48, bundle["snapshot_id"])
        assert descriptor.scope_fingerprint == prefix + "a" * 48

    def test_a_pinned_scope_with_a_different_prefix_refuses(self, bundle):
        with pytest.raises(ValueError) as exc:
            derive_recorded_request_representation(
                evidence_record(scope_prefix="1111111111111111"), "2" * 64,
                bundle["snapshot_id"])
        assert ProducerRefusal.SCOPE_MISMATCH.value in str(exc.value)

    def test_an_empty_record_scope_refuses(self, bundle):
        with pytest.raises(ValueError):
            derive_recorded_request_representation(
                evidence_record(scope_prefix=""), bundle["scope"], bundle["snapshot_id"])

    def test_a_status_is_recorded_verbatim_without_interpretation(self, bundle):
        for status in (200, 404, 500, "403"):
            descriptor = derive_recorded_request_representation(
                evidence_record(status=status, scope_prefix=bundle["scope"][:16]),
                bundle["scope"], bundle["snapshot_id"])
            assert "status=" + str(status) in descriptor.observed_summary


# ---------------------------------------------------------------------------
# 4. wrong scope  /  5. wrong program  /  6. wrong snapshot
# ---------------------------------------------------------------------------

class TestIdentityIsolation:

    def test_wrong_scope_refuses_at_the_producer(self, bundle):
        with pytest.raises(ValueError) as exc:
            derive_recorded_request_representation(
                evidence_record(scope_prefix=bundle["scope"][:16]), "b" * 64,
                bundle["snapshot_id"])
        assert ProducerRefusal.SCOPE_MISMATCH.value in str(exc.value)

    def test_wrong_scope_refuses_at_binding(self, bundle):
        diverged = bundle["scope"][:16] + "e" * 48
        descriptors = derive_recorded_structure(
            (evidence_record(scope_prefix=diverged[:16]),), diverged, bundle["snapshot_id"])
        with pytest.raises(ValueError) as exc:
            _surface(bundle, descriptors)
        assert "cross-scope" in str(exc.value)

    def test_wrong_program_refuses_at_binding(self, bundle):
        descriptors = derive_recorded_structure(
            (evidence_record(program_id="other-program", scope_prefix=bundle["scope"][:16]),),
            bundle["scope"], bundle["snapshot_id"])
        with pytest.raises(ValueError) as exc:
            _surface(bundle, descriptors)
        assert "cross-program" in str(exc.value)

    def test_wrong_snapshot_refuses_at_binding(self, bundle):
        foreign = "c" * 64
        descriptors = derive_recorded_structure(
            (evidence_record(scope_prefix=bundle["scope"][:16]),), bundle["scope"], foreign)
        with pytest.raises(ValueError) as exc:
            _surface(bundle, descriptors)
        assert "cross-snapshot" in str(exc.value)

    @pytest.mark.parametrize("field,value", [("program_id", "other-program"),
                                             ("scope_fingerprint", "d" * 64),
                                             ("snapshot_id", "e" * 64)])
    def test_the_surface_refuses_a_forged_descriptor(self, bundle, field, value):
        descriptor = derive_recorded_request_representation(
            evidence_record(scope_prefix=bundle["scope"][:16]), bundle["scope"],
            bundle["snapshot_id"])
        forged = copy.deepcopy(descriptor)
        object.__setattr__(forged, field, value)
        with pytest.raises(ValueError) as exc:
            _surface(bundle, (forged,))
        assert "cross-" in str(exc.value)


# ---------------------------------------------------------------------------
# 7. tampered evidence  /  8. missing provenance
# ---------------------------------------------------------------------------

class TestTamperDetection:

    def test_tampered_record_fingerprint_refuses(self, bundle):
        record = evidence_record(scope_prefix=bundle["scope"][:16])
        record["response_status"] = 500
        with pytest.raises(ValueError) as exc:
            derive_recorded_request_representation(record, bundle["scope"], bundle["snapshot_id"])
        assert "verified Phase 31" in str(exc.value)

    def test_downgraded_admission_status_refuses(self, bundle):
        with pytest.raises(ValueError) as exc:
            derive_recorded_request_representation(
                evidence_record(admission_status="rejected",
                                scope_prefix=bundle["scope"][:16]),
                bundle["scope"], bundle["snapshot_id"])
        assert "verified Phase 31" in str(exc.value)

    def test_downgraded_provenance_class_refuses(self, bundle):
        with pytest.raises(ValueError) as exc:
            derive_recorded_request_representation(
                evidence_record(provenance_class="architecture_only",
                                scope_prefix=bundle["scope"][:16]),
                bundle["scope"], bundle["snapshot_id"])
        assert "verified Phase 31" in str(exc.value)

    def test_a_foreign_record_id_prefix_refuses(self, bundle):
        with pytest.raises(ValueError) as exc:
            derive_recorded_request_representation(
                evidence_record(record_id="local-evidence-0000000000000000000001",
                                scope_prefix=bundle["scope"][:16]),
                bundle["scope"], bundle["snapshot_id"])
        assert "verified Phase 31" in str(exc.value)

    def test_wrong_schema_version_refuses(self, bundle):
        with pytest.raises(ValueError) as exc:
            derive_recorded_request_representation(
                evidence_record(schema_version="bbh-other-v1",
                                scope_prefix=bundle["scope"][:16]),
                bundle["scope"], bundle["snapshot_id"])
        assert "verified Phase 31" in str(exc.value)

    def test_a_mutated_field_breaks_the_record_fingerprint(self, bundle):
        record = evidence_record(scope_prefix=bundle["scope"][:16])
        record["target_url"] = "https://alpha.test/tampered"
        with pytest.raises(ValueError) as exc:
            derive_recorded_request_representation(record, bundle["scope"], bundle["snapshot_id"])
        assert "verified Phase 31" in str(exc.value)

    @pytest.mark.parametrize("field", ["source_reference_id", "source_result_digest",
                                       "program_id", "identity", "target_url",
                                       "observed_summary", "derivation_rule",
                                       "derivation_rule_version", "evidence_class",
                                       "evidence_origin", "subject_id"])
    def test_missing_provenance_refuses(self, bundle, field):
        descriptor = derive_recorded_request_representation(
            evidence_record(scope_prefix=bundle["scope"][:16]), bundle["scope"],
            bundle["snapshot_id"])
        data = descriptor.to_dict()
        data[field] = ""
        with pytest.raises(ValueError) as exc:
            StructuralObservationDescriptor(**data)
        assert "complete identity" in str(exc.value)

    def test_provenance_points_at_the_record_not_at_a_memory_address(self, bundle):
        descriptor = derive_recorded_request_representation(
            evidence_record(scope_prefix=bundle["scope"][:16]), bundle["scope"],
            bundle["snapshot_id"])
        assert descriptor.source_reference_id.startswith("phase31:")
        assert "0x" not in descriptor.source_reference_id
        serialized = json.dumps(descriptor.to_dict())
        assert "0x" not in serialized


# ---------------------------------------------------------------------------
# 9. replay  /  10. fresh-process replay  /  11. duplicate input
# ---------------------------------------------------------------------------

class TestReplayAndDuplicates:

    def _record(self, bundle):
        return evidence_record(scope_prefix=bundle["scope"][:16])

    def test_binding_replays_byte_identically(self, bundle):
        descriptors = _descriptors(bundle, (self._record(bundle),))
        first = build_semantic_binding(active_context=bundle["active"],
                                       summary=bundle["summary"], recorded_structure=descriptors)
        second = build_semantic_binding(active_context=bundle["active"],
                                        summary=bundle["summary"], recorded_structure=descriptors)
        assert first.payload_json == second.payload_json
        assert first.surface_id == second.surface_id

    def test_replay_without_descriptors_is_a_different_surface(self, bundle):
        descriptors = _descriptors(bundle, (self._record(bundle),))
        with_descriptors = build_semantic_binding(active_context=bundle["active"],
                                                  summary=bundle["summary"],
                                                  recorded_structure=descriptors)
        without = build_semantic_binding(active_context=bundle["active"],
                                         summary=bundle["summary"])
        assert with_descriptors.surface_id != without.surface_id

    def test_replay_with_other_descriptors_refuses(self, bundle):
        descriptors = _descriptors(bundle, (self._record(bundle),))
        other = _descriptors(bundle, (evidence_record(SOURCE_URL,
                                                      scope_prefix=bundle["scope"][:16]),))
        binding = build_semantic_binding(active_context=bundle["active"],
                                         summary=bundle["summary"], recorded_structure=descriptors)
        with pytest.raises(ValueError):
            SemanticEvidenceBinding(binding.payload_json, bundle["summary"], (), other)

    def test_replay_with_no_descriptors_refuses(self, bundle):
        descriptors = _descriptors(bundle, (self._record(bundle),))
        binding = build_semantic_binding(active_context=bundle["active"],
                                         summary=bundle["summary"], recorded_structure=descriptors)
        with pytest.raises(ValueError):
            SemanticEvidenceBinding(binding.payload_json, bundle["summary"], (), ())

    def test_fresh_process_replay_is_byte_identical(self, bundle, tmp_path):
        descriptors = _descriptors(bundle, (self._record(bundle),))
        binding = build_semantic_binding(active_context=bundle["active"],
                                         summary=bundle["summary"], recorded_structure=descriptors)
        payload_path = tmp_path / "payload.json"
        summary_path = tmp_path / "summary.json"
        descriptor_path = tmp_path / "descriptors.json"
        runner_path = tmp_path / "replay.py"
        payload_path.write_bytes(binding.payload_json)
        summary_path.write_bytes(bundle["summary"].payload_json)
        descriptor_path.write_text(json.dumps([d.to_dict() for d in descriptors]),
                                   encoding="utf-8")
        runner_path.write_text(_REPLAY_RUNNER, encoding="utf-8")
        proc = subprocess.run([sys.executable, "-B", str(runner_path), str(payload_path),
                               str(summary_path), str(descriptor_path)],
                              cwd=str(REPO_ROOT), capture_output=True, text=True,
                              env={**os.environ, "PYTHONPATH": str(REPO_ROOT)})
        assert proc.returncode == 0, proc.stderr[-2000:]
        assert proc.stdout.strip() == binding.surface_id

    def test_duplicate_record_refuses(self, bundle):
        record = self._record(bundle)
        with pytest.raises(ValueError) as exc:
            derive_recorded_structure((record, record), bundle["scope"], bundle["snapshot_id"])
        assert ProducerRefusal.DUPLICATE.value in str(exc.value)

    def test_duplicate_descriptor_refuses_at_binding(self, bundle):
        descriptor = derive_recorded_request_representation(
            self._record(bundle), bundle["scope"], bundle["snapshot_id"])
        with pytest.raises(ValueError) as exc:
            _surface(bundle, (descriptor, descriptor))
        assert "duplicate" in str(exc.value)

    def test_two_distinct_records_for_one_endpoint_both_bind(self, bundle):
        prefix = bundle["scope"][:16]
        records = (evidence_record(scope_prefix=prefix),
                   evidence_record(method="POST", scope_prefix=prefix,
                                   record_id="external-evidence-synthetic000000000003"))
        descriptors = _descriptors(bundle, records)
        assert len(descriptors) == 2
        surface = _surface(bundle, descriptors)
        assert sum(1 for o in surface.observations
                   if o.node_type == "request_representation") == 2


# ---------------------------------------------------------------------------
# 12. malformed input  /  16. AI-originated unsupported claim
# ---------------------------------------------------------------------------

class TestMalformedAndAIOrigin:

    def test_an_unexpected_shape_refuses(self, bundle):
        with pytest.raises(ValueError):
            derive_recorded_request_representation({"unexpected": "shape"}, bundle["scope"],
                                                  bundle["snapshot_id"])

    def test_a_string_is_not_a_record(self, bundle):
        with pytest.raises(ValueError):
            derive_recorded_request_representation("GET https://alpha.test/ 200",
                                                  bundle["scope"], bundle["snapshot_id"])

    def test_a_non_descriptor_object_refuses_at_binding(self, bundle):
        with pytest.raises(ValueError) as exc:
            _surface(bundle, ({"node_type": "request_representation"},))
        assert "pre-derived structural observation descriptors" in str(exc.value)

    @pytest.mark.parametrize("claim", [
        "the endpoint accepts a callback url parameter",
        "this looks like an IDOR because of the numeric id",
        '{"node_type": "object_identifier", "identity": "ai-claim"}',
    ])
    def test_ai_origin_text_cannot_enter_the_trusted_path(self, bundle, claim):
        """Spec section 22: AI text may not become a trusted semantic."""
        with pytest.raises(ValueError):
            _surface(bundle, (claim,))

    def test_a_descriptor_may_not_carry_a_semantic_node_type(self, bundle):
        descriptor = derive_recorded_request_representation(
            evidence_record(scope_prefix=bundle["scope"][:16]), bundle["scope"],
            bundle["snapshot_id"])
        forged = copy.deepcopy(descriptor)
        object.__setattr__(forged, "node_type", "object_identifier")
        with pytest.raises(ValueError) as exc:
            _surface(bundle, (forged,))
        assert "outside the structural vocabulary" in str(exc.value)

    def test_the_node_cannot_be_promoted_to_a_trusted_semantic(self, bundle):
        """Spec section 18: a structural observation must never be promoted to
        trusted status to satisfy a pattern's condition."""
        descriptor = derive_recorded_request_representation(
            evidence_record(scope_prefix=bundle["scope"][:16]), bundle["scope"],
            bundle["snapshot_id"])
        with pytest.raises(ValueError) as exc:
            SemanticObservation(
                program_id=descriptor.program_id,
                scope_fingerprint=descriptor.scope_fingerprint,
                snapshot_id=descriptor.snapshot_id,
                node_type=descriptor.node_type,
                identity=descriptor.identity,
                semantic_status=SemanticStatus.TRUSTED_SEMANTIC,
                evidence_class=descriptor.evidence_class,
                derivation_rule=descriptor.derivation_rule,
                derivation_rule_version=descriptor.derivation_rule_version,
                source_reference_id=descriptor.source_reference_id,
                source_result_digest=descriptor.source_result_digest,
                evidence_origin=descriptor.evidence_origin)
        assert "promoted to a trusted semantic" in str(exc.value)


# ---------------------------------------------------------------------------
# 17. structural-only false positive  /  18. cross-pattern contamination
# ---------------------------------------------------------------------------

class TestFalsePositiveGuards:

    def _surface(self, bundle):
        return _surface(bundle, _descriptors(bundle, (evidence_record(
            scope_prefix=bundle["scope"][:16]),)))

    def test_the_observation_is_never_a_vulnerability_claim(self, bundle):
        surface = self._surface(bundle)
        node = next(o for o in surface.observations
                    if o.node_type == "request_representation")
        assert node.semantic_status is SemanticStatus.STRUCTURAL_FACT
        assert not node.is_trusted_semantic

    def test_every_pattern_still_requires_behavioural_evidence(self, bundle):
        from agent.research_intelligence_core import PATTERN_LIBRARY
        surface = self._surface(bundle)
        reachable = {o.node_type for o in surface.observations}
        for name, capability, required in PATTERN_LIBRARY:
            assert not set(required) <= reachable, name + " must stay unreachable"

    @pytest.mark.parametrize("other", ["object_identifier", "state_transition",
                                       "callback_input", "duplicate_parameter_semantics",
                                       "graphql_mutation"])
    def test_cross_pattern_relabeling_refuses(self, bundle, other):
        """A representation node cannot be re-labelled to satisfy another
        pattern's requirement; the node type is fixed at derivation."""
        descriptor = derive_recorded_request_representation(
            evidence_record(scope_prefix=bundle["scope"][:16]), bundle["scope"],
            bundle["snapshot_id"])
        forged = copy.deepcopy(descriptor)
        object.__setattr__(forged, "node_type", other)
        with pytest.raises(ValueError):
            _surface(bundle, (forged,))

    @pytest.mark.parametrize("other", ["object_identifier", "authorization_context",
                                       "field_semantics"])
    def test_a_relabeled_node_cannot_become_a_structural_fact(self, bundle, other):
        descriptor = derive_recorded_request_representation(
            evidence_record(scope_prefix=bundle["scope"][:16]), bundle["scope"],
            bundle["snapshot_id"])
        with pytest.raises(ValueError) as exc:
            SemanticObservation(
                program_id=descriptor.program_id,
                scope_fingerprint=descriptor.scope_fingerprint,
                snapshot_id=descriptor.snapshot_id,
                node_type=other,
                identity=descriptor.identity,
                semantic_status=SemanticStatus.STRUCTURAL_FACT,
                evidence_class=descriptor.evidence_class,
                derivation_rule=descriptor.derivation_rule,
                derivation_rule_version=descriptor.derivation_rule_version,
                source_reference_id=descriptor.source_reference_id,
                source_result_digest=descriptor.source_result_digest,
                evidence_origin=descriptor.evidence_origin)
        assert "structural fact is not establishable" in str(exc.value)


# ---------------------------------------------------------------------------
# Section 26: the retained real fixture is a regression anchor only
# ---------------------------------------------------------------------------

class TestRealFixtureRegressionAnchor:

    def test_a_replay_supplying_no_descriptors_is_unchanged(self, tmp_path):
        """The new parameter is inert when unused: the surface the retained
        campaign produced is still derived byte-identically."""
        store, designation, snapshot = setup_operation(tmp_path)
        active = ActiveContext.resolve(store, designation)
        links = saved(tmp_path / "evidence")
        summary = build_passive_summary(active_context=active, observed_link_store=links,
                                        sources=(context(),))
        first = build_semantic_binding(active_context=active, summary=summary)
        second = build_semantic_binding(active_context=active, summary=summary)
        assert first.payload_json == second.payload_json
        assert "request_representation" not in {o.node_type
                                                for o in first.surface.observations}

    def test_the_historical_binding_is_never_rewritten(self):
        path = REPO_ROOT / "data" / "spec4" / "bindings" / "surf-a860588e5301e806.json"
        if not path.exists():
            pytest.skip("historical binding not present in this checkout")
        data = json.loads(path.read_text(encoding="utf-8"))
        types = {o["node_type"] for o in data["surface"]["observations"]}
        assert types == {"parameter", "baseline_behavior"}
        identities = {o["identity"] for o in data["surface"]["observations"]}
        assert not any(identity.startswith("reqrep-") for identity in identities)
