"""Semantic vocabulary contract tests (Semantic Capability Completion Phase).

Spec sections 3, 4 and 17: the contract must match the live correlation
library, the classification must be honest, and no type may be admitted to the
vocabulary merely because a pattern requires it.  These tests fail closed on
any drift between the contract and the code it governs, and they pin the
special-requirement prohibitions of sections 8-15 as executable assertions.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from agent.attack_surface_intelligence import STRUCTURAL_FACT_TYPES
from agent.research_intelligence_core import PATTERN_LIBRARY, correlate_semantic
from agent.semantic_vocabulary_contract import (
    CONTRACT_SCHEMA_VERSION, FORBIDDEN_INFERENCE_SOURCES, ProducerStatus,
    SEMANTIC_VOCABULARY, TypeClassification, VOCABULARY_INDEX,
    campaign_readiness, missing_from_vocabulary, pattern_reachability,
    to_dict, validate_vocabulary,
)
from agent.trusted_capability_semantics import SemanticType

REPO_ROOT = Path(__file__).resolve().parent.parent


def _admitted_record(**over):
    """A minimal but structurally valid admitted Phase 31 external record."""
    base = {
        "record_id": "external-evidence-test0000000000000001",
        "schema_version": "bbh-external-controlled-evidence-v1",
        "status": "admitted",
        "provenance_classification": "execution_authorized",
        "program_id": "800",
        "scope_fingerprint": "ab4bb23b67b36226",
        "method": "GET",
        "target_url": "https://example.test/endpoint",
        "response_status": 200,
        "evidence_result_id": "res-test-evidence-result-identity",
    }
    material = {k: v for k, v in base.items() if k != "fingerprint"}
    from hashlib import sha256
    base["fingerprint"] = sha256(json.dumps(material, sort_keys=True,
                                            separators=(",", ":")).encode()).hexdigest()[:16]
    base.update(over)
    return base


# ---------------------------------------------------------------------------
# Section 2: the proven blocker, reproduced from source
# ---------------------------------------------------------------------------

class TestBlockerReproduction:
    """The campaign blocker must be reproducible from code alone."""

    def test_reachable_vocabulary_is_sixteen_strings(self):
        """Reachability is PRODUCER AVAILABILITY ON RETAINED EVIDENCE, never enum
        membership.  ``duplicate_parameter_semantics`` is a SemanticType member
        with a working producer, but that producer fires only on an authorized
        duplicate-request binding which retained passive evidence cannot supply,
        so it is excluded.  The application-surface structural types are
        reachable only as observations of authorized response structure."""
        from agent.trusted_semantic_producers import PRODUCER_REACHABLE_TYPES
        assert "duplicate_parameter_semantics" not in PRODUCER_REACHABLE_TYPES
        reachable = set(PRODUCER_REACHABLE_TYPES) | set(STRUCTURAL_FACT_TYPES)
        assert len(reachable) == 16
        assert "request_representation" in reachable
        assert "application_surface" in reachable
        assert "application_endpoint_surface" in reachable
        assert "browser_application_surface" in reachable
        assert "duplicate_parameter_semantics" not in reachable
        # The honest consequence: no pattern becomes reachable from passive
        # evidence merely because a producer now exists.
        assert campaign_readiness()["patterns_reachable_from_passive_evidence"] == []

    def test_every_pattern_requires_at_least_one_missing_type(self):
        reachability = pattern_reachability()
        assert len(reachability) == 10
        for name, satisfied, missing in reachability:
            assert missing, f"pattern {name} is fully satisfied; blocker no longer holds"

    def test_thirteen_distinct_types_are_still_missing(self):
        """Thirteen are missing.  Eleven can only be established by behavioural
        evidence.  The twelfth, ``openapi_schema_document``, was added with the
        authenticated schema-observation capability and needs an authorized
        acquisition.  The thirteenth, ``endpoint_authorization_shape``, was
        added with the authenticated resource-observation capability: it needs
        a live read of a program-documented endpoint under the operator's own
        account, which is exactly the hunt this project is running.  The
        evidence-parameter and duplicate-binding-differential types are
        scheduler-consumed -- their consumer is the evidence-driven
        derivation, not a research pattern -- so they are defined rather than
        missing.
        """
        missing = missing_from_vocabulary()
        assert len(missing) == 13
        assert set(missing) == {
            "object_identifier", "authorization_context", "field_semantics",
            "duplicate_parameter_semantics", "workflow_state", "state_transition",
            "race_budget", "callback_input", "server_side_fetch_semantics",
            "graphql_mutation", "graphql_input_definition",
            "openapi_schema_document", "endpoint_authorization_shape",
        }
    def test_the_one_type_this_phase_made_reachable(self):
        """``request_representation`` is the only type moved from missing to
        reachable, and it moved as a structural observation, never a semantic.
        """
        assert "request_representation" not in missing_from_vocabulary()
        entry = VOCABULARY_INDEX["request_representation"]
        assert entry.result_kind == "structural_observation"
        assert entry.classification is TypeClassification.B_EXTRACTOR

    def test_no_pattern_is_reachable_from_passive_evidence(self):
        readiness = campaign_readiness()
        assert readiness["patterns_reachable_from_passive_evidence"] == []

    def test_a_passive_only_surface_produces_no_correlation(self):
        from agent.attack_surface_intelligence import (
            SemanticObservation, SemanticStatus, build_semantic_graph,
        )
        parameter = SemanticObservation(
            program_id="800", scope_fingerprint="a" * 64, snapshot_id="b" * 64,
            node_type="parameter", identity="param-test",
            semantic_status=SemanticStatus.STRUCTURAL_FACT,
            evidence_class="retained_observed_link",
            derivation_rule="parameter_presence_from_retained_query",
            derivation_rule_version="semantic-binding-v1",
            source_reference_id="ref-1", source_result_digest="digest-1",
            evidence_origin="retained_observed_link")
        baseline = SemanticObservation(
            program_id="800", scope_fingerprint="a" * 64, snapshot_id="b" * 64,
            node_type="baseline_behavior", identity="tsem-test",
            semantic_status=SemanticStatus.TRUSTED_SEMANTIC,
            evidence_class="trusted_semantic_artifact",
            derivation_rule="admitted_trusted_semantic_artifact",
            derivation_rule_version="semantic-binding-v1",
            source_reference_id="phase31:test", source_result_digest="phase31:test",
            evidence_origin="recorded_evidence")
        graph = build_semantic_graph("800", "a" * 64, "b" * 64,
                                     (parameter, baseline), (), "summary-1")
        assert correlate_semantic(graph) == ()


# ---------------------------------------------------------------------------
# Section 3/4: contract self-consistency and honest classification
# ---------------------------------------------------------------------------

class TestContractSelfValidation:

    def test_contract_validates_cleanly(self):
        assert validate_vocabulary() == ()

    def test_every_pattern_requirement_has_a_contract_entry(self):
        for name, _capability, required in PATTERN_LIBRARY:
            for node_type in required:
                assert node_type in VOCABULARY_INDEX
                assert name in VOCABULARY_INDEX[node_type].required_by

    def test_required_by_exactly_matches_live_patterns(self):
        pattern_requires = {}
        for name, _capability, required in PATTERN_LIBRARY:
            for node_type in required:
                pattern_requires.setdefault(node_type, set()).add(name)
        for entry in SEMANTIC_VOCABULARY:
            assert set(entry.required_by) == pattern_requires.get(entry.semantic_type, set())

    def test_each_type_has_exactly_one_classification(self):
        for entry in SEMANTIC_VOCABULARY:
            assert isinstance(entry.classification, TypeClassification)

    def test_no_classification_is_forced_into_implementation(self):
        """Section 4: do not force every type into A/B/C/D."""
        statuses = {entry.producer_status for entry in SEMANTIC_VOCABULARY}
        assert ProducerStatus.EVIDENCE_REQUIRED in statuses
        assert ProducerStatus.DESIGN_ONLY in statuses

    def test_design_only_type_has_no_producer(self):
        """Spec section 21: race_budget stays DESIGN-ONLY.  It now carries a
        complete non-dispatching operation contract so a future authorized burst
        has exact bounds, but no producer exists and none is executed."""
        entry = VOCABULARY_INDEX["race_budget"]
        assert entry.classification is TypeClassification.E_DESIGN_ONLY
        assert entry.producer_status is ProducerStatus.DESIGN_ONLY
        assert entry.operation_capability == "controlled_bounded_race_observation"
        assert "race_budget" in missing_from_vocabulary()

    def test_structural_types_are_within_the_structural_vocabulary(self):
        for entry in SEMANTIC_VOCABULARY:
            if entry.result_kind == "structural_observation":
                assert entry.semantic_type in STRUCTURAL_FACT_TYPES

    def test_trusted_semantic_types_are_never_structural(self):
        for entry in SEMANTIC_VOCABULARY:
            if entry.result_kind == "trusted_semantic":
                assert entry.semantic_type not in STRUCTURAL_FACT_TYPES

    def test_every_entry_declares_forbidden_inference_sources(self):
        for entry in SEMANTIC_VOCABULARY:
            assert entry.unacceptable_inference_sources

    def test_contract_is_deterministically_serialisable(self):
        first = json.dumps(to_dict(), sort_keys=True)
        second = json.dumps(to_dict(), sort_keys=True)
        assert first == second
        assert to_dict()["schema_version"] == CONTRACT_SCHEMA_VERSION

    def test_contract_loads_in_a_fresh_interpreter_identically(self):
        proc = subprocess.run(
            [sys.executable, "-B", "-c",
             "from agent.semantic_vocabulary_contract import to_dict, validate_vocabulary;"
             "import json;print(json.dumps(to_dict(),sort_keys=True));"
             "assert validate_vocabulary()==()"],
            cwd=str(REPO_ROOT), capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr[-1500:]
        assert proc.stdout.strip() == json.dumps(to_dict(), sort_keys=True)


class TestClassificationMatrix:
    """Section 4: the A-F matrix, asserted as an audited fact."""

    @pytest.mark.parametrize("semantic_type, classification", [
        ("parameter", TypeClassification.A_RETAINED),
        ("baseline_behavior", TypeClassification.A_RETAINED),
        ("request_representation", TypeClassification.B_EXTRACTOR),
        ("object_identifier", TypeClassification.C_OPERATION),
        ("authorization_context", TypeClassification.C_OPERATION),
        ("field_semantics", TypeClassification.C_OPERATION),
        ("duplicate_parameter_semantics", TypeClassification.C_OPERATION),
        ("workflow_state", TypeClassification.C_OPERATION),
        ("state_transition", TypeClassification.C_OPERATION),
        ("callback_input", TypeClassification.C_OPERATION),
        ("server_side_fetch_semantics", TypeClassification.C_OPERATION),
        ("graphql_mutation", TypeClassification.C_OPERATION),
        ("graphql_input_definition", TypeClassification.C_OPERATION),
        ("openapi_schema_document", TypeClassification.C_OPERATION),
        ("race_budget", TypeClassification.E_DESIGN_ONLY),
        ("principal_pair", TypeClassification.D_HUMAN_DECLARED),
        ("resource_relationship", TypeClassification.D_HUMAN_DECLARED),
        ("mutation_input", TypeClassification.D_HUMAN_DECLARED),
        ("race_configuration", TypeClassification.D_HUMAN_DECLARED),
        ("callback_identity", TypeClassification.D_HUMAN_DECLARED),
        ("graphql_schema_context", TypeClassification.D_HUMAN_DECLARED),
    ])
    def test_classification(self, semantic_type, classification):
        assert VOCABULARY_INDEX[semantic_type].classification is classification

    def test_no_type_is_classified_F(self):
        """Section 4 asks whether any type is unnecessary; none is.

        Every required type encodes a distinct evidence class whose removal
        would let a pattern fire on less evidence, so F is empty.  Recorded so
        the decision is audited rather than implicit.
        """
        f_types = [e.semantic_type for e in SEMANTIC_VOCABULARY
                   if e.classification is TypeClassification.F_UNNECESSARY]
        assert f_types == []

    def test_c_classified_types_all_require_live_evidence(self):
        for entry in SEMANTIC_VOCABULARY:
            if entry.classification is TypeClassification.C_OPERATION:
                assert entry.live_operation_required
                assert entry.operation_capability != "none"

    def test_d_route_is_the_existing_phase44_path_not_a_new_authority(self):
        for entry in SEMANTIC_VOCABULARY:
            if entry.classification is TypeClassification.D_HUMAN_DECLARED:
                assert entry.derivation_rule == "admitted_human_declared_artifact"
                assert entry.live_operation_required is False

    def test_every_named_operation_capability_is_registered(self):
        """A contract may only name a capability that really exists.  The
        descriptive reference on a human-declared type used to drift to an id
        that was never registered (bounded_race_budget_observation); this check
        makes that drift a hard violation instead of silent prose."""
        from agent.authorized_operation_capabilities import CAPABILITIES
        registered = {item.capability_id for item in CAPABILITIES}
        for entry in SEMANTIC_VOCABULARY:
            if entry.operation_capability == "none":
                continue
            assert entry.operation_capability in registered, (
                entry.semantic_type + " names an unregistered capability: "
                + entry.operation_capability)

    def test_the_race_configuration_reference_is_the_canonical_capability(self):
        """The declared race configuration is validated against the bounded-race
        acquisition requirement, whose canonical id is the registered one."""
        entry = VOCABULARY_INDEX["race_configuration"]
        assert entry.operation_capability == "controlled_bounded_race_observation"
        assert entry.live_operation_required is False

    def test_a_stale_capability_reference_is_a_violation(self, monkeypatch):
        """Negative control: reintroducing the stale id must fail the validator,
        so the repair cannot silently regress.  The contract table is built at
        import time, so the regression is simulated by swapping one entry."""
        import dataclasses
        import agent.semantic_vocabulary_contract as module
        poisoned = dataclasses.replace(VOCABULARY_INDEX["race_configuration"],
                                       operation_capability="bounded_race_budget_observation")
        monkeypatch.setattr(module, "SEMANTIC_VOCABULARY",
                            tuple(poisoned if e.semantic_type == "race_configuration" else e
                                  for e in module.SEMANTIC_VOCABULARY))
        assert any("unregistered operation capability" in v
                   for v in module.validate_vocabulary())


# ---------------------------------------------------------------------------
# Sections 8-15: the special requirements, as executable prohibitions
# ---------------------------------------------------------------------------

class TestSpecialRequirementIDOR:
    """Section 8: no object_identifier from a path identifier alone."""

    @pytest.mark.parametrize("shape", [
        "/{id}", "/:user_id", "/account/123", "/order/456", "/users/{uuid}",
    ])
    def test_path_shape_is_a_forbidden_inference_source(self, shape):
        entry = VOCABULARY_INDEX["object_identifier"]
        assert "path_shape" in entry.unacceptable_inference_sources
        assert "path_shape" in FORBIDDEN_INFERENCE_SOURCES

    def test_object_identifier_requires_a_differential_pair(self):
        entry = VOCABULARY_INDEX["object_identifier"]
        assert any("two controlled observations" in e or "differential" in e
                   for e in entry.minimum_evidence)
        assert entry.live_operation_required

    def test_object_identifier_privesc_resource_are_distinct_concepts(self):
        types = {"object_identifier", "principal_pair", "resource_relationship",
                 "authorization_context"}
        assert types <= set(VOCABULARY_INDEX)
        for t in types:
            entry = VOCABULARY_INDEX[t]
            assert entry.meaning and entry.does_not_mean
            assert entry.semantic_type != "parameter"


class TestSpecialRequirementPrivilegeEscalation:
    """Section 9: no authorization_context from naming or labels."""

    @pytest.mark.parametrize("source", ["ui_label", "parameter_name",
                                        "response_header_name", "ai_statement"])
    def test_forbidden_sources(self, source):
        entry = VOCABULARY_INDEX["authorization_context"]
        assert source in entry.unacceptable_inference_sources

    def test_identity_principal_role_context_remain_distinct(self):
        for t in ("principal_pair", "authorization_context", "resource_relationship"):
            entry = VOCABULARY_INDEX[t]
            text = (entry.meaning + " " + entry.does_not_mean).lower()
            assert any(word in text for word in ("principal", "identity", "role",
                                                 "resource", "label", "hyperlink"))

    def test_no_privesc_hypothesis_without_differential_evidence(self):
        entry = VOCABULARY_INDEX["authorization_context"]
        assert entry.producer_status is ProducerStatus.EVIDENCE_REQUIRED


class TestSpecialRequirementMassAssignment:
    """Section 10: arbitrary JSON keys are not field_semantics."""

    def test_field_existence_is_distinguished_from_interpretation(self):
        entry = VOCABULARY_INDEX["field_semantics"]
        assert "JSON key" in entry.does_not_mean
        assert entry.live_operation_required

    def test_forbidden_sources(self):
        entry = VOCABULARY_INDEX["field_semantics"]
        for source in ("parameter_name", "query_key_text", "ai_statement"):
            assert source in entry.unacceptable_inference_sources


class TestSpecialRequirementParameterPollution:
    """Section 11: observed representation is not observed server behaviour."""

    def test_duplicate_key_text_is_not_behaviour(self):
        entry = VOCABULARY_INDEX["duplicate_parameter_semantics"]
        assert "source text" in entry.does_not_mean
        assert "query_key_text" in entry.unacceptable_inference_sources

    def test_request_representation_is_structural_only(self):
        rep = VOCABULARY_INDEX["request_representation"]
        assert rep.result_kind == "structural_observation"
        assert rep.classification is TypeClassification.B_EXTRACTOR
        assert rep.live_operation_required is False

    def test_the_two_concepts_are_never_conflated(self):
        rep = VOCABULARY_INDEX["request_representation"]
        dup = VOCABULARY_INDEX["duplicate_parameter_semantics"]
        assert rep.result_kind != dup.result_kind
        assert rep.classification is not dup.classification


class TestSpecialRequirementBusinessLogic:
    """Section 12: workflow state is not a UI label or path."""

    def test_static_description_is_not_state(self):
        entry = VOCABULARY_INDEX["workflow_state"]
        assert "static" in entry.does_not_mean.lower() or "UI label" in entry.does_not_mean
        assert "ui_label" in entry.unacceptable_inference_sources

    def test_transition_requires_before_and_after(self):
        entry = VOCABULARY_INDEX["state_transition"]
        assert "before" in " ".join(entry.minimum_evidence).lower()
        assert "after" in " ".join(entry.minimum_evidence).lower()


class TestSpecialRequirementRace:
    """Section 13: no race semantics from endpoint existence."""

    def test_race_budget_is_design_only(self):
        entry = VOCABULARY_INDEX["race_budget"]
        assert entry.classification is TypeClassification.E_DESIGN_ONLY
        assert entry.producer_status is ProducerStatus.DESIGN_ONLY
        assert entry.blockers

    def test_no_autonomous_race_testing_is_permitted(self):
        entry = VOCABULARY_INDEX["race_budget"]
        text = " ".join((entry.does_not_mean, *entry.blockers)).lower()
        assert "autonomous" in text
        assert "uncontrolled parallel" in text

    def test_state_transition_still_required_before_any_race_hypothesis(self):
        transition = VOCABULARY_INDEX["state_transition"]
        budget = VOCABULARY_INDEX["race_budget"]
        assert transition.producer_status is ProducerStatus.EVIDENCE_REQUIRED
        assert budget.producer_status is ProducerStatus.DESIGN_ONLY


class TestSpecialRequirementBlindSSRF:
    """Section 14: a parameter named url is not a callback input."""

    @pytest.mark.parametrize("name", ["url", "callback", "webhook", "redirect",
                                      "endpoint", "uri"])
    def test_name_is_not_evidence(self, name):
        entry = VOCABULARY_INDEX["callback_input"]
        assert "parameter_name" in entry.unacceptable_inference_sources
        assert name in entry.does_not_mean

    def test_no_internal_or_metadata_probing(self):
        entry = VOCABULARY_INDEX["server_side_fetch_semantics"]
        text = " ".join((entry.does_not_mean, *entry.blockers,
                         *entry.minimum_evidence)).lower()
        assert "internal" in text
        assert "metadata" in text


class TestSpecialRequirementGraphQL:
    """Section 15: the string graphql is not a mutation."""

    def test_the_string_graphql_is_not_evidence(self):
        entry = VOCABULARY_INDEX["graphql_mutation"]
        assert "graphql" in entry.does_not_mean.lower()
        assert "path_shape" in entry.unacceptable_inference_sources
        assert "javascript_filename" in entry.unacceptable_inference_sources

    def test_input_definition_requires_attributed_schema(self):
        entry = VOCABULARY_INDEX["graphql_input_definition"]
        assert "attributable" in " ".join(entry.minimum_evidence).lower() \
            or "attribution" in " ".join(entry.minimum_evidence).lower()
        assert "ai_statement" in entry.unacceptable_inference_sources

    def test_no_autonomous_introspection(self):
        entry = VOCABULARY_INDEX["graphql_input_definition"]
        text = " ".join((entry.does_not_mean, *entry.blockers)).lower()
        assert "introspection" in text


# ---------------------------------------------------------------------------
# Section 26: the real retained fixture proves the honest limits
# ---------------------------------------------------------------------------

class TestRealFixturePolicy:
    """The community.ui.com fixture is a regression anchor, not evidence to mine."""

    def test_admitted_record_shape_is_unchanged(self):
        record = _admitted_record()
        from agent.trusted_semantic_sources import classify_phase31_controlled_external
        assert classify_phase31_controlled_external(record).admitted is True

    def test_a_get_record_establishs_only_baseline_behavior(self):
        from agent.trusted_semantic_sources import _EXTERNAL_METHOD_SEMANTICS
        assert set(_EXTERNAL_METHOD_SEMANTICS) == {"GET"}

    def test_the_published_historical_surface_is_reproducible(self):
        path = REPO_ROOT / "data" / "spec4" / "bindings" / "surf-a860588e5301e806.json"
        if not path.exists():
            pytest.skip("historical binding not present in this checkout")
        data = json.loads(path.read_text(encoding="utf-8"))
        surface = data["surface"]
        types = {o["node_type"] for o in surface["observations"]}
        assert types == {"parameter", "baseline_behavior"}
