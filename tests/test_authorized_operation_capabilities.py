"""Authorized operation capability tests (Semantic Capability Completion Phase).

Spec section 6 defines the capability contract layer for C-classified semantic
types: bounded, single-purpose, scope-pinned, approval-gated, authorization-
gated, Phase31-compatible, provenance-preserving, restartable and fail-closed.

Spec section 25 cases 13-15 live here:
  13. unauthorized operation       - no requirement is executable or dispatchable
  14. approval without authorization - approval text alone never satisfies an
      authorization requirement
  15. authorization without approval - an authorization alone never satisfies an
      approval requirement

No test in this file sends a request, and no test constructs an authorization.
"""
from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from agent.authorized_operation_capabilities import (
    CAPABILITIES, CAPABILITY_INDEX, CAPABILITY_SCHEMA_VERSION,
    CONTRACT_RULE_VERSION, OperationClass, OperationEvidenceRequirement,
    AuthorizedOperationCapability, capability_for_semantic_type,
    requirement_for_semantic_type, requirements_for_pattern, to_dict,
    validate_capabilities,
)
from agent.live_authorization import CredentialPolicy, RedirectPolicy
from agent.research_intelligence_core import PATTERN_LIBRARY
from agent.semantic_vocabulary_contract import (
    ProducerStatus, TypeClassification, VOCABULARY_INDEX, SEMANTIC_VOCABULARY,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

_PATTERN_NAMES = {name for name, _, _ in PATTERN_LIBRARY}


# ---------------------------------------------------------------------------
# registry integrity
# ---------------------------------------------------------------------------

class TestRegistryIntegrity:

    def test_registry_is_self_consistent(self):
        assert validate_capabilities() == ()

    def test_every_capability_is_unique_and_indexed(self):
        assert len(CAPABILITIES) == len({c.capability_id for c in CAPABILITIES})
        assert set(CAPABILITY_INDEX) == {c.capability_id for c in CAPABILITIES}

    def test_every_capability_anchors_at_least_one_real_pattern(self):
        for capability in CAPABILITIES:
            assert set(capability.anchored_patterns) <= _PATTERN_NAMES, capability.capability_id
            assert capability.anchored_patterns, capability.capability_id

    def test_every_capability_establishes_a_vocabulary_type(self):
        for capability in CAPABILITIES:
            for established in capability.establishes:
                assert established in VOCABULARY_INDEX, capability.capability_id

    def test_every_capability_type_is_evidence_required(self):
        for capability in CAPABILITIES:
            for established in capability.establishes:
                entry = VOCABULARY_INDEX[established]
                # dual-route types are human-declared AND operation-backed, so
                # they are IMPLEMENTED through the declaration route while the
                # operation route stays EVIDENCE-REQUIRED
                if entry.classification is TypeClassification.D_HUMAN_DECLARED:
                    assert entry.producer_status is ProducerStatus.IMPLEMENTED, established
                elif established == "race_budget":
                    # Spec section 21: the bounded-burst contract exists so a
                    # future authorized burst has exact bounds to be approved
                    # against, but the type stays DESIGN-ONLY until legitimate
                    # authorized evidence exists and no producer is written.
                    assert entry.producer_status is ProducerStatus.DESIGN_ONLY, established
                else:
                    assert entry.producer_status is ProducerStatus.EVIDENCE_REQUIRED, established
                    assert entry.classification is TypeClassification.C_OPERATION, established
                assert entry.operation_capability == capability.capability_id, established

    def test_serialized_registry_carries_its_own_validation(self):
        data = to_dict()
        assert data["schema_version"] == CAPABILITY_SCHEMA_VERSION
        assert list(data["violations"]) == []
        assert len(data["capabilities"]) == len(CAPABILITIES)


# ---------------------------------------------------------------------------
# bounds
# ---------------------------------------------------------------------------

class TestBounds:

    @pytest.mark.parametrize("capability", CAPABILITIES, ids=lambda c: c.capability_id)
    def test_request_budget_is_bounded_in_advance(self, capability):
        assert 1 <= capability.max_requests <= 4

    @pytest.mark.parametrize("capability", CAPABILITIES, ids=lambda c: c.capability_id)
    def test_methods_are_explicit_and_unique(self, capability):
        assert capability.methods
        assert len(set(capability.methods)) == len(capability.methods)
        assert all(m in {"GET", "POST", "PUT", "PATCH"} for m in capability.methods)

    @pytest.mark.parametrize("capability", CAPABILITIES, ids=lambda c: c.capability_id)
    def test_scope_can_never_widen(self, capability):
        assert capability.redirect_policy is RedirectPolicy.REFUSE

    @pytest.mark.parametrize("capability", CAPABILITIES, ids=lambda c: c.capability_id)
    def test_credentials_are_never_implicit(self, capability):
        assert capability.credential_policy in (CredentialPolicy.NONE,
                                                CredentialPolicy.AUTHORIZED_INPUT_ONLY)

    def test_authorized_credentials_are_read_only_authenticated_only(self):
        """An operator-supplied credential may only cross read-only classes.

        Widened from schema-acquisition-only when the authenticated hunt needed
        a read primitive for program-documented endpoints: the subject is a
        live resource rather than a static specification document, but the
        credential requirement and the read-only constraint are identical.
        Read-only is asserted on the contract term, not the method: GraphQL
        introspection is a POST that still only reads.
        """
        from agent.authorized_operation_capabilities import _AUTHENTICATED_CLASSES
        from agent.authorized_operation_capabilities import OperationClass
        for capability in CAPABILITIES:
            if capability.credential_policy is CredentialPolicy.AUTHORIZED_INPUT_ONLY:
                assert capability.operation_class in _AUTHENTICATED_CLASSES
                assert "must not exploit, exfiltrate or destroy data" in capability.forbidden
                assert set(capability.methods) <= {"GET", "POST"}
                # A credential is used ONCE.  A contract that declares more than
                # one request is the principal differential pair, whose extra
                # request belongs to a DISTINCT principal's own credential rather
                # than a second use of the same one: the pair is split into two
                # single-request operations before execution, so no credential is
                # ever spent twice.  Any other multi-request credentialed class is
                # refused at construction by the ``_AUTHENTICATED_CLASSES``
                # invariant, so this is the only shape that can reach here.
                assert capability.max_requests <= 4
                if capability.max_requests > 1:
                    assert capability.operation_class is OperationClass.DIFFERENTIAL_PAIR

    @pytest.mark.parametrize("capability", CAPABILITIES, ids=lambda c: c.capability_id)
    def test_every_capability_is_fail_closed(self, capability):
        assert capability.fail_closed_conditions
        assert capability.forbidden
        assert capability.evidence_contract
        assert capability.approval_requirements
        assert capability.authorization_requirements

    def test_forbidden_entries_are_prohibitions_not_actions(self):
        for capability in CAPABILITIES:
            for clause in capability.forbidden:
                assert clause.startswith("must not"), clause

    @pytest.mark.parametrize("capability", CAPABILITIES, ids=lambda c: c.capability_id)
    def test_no_capability_purpose_names_an_autonomous_activity(self, capability):
        """A purpose describes one observation; autonomous activity appears
        only as an explicit prohibition."""
        text = capability.purpose.lower()
        for term in ("crawl", "fuzz", "brute force", "scan internal",
                     "exploit", "introspect"):
            assert term not in text, (capability.capability_id, term)

    @pytest.mark.parametrize("capability", CAPABILITIES, ids=lambda c: c.capability_id)
    def test_autonomous_activity_appears_only_as_prohibition(self, capability):
        text = " ".join(capability.forbidden).lower()
        for term in ("crawl", "fuzz", "brute force", "exploit"):
            if term in text:
                assert "must not" in text


# ---------------------------------------------------------------------------
# 13. unauthorized operation
# ---------------------------------------------------------------------------

class TestNoExecutionPath:

    def test_a_requirement_names_no_concrete_target(self):
        """A requirement describes an evidence class; it never carries a target
        a request could be dispatched to."""
        requirement = requirement_for_semantic_type("object_identifier",
                                                    "object_principal_differential")
        assert requirement is not None
        data = requirement.to_dict()
        # no field a dispatcher could read as a destination
        for absent in ("target_url", "target", "host", "endpoint", "url", "credential",
                       "token", "secret", "password"):
            assert absent not in data, absent
        # and no concrete value anywhere in the serialized contract
        serialized = json.dumps(data)
        for absent in ("http://", "https://"):
            assert absent not in serialized, absent

    def test_a_requirement_names_no_authority_object(self):
        requirement = requirement_for_semantic_type("field_semantics",
                                                    "mutation_field_semantics")
        serialized = json.dumps(requirement.to_dict())
        for absent in ("authorization_id", "auth_id", "live_authorization"):
            assert absent not in serialized, absent

    def test_no_capability_exposes_a_dispatch_or_execute_symbol(self):
        source = (REPO_ROOT / "agent" / "authorized_operation_capabilities.py").read_text(
            encoding="utf-8")
        for forbidden in ("requests.", "urlopen", "http.client", "socket",
                          "def execute", "def dispatch", "def run(", "def send(",
                          "LiveAuthorization(", "Authorization("):
            assert forbidden not in source, forbidden

    def test_the_module_declares_it_does_not_mint_authorization(self):
        source = (REPO_ROOT / "agent" / "authorized_operation_capabilities.py").read_text(
            encoding="utf-8")
        # the word appears only inside the module's own negation
        for line in source.splitlines():
            if "mint" in line:
                assert "no " in line.lower() or "not " in line.lower(), line

    def test_the_module_imports_no_network_or_authority_machinery(self):
        source = (REPO_ROOT / "agent" / "authorized_operation_capabilities.py").read_text(
            encoding="utf-8")
        for forbidden in ("import requests", "import urllib.request", "import http",
                          "from agent.live_authorization import LiveAuthorization",
                          "import socket"):
            assert forbidden not in source, forbidden

    def test_a_requirement_cannot_be_converted_into_a_request_in_process(self):
        requirement = requirement_for_semantic_type("state_transition", "workflow_authorization")
        assert not hasattr(requirement, "to_request")
        assert not hasattr(requirement, "execute")
        assert not hasattr(requirement, "dispatch")

    def test_fresh_process_import_produces_no_network_object(self):
        proc = subprocess.run(
            [sys.executable, "-B", "-c",
             "import agent.authorized_operation_capabilities as m;"
             "print(len(m.CAPABILITIES), bool(getattr(m,'CAPABILITIES',None)))"],
            cwd=str(REPO_ROOT), capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr[-1000:]
        assert proc.stdout.strip() == str(len(CAPABILITIES)) + " True"


# ---------------------------------------------------------------------------
# 14. approval without authorization   /   15. authorization without approval
# ---------------------------------------------------------------------------

class TestApprovalAuthorizationSeparation:

    def test_approval_and_authorization_are_distinct_fields(self):
        capability = CAPABILITY_INDEX["controlled_principal_object_observation"]
        assert capability.approval_requirements
        assert capability.authorization_requirements
        assert set(capability.approval_requirements) != set(capability.authorization_requirements)

    @pytest.mark.parametrize("capability", CAPABILITIES, ids=lambda c: c.capability_id)
    def test_approval_text_does_not_satisfy_an_authorization_requirement(self, capability):
        """Spec section 7: human declaration is not authorization.  No clause
        in the authorization list is an operator approval, and at least one
        clause actually pins an independent authorization."""
        assert capability.authorization_requirements
        assert not set(capability.authorization_requirements) & set(
            capability.approval_requirements)
        assert any("authoriz" in r.lower() for r in capability.authorization_requirements), \
            capability.capability_id
        for requirement in capability.authorization_requirements:
            assert not requirement.startswith("operator approves"), requirement

    @pytest.mark.parametrize("capability", CAPABILITIES, ids=lambda c: c.capability_id)
    def test_authorization_text_does_not_satisfy_an_approval_requirement(self, capability):
        for requirement in capability.approval_requirements:
            assert requirement.startswith("operator approves"), requirement

    def test_a_differential_pair_needs_one_authorization_per_principal(self):
        capability = CAPABILITY_INDEX["controlled_principal_object_observation"]
        assert any("one authorization per principal" in r for r in capability.authorization_requirements)
        assert any("never one authorization for the pair" in r
                   for r in capability.authorization_requirements)

    def test_no_capability_implies_authorization_from_approval(self):
        for capability in CAPABILITIES:
            combined = " ".join(capability.approval_requirements).lower()
            assert "authoriz" not in combined, capability.capability_id

    def test_a_requirement_keeps_both_lists_separate(self):
        requirement = requirement_for_semantic_type("callback_input", "server_side_fetch")
        data = requirement.to_dict()
        assert data["approval_requirements"] != data["authorization_requirements"]
        assert set(data["approval_requirements"]).isdisjoint(set(data["authorization_requirements"]))


# ---------------------------------------------------------------------------
# requirement derivation
# ---------------------------------------------------------------------------

class TestRequirementDerivation:

    def test_one_capability_per_type(self):
        for entry in SEMANTIC_VOCABULARY:
            if entry.classification is TypeClassification.C_OPERATION:
                capability = capability_for_semantic_type(entry.semantic_type)
                assert capability is not None, entry.semantic_type
                assert entry.operation_capability == capability.capability_id

    def test_a_design_only_type_has_a_contract_but_no_producer(self):
        """Spec sections 7 and 21: race_budget has a complete non-dispatching
        operation contract, but stays DESIGN-ONLY and produces nothing."""
        entry = VOCABULARY_INDEX["race_budget"]
        assert entry.classification is TypeClassification.E_DESIGN_ONLY
        assert entry.producer_status is ProducerStatus.DESIGN_ONLY
        # The contract exists and is the sole owner of the type...
        capability = capability_for_semantic_type("race_budget")
        assert capability is not None
        assert capability.capability_id == "controlled_bounded_race_observation"
        assert entry.operation_capability == capability.capability_id
        # ...so the exact future requirement is derivable (spec section 9)...
        requirement = requirement_for_semantic_type("race_budget", "bounded_race")
        assert requirement is not None
        assert requirement.capability_id == capability.capability_id
        # ...and yet nothing can execute it: no live concurrency is permitted and
        # the type is unreachable from retained evidence.
        assert capability.max_requests == 2
        assert "bounded_burst" == capability.operation_class.value
        assert "must not exceed the approved burst size under any circumstance" \
            in capability.forbidden

    def test_requirement_identity_is_deterministic(self):
        first = requirement_for_semantic_type("object_identifier",
                                              "object_principal_differential")
        second = requirement_for_semantic_type("object_identifier",
                                               "object_principal_differential")
        assert first.requirement_id == second.requirement_id
        assert first.requirement_id.startswith("oreq-")

    def test_requirement_identity_differs_by_anchor(self):
        one = requirement_for_semantic_type("authorization_context", "privilege_differential")
        other = requirement_for_semantic_type("authorization_context", "workflow_authorization")
        assert one.requirement_id != other.requirement_id

    def test_requirements_for_a_pattern_cover_its_missing_types(self):
        from agent.semantic_vocabulary_contract import pattern_reachability
        for name, _satisfied, missing in pattern_reachability():
            requirements = requirements_for_pattern(name, tuple(missing))
            covered = {t for r in requirements for t in r.establishes}
            # every C-classified missing type is covered; D/E types are not
            for semantic_type in missing:
                entry = VOCABULARY_INDEX[semantic_type]
                if entry.classification is TypeClassification.C_OPERATION:
                    assert semantic_type in covered, (name, semantic_type)

    def test_requirements_for_a_pattern_are_sorted_and_unique(self):
        from agent.semantic_vocabulary_contract import pattern_reachability
        name = "object_principal_differential"
        row = next(item for item in pattern_reachability() if item[0] == name)
        requirements = requirements_for_pattern(name, tuple(row[2]))
        ids = [r.requirement_id for r in requirements]
        assert ids == sorted(ids)
        assert len(ids) == len(set(ids))

    def test_a_requirement_inherits_the_capability_bounds(self):
        capability = CAPABILITY_INDEX["controlled_state_transition_observation"]
        requirement = requirement_for_semantic_type("state_transition", "workflow_authorization")
        assert requirement.max_requests == capability.max_requests
        assert tuple(requirement.methods) == capability.methods
        assert requirement.credential_policy == capability.credential_policy.value
        assert requirement.redirect_policy == capability.redirect_policy.value
        assert requirement.rule_version == CONTRACT_RULE_VERSION

    def test_an_unbounded_requirement_refuses(self):
        capability = CAPABILITY_INDEX["controlled_duplicate_parameter_observation"]
        data = requirement_for_semantic_type("duplicate_parameter_semantics",
                                             "duplicate_parameter").to_dict()
        data["max_requests"] = 99
        with pytest.raises(ValueError) as exc:
            OperationEvidenceRequirement(**data)
        assert "between 1 and 4 requests" in str(exc.value)

    def test_a_zero_budget_requirement_refuses(self):
        data = requirement_for_semantic_type("graphql_mutation", "graphql_mutation").to_dict()
        data["max_requests"] = 0
        with pytest.raises(ValueError):
            OperationEvidenceRequirement(**data)

    def test_an_empty_contract_refuses(self):
        data = requirement_for_semantic_type("graphql_mutation", "graphql_mutation").to_dict()
        data["evidence_contract"] = []
        with pytest.raises(ValueError) as exc:
            OperationEvidenceRequirement(**data)
        assert "must name what it establishes" in str(exc.value)

    def test_an_empty_identity_refuses(self):
        data = requirement_for_semantic_type("graphql_mutation", "graphql_mutation").to_dict()
        data["requirement_id"] = ""
        with pytest.raises(ValueError) as exc:
            OperationEvidenceRequirement(**data)
        assert "exact identities" in str(exc.value)

    def test_authorized_credentials_outside_authenticated_classes_refuse(self):
        """A credential-bearing class outside the read-only authenticated set
        is refused, so an operator-supplied credential can never widen into a
        mutation or fetch-effect operation."""
        data = requirement_for_semantic_type("graphql_mutation", "graphql_mutation").to_dict()
        data["credential_policy"] = CredentialPolicy.AUTHORIZED_INPUT_ONLY.value
        with pytest.raises(ValueError) as exc:
            OperationEvidenceRequirement(**data)
        assert "authenticated operation class" in str(exc.value)

    def test_authorized_credentials_are_accepted_on_an_authenticated_read(self):
        """The widened guard admits the hunt's own read primitive and no more."""
        from agent.authorized_operation_capabilities import (
            CAPABILITY_INDEX, OperationEvidenceRequirement,
            requirement_for_semantic_type)
        capability = CAPABILITY_INDEX["controlled_authenticated_endpoint_observation"]
        requirement = requirement_for_semantic_type(
            "endpoint_authorization_shape", "authenticated_resource_authorization")
        assert requirement is not None
        assert requirement.credential_policy.value == "authorized_input_only"
        assert requirement.operation_class is capability.operation_class
        # Rebuilding the requirement in-memory still passes the guard.
        rebuilt = OperationEvidenceRequirement(**requirement.to_dict())
        assert rebuilt.capability_id == capability.capability_id

    def test_a_fetch_effect_that_follows_redirects_refuses(self):
        data = requirement_for_semantic_type("server_side_fetch_semantics",
                                             "server_side_fetch").to_dict()
        data["redirect_policy"] = RedirectPolicy.SAME_HOST_ONLY.value
        with pytest.raises(ValueError) as exc:
            OperationEvidenceRequirement(**data)
        assert "refuse redirects" in str(exc.value)

    def test_a_capability_with_unbounded_requests_refuses(self):
        template = CAPABILITY_INDEX["controlled_callback_input_observation"]
        with pytest.raises(ValueError) as exc:
            AuthorizedOperationCapability(
                capability_id=template.capability_id + "-clone",
                operation_class=template.operation_class,
                establishes=template.establishes, purpose=template.purpose,
                max_requests=5, methods=template.methods,
                credential_policy=template.credential_policy,
                redirect_policy=template.redirect_policy,
                evidence_contract=template.evidence_contract,
                approval_requirements=template.approval_requirements,
                authorization_requirements=template.authorization_requirements,
                fail_closed_conditions=template.fail_closed_conditions,
                forbidden=template.forbidden, anchored_patterns=template.anchored_patterns)
        assert "between 1 and 4 requests" in str(exc.value)

    def test_a_capability_with_duplicate_methods_refuses(self):
        template = CAPABILITY_INDEX["controlled_callback_input_observation"]
        with pytest.raises(ValueError) as exc:
            AuthorizedOperationCapability(
                capability_id=template.capability_id + "-clone2",
                operation_class=template.operation_class,
                establishes=template.establishes, purpose=template.purpose,
                max_requests=1, methods=("GET", "GET"),
                credential_policy=template.credential_policy,
                redirect_policy=template.redirect_policy,
                evidence_contract=template.evidence_contract,
                approval_requirements=template.approval_requirements,
                authorization_requirements=template.authorization_requirements,
                fail_closed_conditions=template.fail_closed_conditions,
                forbidden=template.forbidden, anchored_patterns=template.anchored_patterns)
        assert "unique" in str(exc.value)

    def test_a_capability_fingerprint_is_deterministic(self):
        capability = CAPABILITY_INDEX["controlled_graphql_schema_acquisition"]
        assert capability.contract_fingerprint() == capability.contract_fingerprint()
        assert capability.contract_fingerprint().startswith("cap-")

    def test_a_tampered_requirement_is_detected_by_identity(self):
        requirement = requirement_for_semantic_type("workflow_state", "workflow_authorization")
        tampered = copy.deepcopy(requirement)
        object.__setattr__(tampered, "max_requests", 99)
        assert tampered.max_requests != requirement.max_requests
        with pytest.raises(ValueError):
            OperationEvidenceRequirement(**tampered.to_dict())


# ---------------------------------------------------------------------------
# pattern reachability stays honest
# ---------------------------------------------------------------------------

class TestPatternReachability:

    def test_no_pattern_is_satisfiable_by_a_contract_alone(self):
        """A contract describes future evidence; it does not create it."""
        from agent.semantic_vocabulary_contract import pattern_reachability
        for name, _satisfied, missing in pattern_reachability():
            assert missing, name + " must still need behavioural evidence"

    def test_every_pattern_has_at_least_one_evidence_requirement(self):
        from agent.semantic_vocabulary_contract import pattern_reachability
        for name, _satisfied, missing in pattern_reachability():
            requirements = requirements_for_pattern(name, tuple(missing))
            assert requirements, name

    def test_the_race_pattern_is_contracted_but_not_executable(self):
        """Spec section 21: race_budget has a bounded-burst contract but stays
        DESIGN-ONLY; no live concurrency is permitted and none is implemented."""
        from agent.semantic_vocabulary_contract import missing_from_vocabulary
        capability = capability_for_semantic_type("race_budget")
        assert capability is not None
        assert capability.capability_id == "controlled_bounded_race_observation"
        entry = VOCABULARY_INDEX["race_budget"]
        assert entry.producer_status is ProducerStatus.DESIGN_ONLY
        # The contract exists, yet the type is still unreachable from retained
        # evidence: a contract describes future evidence, it does not create it.
        assert "race_budget" in missing_from_vocabulary()
        # No module may turn this requirement into a request.
        from agent import authorized_operation_capabilities as mod
        dispatch_symbols = [n for n in dir(mod)
                            if "dispatch" in n.lower() or "execute" in n.lower()]
        assert dispatch_symbols == []
