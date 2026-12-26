"""C6 test-state readiness contract tests (W2 / Model 2).

The execution-path module ``agent/test_state_readiness.py`` is Model 1's
(``OWNERSHIP.md`` §6 amendment A-1).  This file proves the *contract* it must
satisfy, using the pure evaluator published in ``agent.semantic_contracts``.

Required evidence:

* effective principal A/B;
* at least one populated, owner-specific resource per required principal;
* a known read path and resource type;
* distinguishable baseline content;
* populated / empty / generic-negative states classified correctly;
* operator-owned existing resources accepted; an authorized creation only
  with a separate approval reference; otherwise ``blocked_by_test_state``;
* an empty review state is inconclusive, never an authorization refutation.
"""
from __future__ import annotations

import json

import pytest

from agent.semantic_contracts import (
    AcquisitionMode, ApplicationRouteReference, AuthState,
    PrincipalRole, PrincipalSessionReference, PrincipalTestState,
    PublicContentClass, ResourceOwnership, ResourceProvisioning,
    ResourceReference, ResourceState, SemanticContractError,
    TestStateReadiness as Readiness,
    TestStateRequirements as Requirements,
    blocked_by_test_state, classify_public_response, derive_resource_id,
    empty_review_readiness, evaluate_test_state_readiness,
)

PROGRAM = "1078"
OPFP = "opfp-" + "a" * 16
OTHER_OPFP = "opfp-" + "b" * 16
NOW = 1_700_000_000
ASSET = "account.example.test"


def _principal(ref="principal-a", role=PrincipalRole.SINGLE, pair="",
               cred=None):
    return PrincipalSessionReference(
        principal_ref=ref, auth_state=AuthState.AUTHENTICATED,
        session_handle="session-" + ref[-1],
        credential_reference=cred or ("credential-ref-" + ref[-1]),
        program_id=PROGRAM, role=role, pair_id=pair,
        issued_epoch=NOW - 60, expires_epoch=NOW + 600,
        tenant_handle="tenant-1")


def _resource(principal_ref="principal-a", *,
              state=ResourceState.POPULATED,
              ownership=ResourceOwnership.OWNER_SPECIFIC,
              provisioning=ResourceProvisioning.OPERATOR_OWNED_EXISTING,
              approval=""):
    source = "evidence:resource-" + principal_ref
    return ResourceReference(
        resource_id=derive_resource_id(PROGRAM, "account", source,
                                       principal_ref),
        resource_type="account", ownership=ownership, populated_state=state,
        program_id=PROGRAM, principal_ref=principal_ref,
        source_reference=source, provisioning=provisioning,
        provisioning_reference=approval)


def _route():
    return ApplicationRouteReference(
        route_id="route-0123456789abcdef", program_id=PROGRAM, asset=ASSET,
        method="GET", canonical_route="https://%s/account/1" % ASSET,
        path="/account/1", query_keys=(), resource_type="account",
        source_evidence_id="evidence:route")


def _state(principal, *, resource=None, baseline=True, effective=True,
           routes=True):
    resource = resource or _resource(principal.principal_ref)
    return PrincipalTestState(
        principal=principal, effective=effective,
        effectiveness_evidence_id=("evidence:effective-" +
                                   principal.principal_ref
                                   if effective else ""),
        resources=(resource,), routes=(_route(),) if routes else (),
        baseline=(classify_public_response(status_code=200, body_length=400,
                                           resource=resource)
                  if baseline else None),
        baseline_evidence_id="evidence:baseline" if baseline else "")


def _pair():
    baseline = _principal("principal-a", PrincipalRole.BASELINE, "pair-1")
    variant = _principal("principal-b", PrincipalRole.VARIANT, "pair-1")
    return _state(baseline), _state(variant)


class TestResourceProvisioning:
    def test_operator_owned_existing_resource_is_accepted(self):
        left, right = _pair()
        readiness = evaluate_test_state_readiness(
            operation_fingerprint=OPFP, principals=(left, right), now=NOW)
        assert readiness.ready is True

    def test_approved_creation_needs_its_separate_approval(self):
        with pytest.raises(SemanticContractError):
            _resource(provisioning=(
                ResourceProvisioning.AUTHORIZED_CREATION_APPROVED))
        approved = _resource(
            provisioning=ResourceProvisioning.AUTHORIZED_CREATION_APPROVED,
            approval="approval:create-1")
        assert approved.provisioning_reference == "approval:create-1"

    def test_neither_resource_nor_approved_creation_is_blocked(self):
        readiness = blocked_by_test_state(
            operation_fingerprint=OPFP, principal_ref="principal-a", now=NOW,
            reason="test_state_no_populated_owner_resource")
        assert readiness.ready is False
        assert readiness.outcome(now=NOW).value == "blocked_by_test_state"
        assert "populated_owner_resource:not_satisfied" in \
            readiness.blocking_reasons
        assert readiness.authorization_refuted is False

    def test_only_generic_resource_blocks_readiness(self):
        baseline = _principal("principal-a", PrincipalRole.BASELINE, "pair-1")
        variant = _principal("principal-b", PrincipalRole.VARIANT, "pair-1")
        generic = _resource(ownership=ResourceOwnership.GENERIC)
        left = _state(baseline, resource=generic)
        right = _state(variant)
        readiness = evaluate_test_state_readiness(
            operation_fingerprint=OPFP, principals=(left, right), now=NOW)
        assert readiness.ready is False
        assert "populated_owner_resource:not_satisfied" in \
            readiness.blocking_reasons


class TestBaselineClassification:
    def test_populated_owner_specific_is_meaningful_evidence(self):
        classification = classify_public_response(
            status_code=200, body_length=400, resource=_resource())
        assert classification.classification is \
            PublicContentClass.POPULATED_OWNER_SPECIFIC
        assert classification.meaningful is True

    @pytest.mark.parametrize("status,length,markers,expected", [
        (204, 0, (), PublicContentClass.EMPTY),
        (404, 120, (), PublicContentClass.GENERIC_NEGATIVE),
        (403, 200, (), PublicContentClass.ACCESS_DENIED),
    ])
    def test_empty_generic_and_denied_are_not_baselines(self, status, length,
                                                         markers, expected):
        classification = classify_public_response(
            status_code=status, body_length=length,
            structural_markers=markers)
        assert classification.classification is expected
        assert classification.meaningful is False
        assert classification.authorization_refuted is False

    def test_empty_baseline_blocks_readiness_without_refutation(self):
        left, right = _pair()
        empty = classify_public_response(status_code=204, body_length=0,
                                         resource=left.resources[0])
        left = PrincipalTestState(
            principal=left.principal, effective=True,
            effectiveness_evidence_id="evidence:effective-a",
            resources=left.resources, routes=left.routes,
            baseline=empty, baseline_evidence_id="evidence:empty")
        readiness = evaluate_test_state_readiness(
            operation_fingerprint=OPFP, principals=(left, right), now=NOW)
        assert readiness.ready is False
        assert "distinguishable_baseline:not_satisfied" in \
            readiness.blocking_reasons
        assert readiness.authorization_refuted is False


class TestPrincipalIsolation:
    def test_pair_requires_distinct_principals(self):
        baseline = _principal("principal-a", PrincipalRole.BASELINE, "pair-1")
        variant = _principal("principal-a", PrincipalRole.VARIANT, "pair-1")
        readiness = evaluate_test_state_readiness(
            operation_fingerprint=OPFP,
            principals=(_state(baseline), _state(variant)), now=NOW)
        assert readiness.ready is False
        assert "principal_pair_distinct:not_satisfied" in \
            readiness.blocking_reasons

    def test_ineffective_principal_blocks_readiness(self):
        left, right = _pair()
        left = PrincipalTestState(
            principal=left.principal, effective=None,
            effectiveness_evidence_id="", resources=left.resources,
            routes=left.routes, baseline=left.baseline,
            baseline_evidence_id=left.baseline_evidence_id)
        readiness = evaluate_test_state_readiness(
            operation_fingerprint=OPFP, principals=(left, right), now=NOW)
        assert readiness.ready is False
        assert "principal_effective:unknown" in readiness.blocking_reasons

    def test_resource_from_another_program_is_refused(self):
        with pytest.raises(SemanticContractError):
            other = ResourceReference(
                resource_id="res-0123456789abcdef", resource_type="account",
                ownership=ResourceOwnership.OWNER_SPECIFIC,
                populated_state=ResourceState.POPULATED, program_id="9999",
                principal_ref="principal-a", source_reference="evidence:1")
            PrincipalTestState(principal=_principal(), effective=True,
                               effectiveness_evidence_id="evidence:1",
                               resources=(other,))


class TestReadinessLifecycle:
    def test_empty_review_is_inconclusive_never_refutation(self):
        readiness = empty_review_readiness(operation_fingerprint=OPFP, now=NOW)
        assert readiness.ready is False
        assert readiness.outcome(now=NOW).value == "inconclusive"
        assert readiness.authorization_refuted is False
        assert all(item.satisfied is None
                   for item in readiness.preconditions)

    def test_restart_preserves_readiness_and_tamper_is_refused(self):
        left, right = _pair()
        readiness = evaluate_test_state_readiness(
            operation_fingerprint=OPFP, principals=(left, right), now=NOW)
        reloaded = Readiness.from_dict(json.loads(json.dumps(readiness.to_dict())))
        assert reloaded.fingerprint == readiness.fingerprint
        assert reloaded.ready is True
        tampered = readiness.to_dict()
        tampered["evaluated_epoch"] = NOW - 1
        with pytest.raises(SemanticContractError):
            Readiness.from_dict(tampered)

    def test_operation_binding_expiry_and_staleness(self):
        left, right = _pair()
        readiness = evaluate_test_state_readiness(
            operation_fingerprint=OPFP, principals=(left, right), now=NOW,
            ttl_seconds=30)
        assert readiness.outcome(
            now=NOW, operation_fingerprint=OTHER_OPFP).value == "stale"
        assert readiness.outcome(now=NOW + 30).value == "expired"
        with pytest.raises(SemanticContractError):
            readiness.require_ready(now=NOW + 30)

    def test_requirements_are_explicit(self):
        with pytest.raises(SemanticContractError):
            Requirements(min_populated_owner_resources_per_principal=0)
        assert Requirements().required_roles == (
            PrincipalRole.BASELINE, PrincipalRole.VARIANT)
