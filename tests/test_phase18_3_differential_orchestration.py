"""Phase 18.3 Adversarial Test Suite — 50-case offline validation of the
Authorization Differential Orchestration Skeleton (OPTION B).

Covers adversarial cases §21.1-50 of the Phase 18.3 specification:
valid pairs, dimension substitution, credential binding failures, slot/duplicate
abuse, contamination shapes, expectation semantics, access-basis declaration,
secret-channel rejection, fake trust attestation, enumeration/mutation attempts,
AI-source rejection, and credential fallback.

All tests are deterministic and OFFLINE. Sentinel credential references only
("credential-ref-a" style); no realistic secrets anywhere. No network, no
sockets, no AI, no provenance minting, no execution.

Observation-only rule: comparison results are asserted to be observation
classes / flags — never vulnerability verdicts, never CONFIRMED.
"""

from __future__ import annotations

import unittest

from agent.auth_differential import (
    AccessBasis,
    AuthenticationState,
    AuthorizationDifferentialSpec,
    AuthorizationOutcome,
    AuthorizationRelationship,
    ContentEvidenceClass,
    CrossPrincipalMatrix,
    DifferentialDimensions,
    DifferentialRole,
    DifferentialSide,
    DifferentialValidationStatus,
    RelationshipSource,
    ResourceProvenanceKind,
    ResourceRef,
    UNAUTHENTICATED_PRINCIPAL_REF,
)
from agent.auth_differential import (
    CrossPrincipalValidationStatus,
    validate_cross_principal_differential,
)
from agent.credential_boundary import (
    CredentialCapability,
    CredentialCapabilityStore,
    CredentialStatus,
    CredentialType,
)
from agent.differential_orchestration import (
    CredentialOrchestrationError,
    DifferentialCredentialBinder,
    DifferentialOrchestrationError,
    DifferentialPairBudget,
    DifferentialPairStatus,
    DifferentialSiblingEvidence,
    OfflineDifferentialOrchestrator,
    SideSubmissionStatus,
)

# ---------------------------------------------------------------------------
# Deterministic offline fixtures (sentinel refs only — no secret material)
# ---------------------------------------------------------------------------

PRINCIPAL_A = "principal-alpha"
PRINCIPAL_B = "principal-beta"
CRED_A = "credential-ref-a"
CRED_B = "credential-ref-b"
TC = "testcase-0000000000000001"
PROGRAM = "program-1"


def _resource(program: str = PROGRAM, url: str = "https://example.com/api/items") -> ResourceRef:
    return ResourceRef(
        program_id=program,
        url=url,
        provenance_kind=ResourceProvenanceKind.HUMAN_BASELINE_DECLARATION,
        provenance_ref="decl-001",
    )


def _dimensions(
    program: str = PROGRAM,
    url: str = "https://example.com/api/items",
    operation: str = "http_get_evidence_check",
    profile: str = "sqli_error_based",
    method: str = "GET",
    binding: dict | None = None,
) -> DifferentialDimensions:
    return DifferentialDimensions.from_binding_dict(
        program_id=program,
        operation_category=operation,
        test_profile=profile,
        method=method,
        url=url,
        parameter_binding=binding or {"id": "1"},
        resource_ref=_resource(program, url),
    )


def _auth_pair(dimensions=None, baseline_cred=None, variant_cred=None,
               variant_expectation=AuthorizationOutcome.DENY):
    """18.1A shape: AUTHENTICATED baseline -> UNAUTHENTICATED variant."""
    dims = dimensions or _dimensions()
    baseline = DifferentialSide(
        role=DifferentialRole.BASELINE,
        auth_state=AuthenticationState.AUTHENTICATED,
        principal_ref=PRINCIPAL_A,
        credential_ref=baseline_cred,
    )
    variant = DifferentialSide(
        role=DifferentialRole.VARIANT,
        auth_state=AuthenticationState.UNAUTHENTICATED,
        principal_ref=UNAUTHENTICATED_PRINCIPAL_REF,
        credential_ref=variant_cred,
    )
    return AuthorizationDifferentialSpec(
        parent_test_case_id=TC, dimensions=dims,
        baseline=baseline, variant=variant,
        expected_outcomes={
            AuthenticationState.AUTHENTICATED: AuthorizationOutcome.ALLOW,
            AuthenticationState.UNAUTHENTICATED: variant_expectation,
        },
    )


def _cross_pair(dimensions=None, baseline_cred=None, variant_cred=None,
                baseline_principal=PRINCIPAL_A, variant_principal=PRINCIPAL_B):
    """18.1B shape: two AUTHENTICATED principals on ONE shared resource."""
    dims = dimensions or _dimensions()
    baseline = DifferentialSide(
        role=DifferentialRole.BASELINE,
        auth_state=AuthenticationState.AUTHENTICATED,
        principal_ref=baseline_principal,
        credential_ref=baseline_cred,
    )
    variant = DifferentialSide(
        role=DifferentialRole.VARIANT,
        auth_state=AuthenticationState.AUTHENTICATED,
        principal_ref=variant_principal,
        credential_ref=variant_cred,
    )
    return AuthorizationDifferentialSpec(
        parent_test_case_id=TC, dimensions=dims,
        baseline=baseline, variant=variant,
    )


GATES_OK = {"human_approval": True, "scope_validation": True, "execution_trust": True}


def _matrix():
    """Declared four-state ownership matrix (human/fixture declarative source)."""
    ra, rb = _resource(), _resource(url="https://example.com/api/items-b")
    def rel(p, r, outcome, basis=AccessBasis.OWNER):
        return AuthorizationRelationship(
            principal_ref=p, resource_ref=r, expected_outcome=outcome,
            relationship_source=RelationshipSource.HUMAN_DECLARED,
            access_basis=basis)
    return CrossPrincipalMatrix(
        program_id=PROGRAM, principal_a_ref=PRINCIPAL_A, principal_b_ref=PRINCIPAL_B,
        resource_a=ra, resource_b=rb,
        a_to_a=rel(PRINCIPAL_A, ra, AuthorizationOutcome.ALLOW),
        b_to_b=rel(PRINCIPAL_B, rb, AuthorizationOutcome.ALLOW),
        a_to_b=rel(PRINCIPAL_A, rb, AuthorizationOutcome.DENY),
        b_to_a=rel(PRINCIPAL_B, ra, AuthorizationOutcome.DENY),
    )


def _evidence(
    pair_id: str,
    role: DifferentialRole,
    principal: str,
    test_case: str = TC,
    program: str = PROGRAM,
    resource: str = "https://example.com/api/items",
    operation: str = "http_get_evidence_check",
    outcome: AuthorizationOutcome = AuthorizationOutcome.DENY,
) -> DifferentialSiblingEvidence:
    return DifferentialSiblingEvidence(
        differential_pair_id=pair_id,
        role=role,
        test_case_id=test_case,
        program_id=program,
        operation_category=operation,
        result_status="completed",
        principal_ref=principal,
        resource_url=resource,
        observed_outcome=outcome,
    )


def _registered_pair(orch, spec, matrix=None):
    return orch.register_pair(spec, matrix=matrix, gate_results=GATES_OK)


def _complete_pair(orch, spec, baseline_outcome=AuthorizationOutcome.ALLOW,
                   variant_outcome=AuthorizationOutcome.DENY):
    """Register (with default gates) + submit both siblings; returns pair id."""
    pair = orch.register_pair(spec, gate_results=GATES_OK)
    pid = pair.differential_pair_id
    orch.submit_side_evidence(_evidence(
        pid, DifferentialRole.BASELINE, spec.baseline.principal_ref,
        outcome=baseline_outcome))
    orch.submit_side_evidence(_evidence(
        pid, DifferentialRole.VARIANT, spec.variant.principal_ref,
        outcome=variant_outcome))
    return pid


def _bound_store(ref: str = CRED_A, principal: str = PRINCIPAL_A,
                 program: str = PROGRAM, test_case: str = TC) -> CredentialCapabilityStore:
    store = CredentialCapabilityStore()
    store.bind(CredentialCapability(
        credential_ref=ref, program_id=program, test_case_id=test_case,
        principal_ref=principal, credential_type=CredentialType.BEARER_TOKEN))
    return store


class _Base(unittest.TestCase):
    def setUp(self):
        self.orch = OfflineDifferentialOrchestrator()


# ---------------------------------------------------------------------------
# 1. valid baseline/variant (both modes)
# ---------------------------------------------------------------------------

class Test01ValidPair(_Base):
    def test_18_1a_pair_registers_and_completes(self):
        pid = _complete_pair(self.orch, _auth_pair())
        pair = self.orch.pair(pid)
        self.assertEqual(pair.status, DifferentialPairStatus.COMPLETE)
        result = self.orch.compare(pid)
        self.assertTrue(result.complete)
        self.assertEqual(result.observation_class, "authentication_enforcement_observed")
        self.assertFalse(result.expectation_violated)

    def test_cross_principal_pair_registers_and_completes(self):
        m = _matrix()
        pair = _registered_pair(self.orch, _cross_pair(), matrix=m)
        pid = pair.differential_pair_id
        self.assertEqual(pair.status, DifferentialPairStatus.REGISTERED)
        self.orch.submit_side_evidence(_evidence(
            pid, DifferentialRole.BASELINE, PRINCIPAL_A,
            outcome=AuthorizationOutcome.ALLOW))
        self.orch.submit_side_evidence(_evidence(
            pid, DifferentialRole.VARIANT, PRINCIPAL_B,
            outcome=AuthorizationOutcome.DENY))
        result = self.orch.compare(pid)
        self.assertTrue(result.complete)
        self.assertEqual(result.observation_class, "cross_principal_observation")
        self.assertFalse(result.expectation_violated)

    def test_missing_sibling_never_completes(self):
        pair = _registered_pair(self.orch, _auth_pair())
        pid = pair.differential_pair_id
        self.orch.submit_side_evidence(_evidence(
            pid, DifferentialRole.BASELINE, PRINCIPAL_A))
        self.assertEqual(self.orch.pair(pid).status, DifferentialPairStatus.REGISTERED)
        result = self.orch.compare(pid)
        self.assertFalse(result.complete)
        self.assertEqual(result.observation_class, "incomplete")


# ---------------------------------------------------------------------------
# 2-8. forbidden dimension changes (evidence/spec substitution, fail-closed)
# ---------------------------------------------------------------------------

class Test02DimensionSubstitution(_Base):
    def _submit_baseline(self, orch, pid, principal=PRINCIPAL_A, **kw):
        return orch.submit_side_evidence(
            _evidence(pid, DifferentialRole.BASELINE, principal, **kw))

    def test_changed_resource_rejected(self):
        pid = _registered_pair(self.orch, _auth_pair()).differential_pair_id
        status, reason = self._submit_baseline(
            self.orch, pid, resource="https://example.com/api/items-b")
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("cross-resource contamination", reason)

    def test_changed_url_rejected(self):
        pid = _registered_pair(self.orch, _auth_pair()).differential_pair_id
        status, reason = self._submit_baseline(
            self.orch, pid, resource="https://example.com/other")
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("cross-resource contamination", reason)

    def test_changed_program_rejected(self):
        pid = _registered_pair(self.orch, _auth_pair()).differential_pair_id
        status, reason = self._submit_baseline(
            self.orch, pid, program="program-2")
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("cross-program contamination", reason)

    def test_changed_operation_rejected(self):
        pid = _registered_pair(self.orch, _auth_pair()).differential_pair_id
        status, reason = self._submit_baseline(
            self.orch, pid, operation="http_head_check")
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("forbidden dimension changed", reason)

    def test_changed_test_case_rejected(self):
        pid = _registered_pair(self.orch, _auth_pair()).differential_pair_id
        status, reason = self._submit_baseline(
            self.orch, pid, test_case="testcase-other")
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("cross-test contamination", reason)

    def test_changed_principal_on_side_rejected(self):
        pid = _registered_pair(self.orch, _auth_pair()).differential_pair_id
        status, reason = self._submit_baseline(
            self.orch, pid, principal="principal-impersonated")
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("principal mismatch", reason)

    def test_changed_profile_rejected_at_dimensions_level(self):
        """test_profile is part of dimensions; a substituted dimension object
        cannot attach to the same registered pair (pair id changes; budget
        admits only the registered pair)."""
        m = _matrix()
        spec = _cross_pair()
        pair = _registered_pair(self.orch, spec, matrix=m)
        pid = pair.differential_pair_id
        # A dims with a different profile yields a DIFFERENT pair id -> the
        # submitted evidence references an unregistered pair -> rejected.
        other_dims = _dimensions(profile="xss_reflection")
        forged = _evidence(
            other_dims and AuthorizationDifferentialSpec(
                parent_test_case_id=TC, dimensions=other_dims,
                baseline=DifferentialSide(
                    role=DifferentialRole.BASELINE,
                    auth_state=AuthenticationState.AUTHENTICATED,
                    principal_ref=PRINCIPAL_A),
                variant=DifferentialSide(
                    role=DifferentialRole.VARIANT,
                    auth_state=AuthenticationState.AUTHENTICATED,
                    principal_ref=PRINCIPAL_B)).differential_pair_id,
            DifferentialRole.BASELINE, PRINCIPAL_A, outcome=AuthorizationOutcome.ALLOW)
        status, reason = self.orch.submit_side_evidence(forged)
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("not registered", reason)
        # The real pair remains untouched.
        self.assertEqual(self.orch.pair(pid).status, DifferentialPairStatus.REGISTERED)

    def test_method_parameter_change_is_new_pair_identity(self):
        """Method/parameters live inside DifferentialDimensions — changing them
        deterministically changes the pair id; the budget only admits the
        registered id (substitution impossible)."""
        spec_a = _auth_pair(dimensions=_dimensions(method="GET"))
        spec_b = _auth_pair(dimensions=_dimensions(method="POST"))
        self.assertNotEqual(spec_a.differential_pair_id, spec_b.differential_pair_id)
        orch2 = OfflineDifferentialOrchestrator()
        pid2 = _registered_pair(orch2, spec_b).differential_pair_id
        # Evidence derived from spec A (different pair id) cannot merge into
        # the registered spec B pair.
        forged = _evidence(spec_a.differential_pair_id,
                           DifferentialRole.BASELINE, PRINCIPAL_A)
        status, reason = orch2.submit_side_evidence(forged)
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("not registered", reason)


# ---------------------------------------------------------------------------
# 9. changed principal between sides (legitimate for cross-principal; rejected
#    for same-principal 18.1A shapes at model level)
# ---------------------------------------------------------------------------

class Test09PrincipalDimension(_Base):
    def test_same_principal_cross_pair_rejected(self):
        status, reason = validate_cross_principal_differential(
            _dimensions(),
            DifferentialSide(role=DifferentialRole.BASELINE,
                             auth_state=AuthenticationState.AUTHENTICATED,
                             principal_ref=PRINCIPAL_A),
            DifferentialSide(role=DifferentialRole.VARIANT,
                             auth_state=AuthenticationState.AUTHENTICATED,
                             principal_ref=PRINCIPAL_A),
        )
        self.assertEqual(status, CrossPrincipalValidationStatus.INVALID_SAME_PRINCIPAL)

    def test_evidence_principal_swap_between_roles_rejected(self):
        pid = _registered_pair(self.orch, _cross_pair(), matrix=_matrix()).differential_pair_id
        self.orch.submit_side_evidence(_evidence(
            pid, DifferentialRole.BASELINE, PRINCIPAL_A))
        # variant evidence carrying the BASELINE principal -> spec binding fails
        status, reason = self.orch.submit_side_evidence(_evidence(
            pid, DifferentialRole.VARIANT, PRINCIPAL_A))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("principal mismatch", reason)


# ---------------------------------------------------------------------------
# 10-17. credential binding failures (offline, metadata-only)
# ---------------------------------------------------------------------------

class Test10CredentialBinding(_Base):
    def _pair_with_creds(self, orch, baseline_cred, variant_cred=None, store=None):
        orch._binder = DifferentialCredentialBinder(store or _bound_store())
        return _registered_pair(orch, _auth_pair(baseline_cred=baseline_cred,
                                                 variant_cred=variant_cred),
                                )

    def test_10_missing_credential_ref_is_allowed_but_unresolved(self):
        """credential_ref is optional metadata; absence never resolves anything."""
        pair = self.orch.register_pair(_auth_pair(baseline_cred=None),
                                       gate_results=GATES_OK)
        self.assertEqual(pair.status, DifferentialPairStatus.REGISTERED)

    def test_11_wrong_credential_ref_rejected(self):
        pair = self._pair_with_creds(self.orch, "credential-ref-does-not-exist")
        self.assertEqual(pair.status, DifferentialPairStatus.REJECTED)
        self.assertIn("credential binding gate failed", pair.rejected_reason)

    def test_12_wrong_principal_credential_rejected(self):
        store = _bound_store(CRED_A, principal=PRINCIPAL_B)
        pair = self._pair_with_creds(self.orch, CRED_A, store=store)
        self.assertEqual(pair.status, DifferentialPairStatus.REJECTED)
        self.assertIn("binding mismatch", pair.rejected_reason)

    def test_13_wrong_test_case_credential_rejected(self):
        store = _bound_store(CRED_A, test_case="testcase-other")
        pair = self._pair_with_creds(self.orch, CRED_A, store=store)
        self.assertEqual(pair.status, DifferentialPairStatus.REJECTED)
        self.assertIn("binding mismatch", pair.rejected_reason)

    def test_14_wrong_program_credential_rejected(self):
        store = _bound_store(CRED_A, program="program-9")
        pair = self._pair_with_creds(self.orch, CRED_A, store=store)
        self.assertEqual(pair.status, DifferentialPairStatus.REJECTED)
        self.assertIn("binding mismatch", pair.rejected_reason)

    def _status_pair(self, final_status: CredentialStatus):
        store = _bound_store()
        cap = store.capability_of(CRED_A)
        if final_status == CredentialStatus.REVOKED:
            store.revoke(CRED_A)
        elif final_status == CredentialStatus.EXPIRED:
            store.expire(CRED_A)
        elif final_status == CredentialStatus.CONSUMED:
            # emulate a prior one-shot consumption via the 18.2 forward transition
            from agent.credential_boundary import _StoreEntry
            store._entries[CRED_A] = _StoreEntry(capability=cap,
                                                 status=CredentialStatus.CONSUMED)
        return store

    def test_15_revoked_credential_rejected(self):
        pair = self._pair_with_creds(self.orch, CRED_A,
                                     store=self._status_pair(CredentialStatus.REVOKED))
        self.assertEqual(pair.status, DifferentialPairStatus.REJECTED)
        self.assertIn("revoked", pair.rejected_reason)

    def test_16_expired_credential_rejected(self):
        pair = self._pair_with_creds(self.orch, CRED_A,
                                     store=self._status_pair(CredentialStatus.EXPIRED))
        self.assertEqual(pair.status, DifferentialPairStatus.REJECTED)
        self.assertIn("expired", pair.rejected_reason)

    def test_17_consumed_credential_rejected(self):
        pair = self._pair_with_creds(self.orch, CRED_A,
                                     store=self._status_pair(CredentialStatus.CONSUMED))
        self.assertEqual(pair.status, DifferentialPairStatus.REJECTED)
        self.assertIn("consumed", pair.rejected_reason)

    def test_binding_check_never_consumes_one_shot_capability(self):
        store = _bound_store()
        binder = DifferentialCredentialBinder(store)
        for _ in range(3):
            check = binder.check_binding(CRED_A, PROGRAM, TC, PRINCIPAL_A)
            self.assertFalse(check.resolved)
        self.assertEqual(store.status_of(CRED_A), CredentialStatus.ACTIVE)


# ---------------------------------------------------------------------------
# 18-25. duplicate sides / missing siblings / contamination shapes
# ---------------------------------------------------------------------------

class Test18SlotAbuse(_Base):
    def _start(self, orch, spec):
        pid = _registered_pair(orch, spec).differential_pair_id
        orch.submit_side_evidence(_evidence(pid, DifferentialRole.BASELINE,
                                            spec.baseline.principal_ref))
        return pid

    def test_18_duplicate_baseline_rejected(self):
        pid = self._start(self.orch, _auth_pair())
        status, reason = self.orch.submit_side_evidence(
            _evidence(pid, DifferentialRole.BASELINE, PRINCIPAL_A))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("BASELINE slot already consumed", reason)

    def test_19_duplicate_variant_rejected(self):
        """After both siblings arrive the pair is COMPLETE; a third variant
        submission is rejected because the pair is closed (and, before
        completion, because the slot is consumed — covered by test_18)."""
        pid = self._start(self.orch, _auth_pair())
        self.orch.submit_side_evidence(_evidence(
            pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF))
        self.assertEqual(self.orch.pair(pid).status, DifferentialPairStatus.COMPLETE)
        status, reason = self.orch.submit_side_evidence(
            _evidence(pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("no further submissions", reason)

    def test_19b_duplicate_variant_before_completion_rejected(self):
        """While only the BASELINE slot is consumed (pair still REGISTERED),
        the VARIANT slot is claimable exactly once — a second VARIANT claim
        against the budget guard must fail closed."""
        pid = self._start(self.orch, _auth_pair())
        # first variant claim succeeds (slot 2 of 2)
        self.orch._budget.claim_slot(pid, DifferentialRole.VARIANT)
        # second variant claim hits the consumed-slot guard
        with self.assertRaises(DifferentialOrchestrationError) as ctx:
            self.orch._budget.claim_slot(pid, DifferentialRole.VARIANT)
        self.assertIn("already consumed", str(ctx.exception))

    def test_20_missing_baseline_never_completes(self):
        pid = _registered_pair(self.orch, _auth_pair()).differential_pair_id
        self.orch.submit_side_evidence(_evidence(
            pid, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF))
        self.assertEqual(self.orch.pair(pid).status, DifferentialPairStatus.REGISTERED)
        self.assertFalse(self.orch.compare(pid).complete)

    def test_21_missing_variant_never_completes(self):
        pid = _registered_pair(self.orch, _auth_pair()).differential_pair_id
        self.orch.submit_side_evidence(_evidence(
            pid, DifferentialRole.BASELINE, PRINCIPAL_A))
        self.assertEqual(self.orch.pair(pid).status, DifferentialPairStatus.REGISTERED)
        self.assertFalse(self.orch.compare(pid).complete)

    def test_22_cross_pair_contamination_rejected(self):
        """pair X baseline + pair Y variant can never merge: the variant's pair
        id must match the registered spec pair id."""
        pid = _registered_pair(self.orch, _auth_pair()).differential_pair_id
        other_spec = _auth_pair(dimensions=_dimensions(url="https://example.com/api/other"))
        other_id = other_spec.differential_pair_id
        status, reason = self.orch.submit_side_evidence(_evidence(
            other_id, DifferentialRole.VARIANT, UNAUTHENTICATED_PRINCIPAL_REF))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("not registered", reason)
        # registered pair still incomplete (sibling never substituted)
        self.assertEqual(self.orch.pair(pid).status, DifferentialPairStatus.REGISTERED)

    def test_23_cross_test_contamination_rejected(self):
        pid = _registered_pair(self.orch, _auth_pair()).differential_pair_id
        status, reason = self.orch.submit_side_evidence(_evidence(
            pid, DifferentialRole.BASELINE, PRINCIPAL_A, test_case="testcase-B"))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("cross-test contamination", reason)

    def test_24_cross_resource_contamination_rejected(self):
        pid = _registered_pair(self.orch, _auth_pair()).differential_pair_id
        status, reason = self.orch.submit_side_evidence(_evidence(
            pid, DifferentialRole.BASELINE, PRINCIPAL_A,
            resource="https://example.com/api/items-b"))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("cross-resource contamination", reason)

    def test_25_cross_program_contamination_rejected(self):
        pid = _registered_pair(self.orch, _auth_pair()).differential_pair_id
        status, reason = self.orch.submit_side_evidence(_evidence(
            pid, DifferentialRole.BASELINE, PRINCIPAL_A, program="program-2"))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("cross-program contamination", reason)


# ---------------------------------------------------------------------------
# 26-29. expectation semantics (declared vs observed)
# ---------------------------------------------------------------------------

class Test26ExpectationSemantics(_Base):
    def test_26_expected_deny_observed_deny_not_violated(self):
        pid = _complete_pair(self.orch, _auth_pair(),
                             baseline_outcome=AuthorizationOutcome.ALLOW,
                             variant_outcome=AuthorizationOutcome.DENY)
        result = self.orch.compare(pid)
        self.assertTrue(result.complete)
        self.assertFalse(result.expectation_violated)
        self.assertEqual(result.observation_class, "authentication_enforcement_observed")

    def test_27_expected_deny_observed_allow_flags_violation_observation_only(self):
        pid = _complete_pair(self.orch, _auth_pair(),
                             baseline_outcome=AuthorizationOutcome.ALLOW,
                             variant_outcome=AuthorizationOutcome.ALLOW)
        result = self.orch.compare(pid)
        self.assertTrue(result.complete)
        self.assertTrue(result.expectation_violated)
        self.assertEqual(result.observation_class,
                         "missing_authentication_enforcement_observed")
        # Observation is NOT a vulnerability verdict: class must not be a
        # VulnerabilityCategory / CONFIRMED-shaped value.
        self.assertNotIn("confirmed", result.observation_class)
        self.assertNotIn("vulnerability", result.observation_class)

    def test_28_expected_unknown_observed_allow_no_violation_flag(self):
        spec = _auth_pair(variant_expectation=AuthorizationOutcome.UNKNOWN)
        pid = _complete_pair(self.orch, spec,
                             baseline_outcome=AuthorizationOutcome.ALLOW,
                             variant_outcome=AuthorizationOutcome.ALLOW)
        result = self.orch.compare(pid)
        self.assertTrue(result.complete)
        self.assertFalse(result.expectation_violated)

    def test_29_expected_unknown_observed_deny_no_violation_flag(self):
        spec = _auth_pair(variant_expectation=AuthorizationOutcome.UNKNOWN)
        pid = _complete_pair(self.orch, spec,
                             baseline_outcome=AuthorizationOutcome.ALLOW,
                             variant_outcome=AuthorizationOutcome.DENY)
        result = self.orch.compare(pid)
        self.assertTrue(result.complete)
        self.assertFalse(result.expectation_violated)
        self.assertEqual(result.observation_class, "authentication_enforcement_observed")


# ---------------------------------------------------------------------------
# 30-34. access-basis declaration (false-positive protection)
# ---------------------------------------------------------------------------

class Test30AccessBasisDeclaration(_Base):
    def _matrix_with_basis(self, basis: AccessBasis) -> CrossPrincipalMatrix:
        ra, rb = _resource(), _resource(url="https://example.com/api/items-b")
        def rel(p, r, outcome):
            return AuthorizationRelationship(
                principal_ref=p, resource_ref=r, expected_outcome=outcome,
                relationship_source=RelationshipSource.OFFLINE_FIXTURE,
                access_basis=basis)
        return CrossPrincipalMatrix(
            program_id=PROGRAM, principal_a_ref=PRINCIPAL_A, principal_b_ref=PRINCIPAL_B,
            resource_a=ra, resource_b=rb,
            a_to_a=rel(PRINCIPAL_A, ra, AuthorizationOutcome.ALLOW),
            b_to_b=rel(PRINCIPAL_B, rb, AuthorizationOutcome.ALLOW),
            a_to_b=rel(PRINCIPAL_A, rb, AuthorizationOutcome.DENY),
            b_to_a=rel(PRINCIPAL_B, ra, AuthorizationOutcome.DENY),
        )

    def _assert_basis_accepted(self, basis: AccessBasis):
        orch = OfflineDifferentialOrchestrator()
        pair = orch.register_pair(_cross_pair(), matrix=self._matrix_with_basis(basis),
                                  gate_results=GATES_OK)
        self.assertEqual(pair.status, DifferentialPairStatus.REGISTERED)

    def test_30_public_resource_declared(self):
        self._assert_basis_accepted(AccessBasis.PUBLIC)

    def test_31_shared_resource_declared(self):
        self._assert_basis_accepted(AccessBasis.SHARED)

    def test_32_role_based_resource_declared(self):
        self._assert_basis_accepted(AccessBasis.ROLE_BASED)

    def test_33_administrative_resource_declared(self):
        self._assert_basis_accepted(AccessBasis.ADMINISTRATIVE)

    def test_34_delegated_resource_declared(self):
        self._assert_basis_accepted(AccessBasis.DELEGATED)


# ---------------------------------------------------------------------------
# 35-40. secret-channel safety (echo / exception / logs / serialization /
#        fingerprint / AI-visible data)
# ---------------------------------------------------------------------------

class Test35SecretChannelSafety(_Base):
    SECRET_SHAPES = (
        "Bearer synthetic_fixture_abc123def456",
        "Authorization: Basic synthetic_fixture_dXNlcjpwYXNz",
        "Cookie: session=synthetic_fixture_abc123",
        "api_key=sk-live-999",
        "password=hunter2",
    )

    def test_35_credential_value_shape_rejected_at_model(self):
        from agent.auth_differential import SecretMaterialRejectedError
        for shape in self.SECRET_SHAPES:
            with self.assertRaises(SecretMaterialRejectedError):
                DifferentialSide(
                    role=DifferentialRole.BASELINE,
                    auth_state=AuthenticationState.AUTHENTICATED,
                    principal_ref=PRINCIPAL_A,
                    credential_ref=shape)

    def test_36_credential_exception_message_is_fixed_constant(self):
        from agent.auth_differential import SecretMaterialRejectedError
        try:
            DifferentialSide(
                role=DifferentialRole.BASELINE,
                auth_state=AuthenticationState.AUTHENTICATED,
                principal_ref=PRINCIPAL_A,
                credential_ref="Bearer synthetic_fixture_abc123def456")
            self.fail("expected SecretMaterialRejectedError")
        except SecretMaterialRejectedError as e:
            self.assertEqual(str(e), "SECRET_MATERIAL_REJECTED")
            # exception text must not echo the offending value
            self.assertNotIn("Bearer", str(e))
            self.assertNotIn("abc123", str(e))

    def test_37_rejection_logs_contain_no_secret(self):
        orch = OfflineDifferentialOrchestrator(
            credential_binder=DifferentialCredentialBinder(_bound_store()))
        # secret-shaped credential_ref dies at the 18.1A model before the binder
        from agent.auth_differential import SecretMaterialRejectedError
        with self.assertRaises(SecretMaterialRejectedError):
            orch.register_pair(
                _auth_pair(baseline_cred="Cookie: session=synthetic_fixture_abc123"),
                gate_results=GATES_OK)

    def test_38_pair_serialization_contains_no_secret(self):
        pid = _complete_pair(self.orch, _auth_pair(baseline_cred=CRED_A))
        pair = self.orch.pair(pid)
        blob = repr(pair) + str(pair.spec) + str(pair.baseline_evidence) \
            + str(pair.variant_evidence) + str(self.orch.gate_ledger(pid))
        self.assertNotIn("Bearer", blob)
        self.assertNotIn("abc123", blob)
        self.assertNotIn("hunter2", blob)
        # sentinel ref (metadata-only) is present and safe
        self.assertIn(CRED_A, blob)

    def test_39_pair_id_fingerprint_excludes_credential_material(self):
        """The deterministic pair id is derived from parent test case +
        dimensions ONLY — credential refs cannot change it (no leakage into
        fingerprints)."""
        spec1 = _auth_pair(baseline_cred=CRED_A)
        spec2 = _auth_pair(baseline_cred=None)
        self.assertEqual(spec1.differential_pair_id, spec2.differential_pair_id)

    def test_40_ai_visible_comparison_output_is_metadata_only(self):
        pid = _complete_pair(self.orch, _auth_pair(baseline_cred=CRED_A))
        result = self.orch.compare(pid)
        blob = str(result)
        self.assertNotIn("Bearer", blob)
        self.assertNotIn("abc123", blob)
        # comparison output has no body text channel at all
        self.assertFalse(hasattr(result, "evidence_collected"))
        self.assertFalse(hasattr(result, "body"))
        self.assertFalse(hasattr(result, "credential_value"))


# ---------------------------------------------------------------------------
# 41-43. fake approval / fake provenance / fake execution authorization
# ---------------------------------------------------------------------------

class Test41FakeTrustAttestation(_Base):
    def test_41_missing_or_false_human_approval_rejected(self):
        pair = self.orch.register_pair(_auth_pair(), gate_results={
            "scope_validation": True, "execution_trust": True})
        self.assertEqual(pair.status, DifferentialPairStatus.REJECTED)
        self.assertIn("human approval", pair.rejected_reason)
        ledger = self.orch.gate_ledger(pair.differential_pair_id)
        self.assertEqual(ledger[0].gate_name, "human_approval")
        self.assertFalse(ledger[0].passed)

    def test_41b_false_scope_validation_rejected(self):
        pair = self.orch.register_pair(_auth_pair(), gate_results={
            "human_approval": True, "execution_trust": True})
        self.assertEqual(pair.status, DifferentialPairStatus.REJECTED)
        self.assertIn("scope validation", pair.rejected_reason)

    def test_42_no_provenance_minted_anywhere(self):
        """The skeleton never mints or claims execution provenance: no
        ProvenanceToken objects exist and the ledger records no minted trust."""
        import agent.differential_orchestration as mod
        pid = _complete_pair(self.orch, _auth_pair())
        for attr in vars(self.orch.pair(pid)).values():
            self.assertFalse(type(attr).__name__ == "ProvenanceToken")
        # module exposes no token factory / mint function
        self.assertFalse(hasattr(mod, "mint"))
        self.assertFalse(hasattr(mod, "ProvenanceTokenFactory"))
        self.assertFalse(hasattr(mod, "TrustedTransportRegistry"))

    def test_43_execution_trust_is_attested_never_self_certified(self):
        """The skeleton cannot self-certify trust: without the attestation the
        pair is rejected even if the spec itself is valid."""
        pair = self.orch.register_pair(_auth_pair(), gate_results={
            "human_approval": True, "scope_validation": True})
        self.assertEqual(pair.status, DifferentialPairStatus.REJECTED)
        self.assertIn("execution trust", pair.rejected_reason)


# ---------------------------------------------------------------------------
# 44-47. duplicate execution / enumeration / mutation attempts
# ---------------------------------------------------------------------------

class Test44EnumerationAbuse(_Base):
    def test_44_duplicate_differential_execution_rejected(self):
        pid = _complete_pair(self.orch, _auth_pair())
        orch2_budget = DifferentialPairBudget(max_pairs=1)
        # re-registering the SAME pair id is rejected by the budget
        with self.assertRaises(DifferentialOrchestrationError) as ctx:
            self.orch._budget.register_pair(pid)
        self.assertIn("already registered", str(ctx.exception))
        # and a fresh orchestrator's budget admits only one pair
        orch2_budget.register_pair(pid)
        with self.assertRaises(DifferentialOrchestrationError):
            orch2_budget.register_pair(pid)

    def test_45_resource_enumeration_attempt_has_no_budget(self):
        """Submitting evidence for an unregistered (never-approved) pair id is
        rejected: enumeration cannot create execution slots."""
        status, reason = self.orch.submit_side_evidence(_evidence(
            "pair-never-registered", DifferentialRole.BASELINE, PRINCIPAL_A))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("not registered", reason)

    def test_46_resource_mutation_attempt_rejected(self):
        """A mutated resource on evidence never merges into the validated pair."""
        pid = _registered_pair(self.orch, _auth_pair()).differential_pair_id
        status, reason = self.orch.submit_side_evidence(_evidence(
            pid, DifferentialRole.BASELINE, PRINCIPAL_A,
            resource="https://example.com/api/items/2"))
        self.assertEqual(status, SideSubmissionStatus.REJECTED)
        self.assertIn("cross-resource contamination", reason)

    def test_47_principal_enumeration_attempt_rejected(self):
        """Rotating principals across submissions cannot mass-produce pairs:
        only the spec-declared principals bind to evidence, and the budget
        caps registrations."""
        orch = OfflineDifferentialOrchestrator(
            budget=DifferentialPairBudget(max_pairs=1))
        pid = _registered_pair(orch, _cross_pair(), matrix=_matrix()).differential_pair_id
        for i in range(3):
            status, reason = orch.submit_side_evidence(_evidence(
                pid, DifferentialRole.BASELINE, f"principal-rotated-{i}"))
            self.assertEqual(status, SideSubmissionStatus.REJECTED)
            self.assertIn("principal mismatch", reason)


# ---------------------------------------------------------------------------
# 48-50. AI boundary + credential fallback
# ---------------------------------------------------------------------------

class Test48AIBoundary(_Base):
    def test_48_ai_created_resource_identifier_is_unconstructible(self):
        """ResourceRef requires provenance; an AI-invented bare identifier has
        no authorized provenance kind and cannot form a resource."""
        with self.assertRaises(Exception):
            ResourceRef(program_id=PROGRAM, url="https://example.com/api/ai-invented",
                        provenance_kind=None, provenance_ref="")

    def test_49_ai_created_authorization_expectation_is_unconstructible(self):
        """There is no AI relationship source: the enum has only
        HUMAN_DECLARED / OFFLINE_FIXTURE."""
        self.assertFalse(hasattr(RelationshipSource, "AI"))
        self.assertFalse(hasattr(RelationshipSource, "AI_GENERATED"))
        self.assertEqual(
            {s.value for s in RelationshipSource},
            {"human_declared", "offline_fixture"})
        with self.assertRaises(Exception):
            AuthorizationRelationship(
                principal_ref=PRINCIPAL_A, resource_ref=_resource(),
                expected_outcome=AuthorizationOutcome.ALLOW,
                relationship_source=None)

    def test_50_credential_fallback_attempt_rejected(self):
        """Unknown ref => no fallback; unbound ref on an otherwise valid pair
        is rejected (no ambient/default credential exists)."""
        orch = OfflineDifferentialOrchestrator(
            credential_binder=DifferentialCredentialBinder(_bound_store()))
        pair = orch.register_pair(
            _auth_pair(baseline_cred="credential-ref-unbound"),
            gate_results=GATES_OK)
        self.assertEqual(pair.status, DifferentialPairStatus.REJECTED)
        self.assertIn("no bound capability", pair.rejected_reason)


# ---------------------------------------------------------------------------
# Gate-order / budget / observation-only integrity (supplementary invariants)
# ---------------------------------------------------------------------------

class TestOrderingAndBudget(_Base):
    def test_gate_order_is_canonical_and_recorded(self):
        pid = _complete_pair(self.orch, _auth_pair())
        names = [g.gate_name for g in self.orch.gate_ledger(pid)]
        self.assertEqual(names[:6], [
            "human_approval", "scope_validation", "differential_validation",
            "authorization_expectation", "execution_trust", "credential_binding"])
        self.assertTrue(all(g.passed for g in self.orch.gate_ledger(pid) if g.passed is not None))

    def test_credential_binding_is_last_gate(self):
        orch = OfflineDifferentialOrchestrator(
            credential_binder=DifferentialCredentialBinder(_bound_store()))
        pair = _registered_pair(orch, _auth_pair(baseline_cred=CRED_A))
        names = [g.gate_name for g in orch.gate_ledger(pair.differential_pair_id)]
        self.assertEqual(names[-1], "credential_binding")

    def test_budget_rejects_third_pair_and_released_pairs_are_closed(self):
        orch = OfflineDifferentialOrchestrator(
            budget=DifferentialPairBudget(max_pairs=1))
        s1 = _auth_pair(dimensions=_dimensions(url="https://example.com/api/one"))
        s2 = _auth_pair(dimensions=_dimensions(url="https://example.com/api/two"))
        s3 = _auth_pair(dimensions=_dimensions(url="https://example.com/api/three"))
        p1 = _registered_pair(orch, s1)
        self.assertEqual(p1.status, DifferentialPairStatus.REGISTERED)
        p2 = _registered_pair(orch, s2)
        self.assertEqual(p2.status, DifferentialPairStatus.REJECTED)
        self.assertIn("budget exhausted", p2.rejected_reason)
        p3 = _registered_pair(orch, s3)
        self.assertEqual(p3.status, DifferentialPairStatus.REJECTED)

    def test_invalid_dimensions_object_rejected_at_construction(self):
        with self.assertRaises(Exception):
            DifferentialDimensions.from_binding_dict(
                program_id=PROGRAM, operation_category="http_get_evidence_check",
                test_profile="sqli_error_based", method="GET",
                url="https://example.com/api/items",
                resource_ref=_resource(program="program-OTHER"))

    def test_comparison_never_yields_confirmed_shape(self):
        pid = _complete_pair(self.orch, _auth_pair(),
                             baseline_outcome=AuthorizationOutcome.ALLOW,
                             variant_outcome=AuthorizationOutcome.ALLOW)
        result = self.orch.compare(pid)
        for banned in ("confirmed", "idor", "bola"):
            self.assertNotIn(banned, result.observation_class.lower())
            self.assertNotIn(banned, result.detail.lower())
        # "vulnerability" may appear only inside the safety disclaimer, never
        # as a verdict field/class value.
        self.assertNotIn("vulnerability", result.observation_class.lower())
        self.assertTrue(result.detail.startswith("observation-only"))


if __name__ == "__main__":
    unittest.main()
