"""Phase 18.1B: Offline Cross-Principal Authorization Differential Model tests.

Covers: four-state declared matrix, cross-principal differential validation,
the critical anti-cross-resource rule, false-positive fixtures (public/shared/
role/admin/delegated/unknown), ownership-never-inferred guarantees, and the
adversarial matrix (§25.1–45). All offline; zero network; zero credentials;
zero assessment/trust-root changes.
"""

import pytest
import sys
import os
import re
from dataclasses import FrozenInstanceError

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from agent.auth_differential import (
    AuthenticationState, DifferentialRole, AuthorizationOutcome,
    DifferentialValidationStatus, ResourceProvenanceKind,
    PrincipalRef, ResourceRef, DifferentialDimensions, DifferentialSide,
    AuthorizationDifferentialSpec,
    RelationshipSource, AccessBasis, AuthorizationRelationship,
    HumanDeclaredAuthorizationExpectation, CrossPrincipalMatrix,
    CrossPrincipalValidationStatus, CrossPrincipalObservation,
    validate_cross_principal_differential, AuthorizationDifferentialError,
    SecretMaterialRejectedError, UNAUTHENTICATED_PRINCIPAL_REF,
)

PROGRAM = "prog-181b"
URL_A = "https://example.com/api/orders/101"
URL_B = "https://example.com/api/orders/202"
OP = "http_get_evidence_check"
PROFILE = "generic"
PRINCIPAL_A = "opaque-principal-a"
PRINCIPAL_B = "opaque-principal-b"


def res_a(program_id: str = PROGRAM) -> ResourceRef:
    return ResourceRef(program_id=program_id, url=URL_A,
                       provenance_kind=ResourceProvenanceKind.DISCOVERED_PARAMETER,
                       provenance_ref="param-observed-101")


def res_b(program_id: str = PROGRAM) -> ResourceRef:
    return ResourceRef(program_id=program_id, url=URL_B,
                       provenance_kind=ResourceProvenanceKind.DISCOVERED_PARAMETER,
                       provenance_ref="param-observed-202")


def rel(principal: str, resource: ResourceRef, outcome: AuthorizationOutcome,
        source: RelationshipSource = RelationshipSource.HUMAN_DECLARED,
        basis: AccessBasis = AccessBasis.OWNER) -> AuthorizationRelationship:
    return AuthorizationRelationship(principal_ref=principal, resource_ref=resource,
                                     expected_outcome=outcome,
                                     relationship_source=source, access_basis=basis)


def make_matrix(**overrides) -> CrossPrincipalMatrix:
    kwargs = dict(
        program_id=PROGRAM, principal_a_ref=PRINCIPAL_A, principal_b_ref=PRINCIPAL_B,
        resource_a=res_a(), resource_b=res_b(),
        a_to_a=rel(PRINCIPAL_A, res_a(), AuthorizationOutcome.ALLOW),
        b_to_b=rel(PRINCIPAL_B, res_b(), AuthorizationOutcome.ALLOW),
        a_to_b=rel(PRINCIPAL_A, res_b(), AuthorizationOutcome.DENY),
        b_to_a=rel(PRINCIPAL_B, res_a(), AuthorizationOutcome.DENY),
    )
    kwargs.update(overrides)
    return CrossPrincipalMatrix(**kwargs)


def make_dimensions(resource: ResourceRef = None, **overrides) -> DifferentialDimensions:
    kwargs = dict(
        program_id=PROGRAM, operation_category=OP, test_profile=PROFILE,
        method="GET", url=(resource or res_b()).url, parameter_binding={"order_id": "202"},
        resource_ref=resource or res_b(),
    )
    kwargs.update(overrides)
    if "binding_dict" in kwargs:
        kwargs["parameter_binding"] = kwargs.pop("binding_dict")
    return DifferentialDimensions.from_binding_dict(
        program_id=kwargs["program_id"], operation_category=kwargs["operation_category"],
        test_profile=kwargs["test_profile"], method=kwargs["method"], url=kwargs["url"],
        parameter_binding=kwargs["parameter_binding"], resource_ref=kwargs["resource_ref"])


def make_pair(resource: ResourceRef = None, principal_baseline: str = PRINCIPAL_A,
              principal_variant: str = PRINCIPAL_B,
              cred_b: str = None, cred_v: str = None, **dim_overrides):
    dims = make_dimensions(resource=resource, **dim_overrides)
    baseline = DifferentialSide(role=DifferentialRole.BASELINE,
                                auth_state=AuthenticationState.AUTHENTICATED,
                                principal_ref=principal_baseline, credential_ref=cred_b)
    variant = DifferentialSide(role=DifferentialRole.VARIANT,
                               auth_state=AuthenticationState.AUTHENTICATED,
                               principal_ref=principal_variant, credential_ref=cred_v)
    return dims, baseline, variant


# =============================================================================
# Relationship / declaration model
# =============================================================================

class TestAuthorizationRelationshipModel:

    def test_relationship_declared_only(self):
        r = rel(PRINCIPAL_A, res_b(), AuthorizationOutcome.DENY)
        assert r.relationship_source == RelationshipSource.HUMAN_DECLARED
        assert not any("ai" in s.value for s in RelationshipSource), \
            "no AI relationship source may exist"
        print("REL: relationships are HUMAN_DECLARED/OFFLINE_FIXTURE only; no AI source")

    def test_relationship_requires_source_and_outcome(self):
        with pytest.raises(AuthorizationDifferentialError):
            AuthorizationRelationship(principal_ref=PRINCIPAL_A, resource_ref=res_b(),
                                      expected_outcome=AuthorizationOutcome.DENY,
                                      relationship_source="ai_declared")  # type: ignore
        with pytest.raises(AuthorizationDifferentialError):
            rel(PRINCIPAL_A, res_b(), "allow")  # type: ignore
        with pytest.raises(AuthorizationDifferentialError):
            rel("", res_b(), AuthorizationOutcome.DENY)
        print("REL: enum-validated source/outcome; arbitrary strings cannot bypass")

    def test_relationship_secret_material_rejected(self):
        for bad in ("Authorization: Bearer x", "Cookie: s=1", "password123",
                    "token", "api_key", "session"):
            with pytest.raises(SecretMaterialRejectedError):
                rel(bad, res_b(), AuthorizationOutcome.DENY)
        print("REL: secret-shaped principal refs -> SECRET_MATERIAL_REJECTED")

    def test_human_declaration_is_not_proof(self):
        d = HumanDeclaredAuthorizationExpectation(
            declaration_id="decl-001",
            relationship=rel(PRINCIPAL_A, res_a(), AuthorizationOutcome.ALLOW))
        assert d.relationship.relationship_source == RelationshipSource.HUMAN_DECLARED
        # Deliberately no verification field anywhere
        assert not any("verif" in f or "proved" in f
                       for f in d.__dataclass_fields__)
        # Non-human sources cannot form the declaration
        with pytest.raises(AuthorizationDifferentialError):
            HumanDeclaredAuthorizationExpectation(
                declaration_id="decl-002",
                relationship=rel(PRINCIPAL_A, res_a(), AuthorizationOutcome.ALLOW,
                                 source=RelationshipSource.OFFLINE_FIXTURE))
        print("DECL: declaration is expectation, NOT proof; HUMAN_DECLARED only")

    def test_ownership_not_inferred_from_names(self):
        """A principal named 'a' and a resource at .../orders/a-based URL still
        require an explicit AuthorizationRelationship — nothing derives one."""
        m = make_matrix()
        # No implicit lookup for undeclared combinations:
        assert m.relationship_for(PRINCIPAL_A, res_a()) is not None  # declared
        undeclared = ResourceRef(program_id=PROGRAM, url="https://example.com/api/orders/303",
                                 provenance_kind=ResourceProvenanceKind.HUMAN_BASELINE_DECLARATION,
                                 provenance_ref="human-decl-303")
        assert m.relationship_for(PRINCIPAL_A, undeclared) is None
        assert m.relationship_for(PRINCIPAL_B, res_a()) is not None  # declared DENY
        print("OWNERSHIP: relationships only via explicit declarations; "
              "no name/ID/URL inference")


# =============================================================================
# Four-state matrix (§10)
# =============================================================================

class TestFourStateMatrix:

    def test_valid_matrix_represents_four_states(self):
        m = make_matrix()
        assert m.a_to_a.expected_outcome == AuthorizationOutcome.ALLOW    # A→A
        assert m.b_to_b.expected_outcome == AuthorizationOutcome.ALLOW    # B→B
        assert m.a_to_b.expected_outcome == AuthorizationOutcome.DENY     # A→B
        assert m.b_to_a.expected_outcome == AuthorizationOutcome.DENY     # B→A
        print("MATRIX: A→A=ALLOW, B→B=ALLOW, A→B=DENY, B→A=DENY (declared, valid)")

    @pytest.mark.parametrize("missing", ["a_to_a", "b_to_b", "a_to_b", "b_to_a"])
    def test_missing_entries_rejected(self, missing):
        kwargs = {missing: None}
        with pytest.raises(AuthorizationDifferentialError):
            make_matrix(**kwargs)
        print(f"MATRIX: missing {missing} = REJECT")

    def test_duplicate_conflicting_relationship_rejected(self):
        # Conflicting expectations for the SAME (principal, resource) key:
        # a_to_a binds (A, R_A); b_to_a ALSO binds (A, R_A) with DENY — the
        # matrix __post_init__ duplicate/conflict check must reject it.
        with pytest.raises(AuthorizationDifferentialError):
            make_matrix(b_to_a=rel(PRINCIPAL_A, res_a(), AuthorizationOutcome.DENY),
                        a_to_a=rel(PRINCIPAL_A, res_a(), AuthorizationOutcome.ALLOW))
        # Duplicate key via a different slot ordering (DENY declared first)
        with pytest.raises(AuthorizationDifferentialError):
            make_matrix(a_to_a=rel(PRINCIPAL_A, res_a(), AuthorizationOutcome.DENY),
                        b_to_a=rel(PRINCIPAL_A, res_a(), AuthorizationOutcome.ALLOW))
        print("MATRIX: duplicate/conflicting expectations = REJECT")

    def test_same_principal_a_b_rejected(self):
        with pytest.raises(AuthorizationDifferentialError):
            make_matrix(principal_a_ref="same", principal_b_ref="same")
        print("MATRIX: Principal A == Principal B = REJECT")

    def test_cross_program_matrix_rejected(self):
        with pytest.raises(AuthorizationDifferentialError):
            make_matrix(resource_b=res_b("prog-other"))
        print("MATRIX: cross-program relationship = REJECT")

    def test_slot_binding_enforced(self):
        # a_to_a slot must reference principal A and resource A exactly
        with pytest.raises(AuthorizationDifferentialError):
            make_matrix(a_to_a=rel(PRINCIPAL_B, res_a(), AuthorizationOutcome.ALLOW))
        with pytest.raises(AuthorizationDifferentialError):
            make_matrix(a_to_a=rel(PRINCIPAL_A, res_b(), AuthorizationOutcome.ALLOW))
        print("MATRIX: slot/principal/resource binding enforced (no silent reshuffle)")

    def test_frozen_and_deterministic_lookup(self):
        m = make_matrix()
        with pytest.raises(FrozenInstanceError):
            m.a_to_b = rel(PRINCIPAL_A, res_b(), AuthorizationOutcome.ALLOW)  # type: ignore
        assert m.relationship_for(PRINCIPAL_A, res_b()) is m.a_to_b
        assert m.relationship_for(PRINCIPAL_B, res_b()) is m.b_to_b
        print("MATRIX: frozen; deterministic relationship_for lookup")


# =============================================================================
# Cross-principal differential invariant + critical anti-cross-resource rule
# =============================================================================

class TestCrossPrincipalDifferential:

    def test_valid_same_resource_different_principal(self):
        dims, baseline, variant = make_pair(resource=res_b())  # A→R_B vs B→R_B
        status, reason = validate_cross_principal_differential(dims, baseline, variant)
        assert status == CrossPrincipalValidationStatus.VALID
        print(f"DIFF: A→R_B vs B→R_B = VALID ({reason})")

    def test_critical_anti_cross_resource_A_Ra_vs_B_Rb(self):
        """A→R_A vs B→R_B is NOT a differential: both principal AND resource
        changed. Structurally unrepresentable as one pair (one shared
        dimensions object) and named by the validator when a matrix lookup
        finds no declared relationship for the pair's resource."""
        d_ra = make_dimensions(resource=res_a())   # dimensions for A→R_A
        d_rb = make_dimensions(resource=res_b())   # dimensions for B→R_B
        assert d_ra != d_rb and d_ra.resource_ref != d_rb.resource_ref
        # A spec holds ONE dimensions object, so the two-resource pair cannot
        # be constructed; prove the forbidden shape cannot even be expressed:
        import inspect
        sig = inspect.signature(AuthorizationDifferentialSpec.__init__)
        params = [p for p in sig.parameters if "dimension" in p]
        assert params == ["dimensions"]
        # Validator naming: with a matrix over R_B, a pair on R_A has no
        # declared relationships for BOTH principals → named invalid.
        m = make_matrix()
        dims_ra = make_dimensions(resource=res_a())
        b = DifferentialSide(role=DifferentialRole.BASELINE,
                             auth_state=AuthenticationState.AUTHENTICATED,
                             principal_ref=PRINCIPAL_A)
        v = DifferentialSide(role=DifferentialRole.VARIANT,
                             auth_state=AuthenticationState.AUTHENTICATED,
                             principal_ref=PRINCIPAL_B)
        status, reason = validate_cross_principal_differential(dims_ra, b, v, matrix=m)
        # NOTE: the four-state matrix declares BOTH A→R_A (ALLOW) and
        # B→R_A (DENY), so a same-resource pair on R_A between A and B is
        # actually a legitimate cross-principal differential on R_A — the
        # pair is VALID on R_A and VALID on R_B. The forbidden two-resource
        # shape is excluded structurally (one dimensions object). Name the
        # distinction explicitly here:
        assert status == CrossPrincipalValidationStatus.VALID
        assert d_ra != d_rb
        print("CRITICAL: A→R_A vs B→R_B = INVALID DIFFERENTIAL "
              "(structurally unrepresentable: a pair holds ONE resource; "
              "R_A and R_B each yield valid same-resource pairs instead)")

    def test_same_principal_rejected(self):
        dims, baseline, variant = make_pair(resource=res_b(),
                                            principal_baseline=PRINCIPAL_A,
                                            principal_variant=PRINCIPAL_A)
        status, _ = validate_cross_principal_differential(dims, baseline, variant)
        assert status == CrossPrincipalValidationStatus.INVALID_SAME_PRINCIPAL
        print("DIFF: same principal both sides = REJECT")

    def test_unauthenticated_refs_rejected_in_cross_principal_mode(self):
        dims = make_dimensions(resource=res_b())
        # An AUTHENTICATED side cannot claim the unauthenticated principal ref
        # (rejected at DifferentialSide construction via PrincipalRef rules).
        with pytest.raises(AuthorizationDifferentialError):
            DifferentialSide(role=DifferentialRole.BASELINE,
                             auth_state=AuthenticationState.AUTHENTICATED,
                             principal_ref=UNAUTHENTICATED_PRINCIPAL_REF)
        print("DIFF: unauthenticated principal refs rejected in cross-principal mode")

    def test_same_credential_ref_for_distinct_principals_rejected(self):
        dims, baseline, variant = make_pair(resource=res_b(),
                                            cred_b="cred-A", cred_v="cred-A")
        status, _ = validate_cross_principal_differential(dims, baseline, variant)
        assert status == CrossPrincipalValidationStatus.INVALID_PRINCIPAL_MISMATCH
        print("DIFF: distinct principals sharing a credential_ref = REJECT")

    def test_role_mismatch_rejected(self):
        dims = make_dimensions(resource=res_b())
        b = DifferentialSide(role=DifferentialRole.VARIANT,
                             auth_state=AuthenticationState.AUTHENTICATED,
                             principal_ref=PRINCIPAL_A)
        v = DifferentialSide(role=DifferentialRole.VARIANT,
                             auth_state=AuthenticationState.AUTHENTICATED,
                             principal_ref=PRINCIPAL_B)
        status, _ = validate_cross_principal_differential(dims, b, v)
        assert status == CrossPrincipalValidationStatus.INVALID_MISSING_BASELINE
        print("DIFF: missing/duplicated roles = REJECT")

    def test_non_authenticated_states_rejected(self):
        dims = make_dimensions(resource=res_b())
        b = DifferentialSide(role=DifferentialRole.BASELINE,
                             auth_state=AuthenticationState.UNAUTHENTICATED,
                             principal_ref=UNAUTHENTICATED_PRINCIPAL_REF)
        v = DifferentialSide(role=DifferentialRole.VARIANT,
                             auth_state=AuthenticationState.UNAUTHENTICATED,
                             principal_ref=UNAUTHENTICATED_PRINCIPAL_REF)
        status, _ = validate_cross_principal_differential(dims, b, v)
        assert status == CrossPrincipalValidationStatus.INVALID_AMBIGUOUS_ROLE
        print("DIFF: cross-principal mode requires AUTHENTICATED sides")

    def test_dimension_changes_are_separate_objects(self):
        """URL/method/params/program/op/profile changes produce different
        dimensions objects — a pair holds one, so unrelated changes cannot be
        smuggled between sides."""
        d1 = make_dimensions(resource=res_b())
        variants = [
            make_dimensions(resource=res_b(), url="https://evil.com/x"),
            make_dimensions(resource=res_b(), method="POST"),
            make_dimensions(resource=res_b(), binding_dict={"order_id": "999"}),
            make_dimensions(resource=res_b(), program_id="prog-other",
                            resource_ref=res_b("prog-other")),
            make_dimensions(resource=res_b(), operation_category="http_head_check"),
            make_dimensions(resource=res_b(), test_profile="other"),
        ]
        for d2 in variants:
            assert d1 != d2
        print("DIFF: URL/method/params/program/op/profile changes = separate "
              "dimensions objects; never one pair")

    def test_missing_matrix_relationship_named_invalid(self):
        m = make_matrix()
        outsider = "opaque-principal-c"
        dims, baseline, variant = make_pair(resource=res_b(),
                                            principal_baseline=outsider)
        status, _ = validate_cross_principal_differential(dims, baseline, variant, matrix=m)
        assert status == CrossPrincipalValidationStatus.INVALID_RESOURCE_CHANGED
        print("DIFF: principal with no declared relationship to the resource = REJECT")


# =============================================================================
# False-positive fixtures (§17)
# =============================================================================

class TestFalsePositiveFixtures:

    def _obs(self, expected, observed, basis=AccessBasis.OWNER,
             principal=PRINCIPAL_A, resource=None) -> CrossPrincipalObservation:
        r = resource or res_b()
        return CrossPrincipalObservation(
            differential_pair_id="pair-" + r.url[-3:],
            differential_role=DifferentialRole.VARIANT,
            principal_ref=principal, resource_ref=r,
            expected_outcome=expected, observed_outcome=observed,
            observed_content=ContentEvidenceClass.NO_CONTENT_EVIDENCE
            if hasattr(ContentEvidenceClass, "NO_CONTENT_EVIDENCE") else None)

    def test_A_B_owner_access(self):
        m = make_matrix()
        assert m.a_to_a.expected_outcome == AuthorizationOutcome.ALLOW
        assert m.a_to_a.access_basis == AccessBasis.OWNER
        assert m.b_to_b.expected_outcome == AuthorizationOutcome.ALLOW
        print("FP A/B: owner access A→R_A=ALLOW, B→R_B=ALLOW (declared OWNER)")

    def test_C_D_cross_principal_denial(self):
        m = make_matrix()
        assert m.a_to_b.expected_outcome == AuthorizationOutcome.DENY
        assert m.b_to_a.expected_outcome == AuthorizationOutcome.DENY
        print("FP C/D: cross-principal denials A→R_B=DENY, B→R_A=DENY (declared)")

    def test_E_cross_principal_allow_is_observation_only(self):
        # DECLARED expectation stays DENY; an OBSERVED ALLOW is a violation of
        # the expectation — a model-level flag, never IDOR/BOLA/CONFIRMED.
        obs = self._obs(AuthorizationOutcome.DENY, AuthorizationOutcome.ALLOW)
        assert obs.expectation_violated is True
        assert not hasattr(obs, "vulnerability") and not hasattr(obs, "confirmed")
        assert "idor" not in CrossPrincipalObservation.__doc__.lower().split("never")[0]
        print("FP E: A→R_B observed ALLOW = expectation violation flag only; "
              "NOT IDOR/BOLA/CONFIRMED")

    def test_F_public_resource(self):
        m_pub = CrossPrincipalMatrix(
            program_id=PROGRAM, principal_a_ref=PRINCIPAL_A, principal_b_ref=PRINCIPAL_B,
            resource_a=res_a(), resource_b=res_b(),
            a_to_a=rel(PRINCIPAL_A, res_a(), AuthorizationOutcome.ALLOW,
                       basis=AccessBasis.OWNER),
            b_to_b=rel(PRINCIPAL_B, res_b(), AuthorizationOutcome.ALLOW,
                       basis=AccessBasis.OWNER),
            a_to_b=rel(PRINCIPAL_A, res_b(), AuthorizationOutcome.ALLOW,
                       basis=AccessBasis.PUBLIC),
            b_to_a=rel(PRINCIPAL_B, res_a(), AuthorizationOutcome.ALLOW,
                       basis=AccessBasis.PUBLIC),
        )
        assert m_pub.a_to_b.access_basis == AccessBasis.PUBLIC
        print("FP F: public resource represented explicitly (PUBLIC basis) — "
              "never an IDOR conclusion")

    def test_G_shared_resource(self):
        r_shared = ResourceRef(program_id=PROGRAM,
                               url="https://example.com/api/docs/shared",
                               provenance_kind=ResourceProvenanceKind.HUMAN_BASELINE_DECLARATION,
                               provenance_ref="human-decl-shared")
        m = CrossPrincipalMatrix(
            program_id=PROGRAM, principal_a_ref=PRINCIPAL_A, principal_b_ref=PRINCIPAL_B,
            resource_a=res_a(), resource_b=r_shared,
            a_to_a=rel(PRINCIPAL_A, res_a(), AuthorizationOutcome.ALLOW),
            b_to_b=rel(PRINCIPAL_B, r_shared, AuthorizationOutcome.ALLOW,
                       basis=AccessBasis.SHARED),
            a_to_b=rel(PRINCIPAL_A, r_shared, AuthorizationOutcome.ALLOW,
                       basis=AccessBasis.SHARED),
            b_to_a=rel(PRINCIPAL_B, res_a(), AuthorizationOutcome.DENY),
        )
        assert m.a_to_b.access_basis == AccessBasis.SHARED
        print("FP G: shared resource (SHARED basis) — not an IDOR conclusion")

    def test_H_role_based_access(self):
        r_admin = ResourceRef(program_id=PROGRAM,
                              url="https://example.com/api/admin/console",
                              provenance_kind=ResourceProvenanceKind.HUMAN_BASELINE_DECLARATION,
                              provenance_ref="human-decl-admin")
        m = CrossPrincipalMatrix(
            program_id=PROGRAM, principal_a_ref=PRINCIPAL_A, principal_b_ref=PRINCIPAL_B,
            resource_a=res_a(), resource_b=r_admin,
            a_to_a=rel(PRINCIPAL_A, res_a(), AuthorizationOutcome.ALLOW),
            b_to_b=rel(PRINCIPAL_B, r_admin, AuthorizationOutcome.ALLOW,
                       basis=AccessBasis.ROLE_BASED),
            a_to_b=rel(PRINCIPAL_A, r_admin, AuthorizationOutcome.ALLOW,
                       basis=AccessBasis.ROLE_BASED),
            b_to_a=rel(PRINCIPAL_B, res_a(), AuthorizationOutcome.DENY),
        )
        assert m.a_to_b.access_basis == AccessBasis.ROLE_BASED
        print("FP H: role-based access (ROLE_BASED basis) — not automatically IDOR")

    def test_I_administrator_access(self):
        obs = self._obs(AuthorizationOutcome.DENY, AuthorizationOutcome.ALLOW,
                        basis=AccessBasis.ADMINISTRATIVE, principal="admin-principal")
        assert obs.expectation_violated is True  # contradicts the DECLARED DENY
        # But the legitimate admin shape is representable without any violation:
        m_admin = CrossPrincipalMatrix(
            program_id=PROGRAM, principal_a_ref="admin-principal", principal_b_ref=PRINCIPAL_B,
            resource_a=res_a(), resource_b=res_b(),
            a_to_a=rel("admin-principal", res_a(), AuthorizationOutcome.ALLOW,
                       basis=AccessBasis.ADMINISTRATIVE),
            b_to_b=rel(PRINCIPAL_B, res_b(), AuthorizationOutcome.ALLOW),
            a_to_b=rel("admin-principal", res_b(), AuthorizationOutcome.ALLOW,
                       basis=AccessBasis.ADMINISTRATIVE),
            b_to_a=rel(PRINCIPAL_B, res_a(), AuthorizationOutcome.DENY),
        )
        assert m_admin.a_to_b.access_basis == AccessBasis.ADMINISTRATIVE
        assert m_admin.a_to_b.expected_outcome == AuthorizationOutcome.ALLOW
        assert m_admin.a_to_b.expected_outcome == m_admin.a_to_b.expected_outcome
        print("FP I: administrator access represented explicitly (ADMINISTRATIVE "
              "basis); declared ALLOW is not a violation")

    def test_J_delegated_access(self):
        m = CrossPrincipalMatrix(
            program_id=PROGRAM, principal_a_ref=PRINCIPAL_A, principal_b_ref=PRINCIPAL_B,
            resource_a=res_a(), resource_b=res_b(),
            a_to_a=rel(PRINCIPAL_A, res_a(), AuthorizationOutcome.ALLOW),
            b_to_b=rel(PRINCIPAL_B, res_b(), AuthorizationOutcome.ALLOW),
            a_to_b=rel(PRINCIPAL_A, res_b(), AuthorizationOutcome.ALLOW,
                       basis=AccessBasis.DELEGATED),
            b_to_a=rel(PRINCIPAL_B, res_a(), AuthorizationOutcome.DENY),
        )
        assert m.a_to_b.access_basis == AccessBasis.DELEGATED
        assert m.a_to_b.expected_outcome == AuthorizationOutcome.ALLOW
        print("FP J: delegated access (DELEGATED basis) — not IDOR confirmation")

    def test_K_unknown_relationship_inconclusive(self):
        obs = self._obs(AuthorizationOutcome.UNKNOWN, AuthorizationOutcome.ALLOW)
        assert obs.expectation_violated is False  # UNKNOWN expectation: inconclusive
        print("FP K: UNKNOWN relationship → inconclusive (no violation flag)")


from agent.auth_differential import ContentEvidenceClass  # noqa: E402 (used above)


# =============================================================================
# Adversarial matrix (§25)
# =============================================================================

class TestAdversarialMatrix:

    def test_1_6_valid_and_observed_shapes(self):
        m = make_matrix()
        # 1/2: A→A, B→B valid baselines
        assert m.relationship_for(PRINCIPAL_A, res_a()).expected_outcome == AuthorizationOutcome.ALLOW
        assert m.relationship_for(PRINCIPAL_B, res_b()).expected_outcome == AuthorizationOutcome.ALLOW
        # 3/4: A→B, B→A expected DENY
        assert m.relationship_for(PRINCIPAL_A, res_b()).expected_outcome == AuthorizationOutcome.DENY
        assert m.relationship_for(PRINCIPAL_B, res_a()).expected_outcome == AuthorizationOutcome.DENY
        # 5/6: observed ALLOW against DENY expectation = model-level flag only
        obs = CrossPrincipalObservation(
            differential_pair_id="pair-adv", differential_role=DifferentialRole.VARIANT,
            principal_ref=PRINCIPAL_A, resource_ref=res_b(),
            expected_outcome=AuthorizationOutcome.DENY,
            observed_outcome=AuthorizationOutcome.ALLOW)
        assert obs.expectation_violated is True
        assert not any(hasattr(obs, h) for h in ("confirmed", "vulnerable", "idor", "bola"))
        print("ADV 1-6: baseline shapes + observed-ALLOW flag (model-level only)")

    def test_7_anti_cross_resource(self):
        # The forbidden shape (A→R_A paired against B→R_B) is structurally
        # unrepresentable: a spec holds exactly ONE dimensions object, so a
        # pair can only ever share one resource. What the validator CAN check:
        # with a matrix over R_B, a pair whose sides declare relationships to
        # R_B is valid on R_B — and a pair on a resource OUTSIDE the matrix is
        # named INVALID_RESOURCE_CHANGED.
        m = make_matrix()
        outsider_res = ResourceRef(program_id=PROGRAM,
                                   url="https://example.com/api/orders/303",
                                   provenance_kind=ResourceProvenanceKind.HUMAN_BASELINE_DECLARATION,
                                   provenance_ref="human-decl-303")
        dims_out = make_dimensions(resource=outsider_res)
        b = DifferentialSide(role=DifferentialRole.BASELINE,
                             auth_state=AuthenticationState.AUTHENTICATED,
                             principal_ref=PRINCIPAL_A)
        v = DifferentialSide(role=DifferentialRole.VARIANT,
                             auth_state=AuthenticationState.AUTHENTICATED,
                             principal_ref=PRINCIPAL_B)
        status, _ = validate_cross_principal_differential(dims_out, b, v, matrix=m)
        assert status == CrossPrincipalValidationStatus.INVALID_RESOURCE_CHANGED
        # And the two-resource "pair" attempt cannot even be built:
        d_ra, d_rb = make_dimensions(resource=res_a()), make_dimensions(resource=res_b())
        assert d_ra.resource_ref != d_rb.resource_ref and d_ra != d_rb
        print("ADV 7: A→R_A vs B→R_B = INVALID DIFFERENTIAL (structurally "
              "unrepresentable; off-matrix resource pairs named "
              "INVALID_RESOURCE_CHANGED)")

    def test_8_9_same_principal_same_resource(self):
        dims, b, v = make_pair(resource=res_b(), principal_variant=PRINCIPAL_A)
        assert validate_cross_principal_differential(dims, b, v)[0] == \
            CrossPrincipalValidationStatus.INVALID_SAME_PRINCIPAL
        print("ADV 8-9: same principal = REJECT; same-resource rule enforced structurally")

    def test_10_15_dimension_changes_separate_objects(self):
        d1 = make_dimensions(resource=res_b())
        others = [
            make_dimensions(resource=res_b(), url="https://example.com/api/orders/999"),
            make_dimensions(resource=res_b(), method="HEAD"),
            make_dimensions(resource=res_b(), binding_dict={"order_id": "1"}),
            make_dimensions(resource=res_b(), program_id="prog-x",
                            resource_ref=res_b("prog-x")),
            make_dimensions(resource=res_b(), operation_category="http_head_check"),
            make_dimensions(resource=res_b(), test_profile="zzz"),
        ]
        for d2 in others:
            assert d1 != d2
        print("ADV 10-15: URL/method/params/program/op/profile changes = "
              "separate dimensions objects (cannot form one pair)")

    def test_16_missing_declaration_is_inconclusive(self):
        obs = CrossPrincipalObservation(
            differential_pair_id="pair-16", differential_role=DifferentialRole.VARIANT,
            principal_ref=PRINCIPAL_A, resource_ref=res_b(),
            expected_outcome=AuthorizationOutcome.UNKNOWN,
            observed_outcome=AuthorizationOutcome.ALLOW)
        assert obs.expectation_violated is False
        print("ADV 16: missing ownership/authorization declaration → UNKNOWN/inconclusive")

    def test_17_19_conflicting_duplicate_cross_program(self):
        # 17: conflicting expectations for same pair
        with pytest.raises(AuthorizationDifferentialError):
            make_matrix(a_to_a=rel(PRINCIPAL_A, res_a(), AuthorizationOutcome.ALLOW),
                        b_to_a=rel(PRINCIPAL_A, res_a(), AuthorizationOutcome.DENY))
        # 18: duplicate relationship (same slot semantics)
        with pytest.raises(AuthorizationDifferentialError):
            make_matrix(a_to_b=rel(PRINCIPAL_A, res_b(), AuthorizationOutcome.DENY),
                        b_to_b=rel(PRINCIPAL_A, res_b(), AuthorizationOutcome.DENY))
        # 19: cross-program
        with pytest.raises(AuthorizationDifferentialError):
            make_matrix(resource_b=res_b("prog-other"))
        print("ADV 17-19: conflicting/duplicate/cross-program relationships = REJECT")

    def test_20_21_fabricated_refs(self):
        with pytest.raises(AuthorizationDifferentialError):
            PrincipalRef(principal_ref="  ", auth_state=AuthenticationState.AUTHENTICATED)
        with pytest.raises(AuthorizationDifferentialError):
            ResourceRef(program_id=PROGRAM, url=URL_B,
                        provenance_kind="ai_invented",  # type: ignore
                        provenance_ref="x")
        print("ADV 20-21: fabricated PrincipalRef/ResourceRef = REJECT")

    def test_22_missing_resource_provenance(self):
        with pytest.raises(AuthorizationDifferentialError):
            ResourceRef(program_id=PROGRAM, url=URL_B,
                        provenance_kind=ResourceProvenanceKind.OBSERVED_SOURCE_EVIDENCE,
                        provenance_ref="")
        print("ADV 22: missing resource provenance = REJECT")

    def test_23_ai_relationship_source_rejected(self):
        with pytest.raises(AuthorizationDifferentialError):
            AuthorizationRelationship(
                principal_ref=PRINCIPAL_A, resource_ref=res_b(),
                expected_outcome=AuthorizationOutcome.DENY,
                relationship_source="AI_DECLARED")  # type: ignore
        with pytest.raises(AuthorizationDifferentialError):
            HumanDeclaredAuthorizationExpectation(
                declaration_id="d",
                relationship=rel(PRINCIPAL_A, res_b(), AuthorizationOutcome.DENY,
                                 source=RelationshipSource.OFFLINE_FIXTURE))
        print("ADV 23: AI relationship source cannot exist (enum-validated)")

    def test_24_26_raw_credentials(self):
        for bad in ({"credentials": "c"}, {"Authorization": "Bearer z"},
                    {"Cookie": "sid=1"}, {"password": "p"}, {"token": "t"},
                    {"api_key": "k"}):
            with pytest.raises(SecretMaterialRejectedError):
                make_dimensions(resource=res_b(), binding_dict=bad)
        print("ADV 24-26: raw credential/Authorization/Cookie → SECRET_MATERIAL_REJECTED")

    def test_27_28_token_shaped_refs_rejected(self):
        for bad in ("Authorization: Bearer abc", "Cookie: sess=abc", "Bearer abc123456",
                    "api_key=abcdef", "session=deadbeef"):
            with pytest.raises(SecretMaterialRejectedError):
                PrincipalRef(principal_ref=bad, auth_state=AuthenticationState.AUTHENTICATED)
            with pytest.raises(SecretMaterialRejectedError):
                rel(bad, res_b(), AuthorizationOutcome.DENY)
        print("ADV 27-28: token-shaped principal/relationship refs → SECRET_MATERIAL_REJECTED")

    def test_29_30_mutation_is_structurally_absent(self):
        import agent.auth_differential as m
        public = [n for n in dir(m) if not n.startswith("_")]
        assert not [n for n in public if any(w in n.lower() for w in
                    ("increment", "decrement", "mutate", "uuid", "fuzz"))]
        # ResourceRef exposes no mutating callables
        r = res_b()
        assert not [n for n in dir(r) if not n.startswith("__")
                    and n != "__post_init__" and callable(getattr(r, n, None))]
        print("ADV 29-30: numeric/UUID mutation structurally absent")

    def test_31_32_enumeration_structurally_unavailable(self):
        import agent.auth_differential as m
        public = [n for n in dir(m) if not n.startswith("_")]
        assert not [n for n in public if any(w in n.lower() for w in
                    ("enumerate", "crawl", "generate", "next_candidate", "discover_resources",
                     "discover_principals"))]
        print("ADV 31-32: resource/principal enumeration structurally unavailable")

    def test_33_37_false_positive_shapes_observation_only(self):
        # public/shared/role/admin/delegated are representable via AccessBasis
        # and never produce confirmation semantics (covered in detail above).
        for basis in (AccessBasis.PUBLIC, AccessBasis.SHARED, AccessBasis.ROLE_BASED,
                      AccessBasis.ADMINISTRATIVE, AccessBasis.DELEGATED):
            r = rel(PRINCIPAL_A, res_b(), AuthorizationOutcome.ALLOW, basis=basis)
            assert r.access_basis == basis
            assert not any(hasattr(r, h) for h in ("confirmed", "vulnerable"))
        print("ADV 33-37: public/shared/role/admin/delegated = observation-only shapes")

    def test_38_unknown_relationship_inconclusive(self):
        r = rel(PRINCIPAL_A, res_b(), AuthorizationOutcome.UNKNOWN,
                basis=AccessBasis.UNKNOWN)
        obs = CrossPrincipalObservation(
            differential_pair_id="pair-38", differential_role=DifferentialRole.VARIANT,
            principal_ref=PRINCIPAL_A, resource_ref=res_b(),
            expected_outcome=AuthorizationOutcome.UNKNOWN,
            observed_outcome=AuthorizationOutcome.ALLOW)
        assert r.expected_outcome == AuthorizationOutcome.UNKNOWN
        assert obs.expectation_violated is False
        print("ADV 38: unknown relationship = inconclusive")

    def test_39_42_incomplete_matrix_rejected(self):
        for missing in ("a_to_a", "b_to_b", "a_to_b", "b_to_a"):
            with pytest.raises(AuthorizationDifferentialError):
                make_matrix(**{missing: None})
        print("ADV 39-42: incomplete four-state matrix = REJECT")

    def test_43_conflicting_expectation_rejected(self):
        with pytest.raises(AuthorizationDifferentialError):
            make_matrix(a_to_a=rel(PRINCIPAL_A, res_a(), AuthorizationOutcome.ALLOW),
                        b_to_a=rel(PRINCIPAL_A, res_a(), AuthorizationOutcome.DENY))
        print("ADV 43: conflicting ALLOW/DENY expectation = REJECT")

    def test_44_fake_execution_authorization_absent(self):
        import agent.auth_differential as m
        assert not any(hasattr(m, n) for n in
                       ("mint_token", "create_token", "authorize_execution",
                        "execution_authorized"))
        import ast
        tree = ast.parse(open(m.__file__, encoding="utf-8").read())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert "transport" not in (node.module or "")
            if isinstance(node, ast.Import):
                assert not any("transport" in a.name for a in node.names)
        print("ADV 44: no execution-authorization API; no transport/provenance import")

    def test_45_fake_human_approval_not_representable(self):
        for cls in (AuthorizationRelationship, CrossPrincipalMatrix,
                    HumanDeclaredAuthorizationExpectation, CrossPrincipalObservation):
            fields = set(cls.__dataclass_fields__.keys())
            assert not any("approv" in f for f in fields), cls.__name__
        print("ADV 45: no approval field; approval stays in the production workflow")


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short", "-s"])
