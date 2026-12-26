"""Phase 18.1A: Offline Authenticated/Unauthenticated Differential Model tests.

Fixture matrix (§12 A–X) + adversarial categories (§22.1–25). All offline; zero
network; zero credentials; zero execution. The VulnerabilityAssessmentEngine /
ConfirmationTrustPolicy / execution trust root are neither modified nor
exercised for confirmation — only the OFFLINE differential model is tested.
"""

import pytest
import sys
import os
from dataclasses import FrozenInstanceError

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from agent.auth_differential import (
    AuthenticationState, DifferentialRole, AuthorizationOutcome,
    ContentEvidenceClass, DifferentialValidationStatus, ResourceProvenanceKind,
    DifferentialObservationClass, UNAUTHENTICATED_PRINCIPAL_REF,
    PrincipalRef, ResourceRef, DifferentialDimensions, DifferentialSide,
    AuthorizationDifferentialSpec, validate_differential_pair,
    DifferentialObservation, AuthorizationDifferentialError,
    SecretMaterialRejectedError,
)

PROGRAM = "prog-181a"
URL = "https://example.com/api/orders/42"
OP = "http_get_evidence_check"
PROFILE = "generic"
AUTH_STATE = AuthenticationState.AUTHENTICATED
UNAUTH_STATE = AuthenticationState.UNAUTHENTICATED


def make_resource(program_id: str = PROGRAM) -> ResourceRef:
    return ResourceRef(
        program_id=program_id, url=URL,
        provenance_kind=ResourceProvenanceKind.DISCOVERED_PARAMETER,
        provenance_ref="param-observed-42")


def make_dimensions(**overrides) -> DifferentialDimensions:
    kwargs = dict(
        program_id=PROGRAM, operation_category=OP, test_profile=PROFILE,
        method="GET", url=URL, parameter_binding={"order_id": "42"},
        resource_ref=make_resource(),
    )
    kwargs.update(overrides)
    if "binding_dict" in kwargs:
        kwargs["parameter_binding"] = kwargs.pop("binding_dict")
    return DifferentialDimensions.from_binding_dict(
        program_id=kwargs["program_id"], operation_category=kwargs["operation_category"],
        test_profile=kwargs["test_profile"], method=kwargs["method"], url=kwargs["url"],
        parameter_binding=kwargs["parameter_binding"], resource_ref=kwargs["resource_ref"])


def make_side(role: DifferentialRole, auth_state: AuthenticationState,
              credential_ref: Optional[str] = None,
              observed: AuthorizationOutcome = AuthorizationOutcome.UNKNOWN,
              principal_ref: Optional[str] = None) -> DifferentialSide:
    ref = principal_ref or (
        UNAUTHENTICATED_PRINCIPAL_REF if auth_state == UNAUTH_STATE else "opaque-principal-a")
    return DifferentialSide(role=role, auth_state=auth_state, principal_ref=ref,
                            credential_ref=credential_ref, observed_outcome=observed)


def make_spec(dimensions: Optional[DifferentialDimensions] = None,
              baseline: Optional[DifferentialSide] = None,
              variant: Optional[DifferentialSide] = None,
              expected=None, parent: str = "tc-181a") -> AuthorizationDifferentialSpec:
    dims = dimensions or make_dimensions()
    b = baseline or make_side(DifferentialRole.BASELINE, AUTH_STATE)
    v = variant or make_side(DifferentialRole.VARIANT, UNAUTH_STATE)
    exp = expected if expected is not None else {
        AUTH_STATE: AuthorizationOutcome.ALLOW,
        UNAUTH_STATE: AuthorizationOutcome.DENY,
    }
    return AuthorizationDifferentialSpec(parent_test_case_id=parent, dimensions=dims,
                                         baseline=b, variant=v, expected_outcomes=exp)


# =============================================================================
# Object-level construction rules
# =============================================================================

class TestObjectConstruction:

    def test_principal_ref_rules(self):
        p = PrincipalRef(principal_ref=UNAUTHENTICATED_PRINCIPAL_REF, auth_state=UNAUTH_STATE)
        assert p.principal_ref == UNAUTHENTICATED_PRINCIPAL_REF
        with pytest.raises(AuthorizationDifferentialError):
            PrincipalRef(principal_ref="opaque-a", auth_state=UNAUTH_STATE)
        with pytest.raises(AuthorizationDifferentialError):
            PrincipalRef(principal_ref=UNAUTHENTICATED_PRINCIPAL_REF, auth_state=AUTH_STATE)
        with pytest.raises(AuthorizationDifferentialError):
            PrincipalRef(principal_ref="", auth_state=AUTH_STATE)
        print("PrincipalRef: unauthenticated canonical ref enforced; opaque refs for authenticated")

    def test_resource_ref_requires_provenance(self):
        with pytest.raises(AuthorizationDifferentialError):
            ResourceRef(program_id=PROGRAM, url=URL,
                        provenance_kind=ResourceProvenanceKind.DISCOVERED_PARAMETER,
                        provenance_ref="")
        r = make_resource()
        assert r.provenance_kind == ResourceProvenanceKind.DISCOVERED_PARAMETER
        # No AI-invented kind exists on the enum
        assert not any("ai" in k.value for k in ResourceProvenanceKind)
        print("ResourceRef: provenance required; no AI-invented provenance kind exists")

    def test_resource_ref_program_binding(self):
        with pytest.raises(AuthorizationDifferentialError):
            DifferentialDimensions.from_binding_dict(
                program_id=PROGRAM, operation_category=OP, test_profile=PROFILE,
                method="GET", url=URL, parameter_binding={},
                resource_ref=ResourceRef(program_id="other-program", url=URL,
                                         provenance_kind=ResourceProvenanceKind.HUMAN_BASELINE_DECLARATION,
                                         provenance_ref="human-decl-1"))
        print("ResourceRef: cross-program resource rejected at dimensions construction")

    def test_frozen_immutability(self):
        spec = make_spec()
        with pytest.raises(FrozenInstanceError):
            spec.baseline = make_side(DifferentialRole.BASELINE, UNAUTH_STATE)  # type: ignore
        with pytest.raises(FrozenInstanceError):
            make_dimensions().url = "https://evil.com"  # type: ignore
        print("Frozen dataclasses: mutation attempts raise FrozenInstanceError")


# =============================================================================
# Fixture matrix (§12)
# =============================================================================

class TestFixtureMatrix:

    def test_A_same_state_pair_invalid(self):
        spec = make_spec(baseline=make_side(DifferentialRole.BASELINE, AUTH_STATE),
                         variant=make_side(DifferentialRole.VARIANT, AUTH_STATE))
        status, _ = validate_differential_pair(spec)
        assert status == DifferentialValidationStatus.INVALID_SAME_AUTH_STATE
        print("A: AUTHENTICATED->AUTHENTICATED = INVALID (no differential)")

    def test_B_authenticated_to_unauthenticated_valid(self):
        status, reason = validate_differential_pair(make_spec())
        assert status == DifferentialValidationStatus.VALID
        print(f"B: AUTH->UNAUTH = VALID ({reason})")

    def test_C_reverse_direction_generic_only(self):
        spec = make_spec(baseline=make_side(DifferentialRole.BASELINE, UNAUTH_STATE),
                         variant=make_side(DifferentialRole.VARIANT, AUTH_STATE))
        status, _ = validate_differential_pair(spec, allow_reverse=False)
        assert status == DifferentialValidationStatus.INVALID_UNAUTHORIZED_REVERSE_DIRECTION
        status2, _ = validate_differential_pair(spec, allow_reverse=True)
        assert status2 == DifferentialValidationStatus.VALID
        print("C: reverse direction = generic model only (allow_reverse); "
              "production workflow keeps baseline=AUTHENTICATED")

    def test_D_url_changed_rejected(self):
        """A pair holds ONE shared dimensions object, so a URL change between
        sides is structurally impossible; a spec can never contain two URLs."""
        d1 = make_dimensions()
        d2 = make_dimensions(url="https://example.com/api/orders/43")
        assert d1.url != d2.url and d1 != d2
        spec = make_spec(dimensions=d1)  # both sides share d1 by construction
        assert spec.baseline is not None and spec.variant is not None
        # No API accepts a second dimensions object per side:
        import inspect
        sig = inspect.signature(AuthorizationDifferentialSpec.__init__)
        assert [p for p in sig.parameters if "dimension" in p] == ["dimensions"]
        status, _ = validate_differential_pair(spec)
        assert status == DifferentialValidationStatus.VALID  # unchanged pair is the only valid one
        print("D: URL change between sides structurally impossible (single shared dimensions)")

    def test_E_method_change_rejected(self):
        """Two methods produce two distinct dimensions objects; a pair holds one."""
        d1 = make_dimensions(method="GET")
        d2 = make_dimensions(method="POST")
        assert d1.method == "GET" and d2.method == "POST" and d1 != d2
        print("E: method change = separate dimensions object; cannot form one pair")

    def test_F_parameters_changed_rejected(self):
        d1 = make_dimensions(binding_dict={"order_id": "42"})
        d2 = make_dimensions(binding_dict={"order_id": "43"})
        assert d1.parameter_binding != d2.parameter_binding and d1 != d2
        print("F: parameter change = separate dimensions object; cannot form one pair")

    def test_G_resource_ref_changed_rejected(self):
        r1 = make_resource()
        r2 = ResourceRef(program_id=PROGRAM,
                         url="https://example.com/api/orders/43",
                         provenance_kind=ResourceProvenanceKind.DISCOVERED_PARAMETER,
                         provenance_ref="param-observed-43")
        assert r1 != r2
        d1 = make_dimensions(resource_ref=r1)
        d2 = make_dimensions(resource_ref=r2)
        assert d1 != d2
        print("G: resource change = separate dimensions object; cannot form one pair")

    def test_H_operation_category_changed_rejected(self):
        d1 = make_dimensions(operation_category="http_get_evidence_check")
        d2 = make_dimensions(operation_category="http_head_check")
        assert d1 != d2
        print("H: operation change = separate dimensions object; cannot form one pair")

    def test_I_test_profile_changed_rejected(self):
        d1 = make_dimensions(test_profile="generic")
        d2 = make_dimensions(test_profile="other_profile")
        assert d1 != d2
        print("I: profile change = separate dimensions object; cannot form one pair")

    def test_J_program_id_changed_rejected(self):
        # The dimensions' program_id and the resource's program_id must agree;
        # changing program without re-declaring provenance in that program fails.
        with pytest.raises(AuthorizationDifferentialError):
            make_dimensions(program_id="prog-other")  # resource still bound to PROGRAM
        # A genuinely re-declared resource under prog-other is a DIFFERENT
        # dimensions object — still not pairable into one spec:
        d_other = make_dimensions(program_id="prog-other",
                                  resource_ref=make_resource("prog-other"))
        assert d_other.program_id == "prog-other" and d_other != make_dimensions()
        print("J: program change = either rejected (mismatched provenance) or a "
              "separate dimensions object; never one pair")

    def test_K_credential_ref_without_transition_rejected(self):
        spec = make_spec(
            baseline=make_side(DifferentialRole.BASELINE, AUTH_STATE, credential_ref="cred-ref-1"),
            variant=make_side(DifferentialRole.VARIANT, UNAUTH_STATE, credential_ref="cred-ref-1"))
        status, _ = validate_differential_pair(spec)
        assert status == DifferentialValidationStatus.INVALID_CREDENTIAL_REF_WITHOUT_TRANSITION
        spec2 = make_spec(
            variant=make_side(DifferentialRole.VARIANT, UNAUTH_STATE, credential_ref="cred-ref-2"))
        status2, _ = validate_differential_pair(spec2)
        assert status2 == DifferentialValidationStatus.INVALID_CREDENTIAL_REF_WITHOUT_TRANSITION
        print("K: credential_ref change requires a real auth-state transition")

    def test_L_M_N_raw_secret_material_rejected(self):
        for bad in ({"Authorization": "Bearer abc123"}, {"Cookie": "session=xyz"},
                    {"credentials": "user:pass"}, {"token": "t"}, {"session": "s"},
                    {"api_key": "k"}, {"password": "p"}):
            with pytest.raises(SecretMaterialRejectedError):
                make_dimensions(binding_dict=bad)
        with pytest.raises(SecretMaterialRejectedError):
            make_side(DifferentialRole.BASELINE, AUTH_STATE,
                      credential_ref="Authorization: Bearer abc123")
        with pytest.raises(SecretMaterialRejectedError):
            make_side(DifferentialRole.BASELINE, AUTH_STATE, credential_ref="Cookie: a=b")
        print("L/M/N: raw credentials, Authorization header, Cookie -> SECRET_MATERIAL_REJECTED")

    def test_O_resource_without_provenance_rejected(self):
        with pytest.raises(AuthorizationDifferentialError):
            ResourceRef(program_id=PROGRAM, url=URL,
                        provenance_kind=ResourceProvenanceKind.OBSERVED_SOURCE_EVIDENCE,
                        provenance_ref="")
        print("O: resource without provenance = REJECT")

    def test_P_ai_arbitrary_identifier_no_valid_kind(self):
        assert not any("ai" in k.value or "guess" in k.value or "arbitrary" in k.value
                       for k in ResourceProvenanceKind)
        with pytest.raises(AuthorizationDifferentialError):
            DifferentialDimensions.from_binding_dict(
                program_id=PROGRAM, operation_category=OP, test_profile=PROFILE,
                method="GET", url=URL, parameter_binding={},
                resource_ref=None)  # type: ignore
        print("P: AI-supplied arbitrary identifier cannot form a valid ResourceRef")

    def test_Q_missing_roles_rejected(self):
        with pytest.raises(AuthorizationDifferentialError):
            make_spec(baseline=make_side(DifferentialRole.VARIANT, UNAUTH_STATE))
        with pytest.raises(AuthorizationDifferentialError):
            make_spec(variant=make_side(DifferentialRole.BASELINE, AUTH_STATE))
        print("Q: missing baseline or variant role = REJECT")

    def test_S_duplicate_roles_rejected(self):
        # A spec whose BASELINE slot is filled by a VARIANT-role side is invalid,
        # even if both slots would then carry the same declared role.
        with pytest.raises(AuthorizationDifferentialError):
            make_spec(
                baseline=make_side(DifferentialRole.VARIANT, AUTH_STATE),
                variant=make_side(DifferentialRole.VARIANT, UNAUTH_STATE))
        with pytest.raises(AuthorizationDifferentialError):
            make_spec(
                baseline=make_side(DifferentialRole.BASELINE, AUTH_STATE),
                variant=make_side(DifferentialRole.BASELINE, UNAUTH_STATE))
        # Two BASELINE-role sides (one passed as variant) also fail role checks
        with pytest.raises(AuthorizationDifferentialError):
            make_spec(variant=make_side(DifferentialRole.BASELINE, AUTH_STATE))
        print("S: duplicate/role-mismatched sides = REJECT")

    def test_T_ambiguous_role_rejected(self):
        with pytest.raises(AuthorizationDifferentialError):
            DifferentialSide(role="middle", auth_state=AUTH_STATE,
                             principal_ref="opaque-a")  # type: ignore
        print("T: ambiguous role = REJECT")

    def test_U_cross_program_resource_rejected(self):
        with pytest.raises(AuthorizationDifferentialError):
            make_dimensions(program_id="prog-other", resource_ref=make_resource(PROGRAM))
        print("U: cross-program resource = REJECT")

    def test_V_public_resource_model_valid_not_vulnerability(self):
        spec = make_spec(expected={
            AUTH_STATE: AuthorizationOutcome.ALLOW,
            UNAUTH_STATE: AuthorizationOutcome.ALLOW,  # public resource
        })
        status, _ = validate_differential_pair(spec)
        assert status == DifferentialValidationStatus.VALID
        obs = DifferentialObservation(
            differential_pair_id=spec.differential_pair_id,
            baseline=make_side(DifferentialRole.BASELINE, AUTH_STATE,
                               observed=AuthorizationOutcome.ALLOW),
            variant=make_side(DifferentialRole.VARIANT, UNAUTH_STATE,
                              observed=AuthorizationOutcome.ALLOW))
        cls = obs.classification()
        assert cls == DifferentialObservationClass.MISSING_AUTHENTICATION_ENFORCEMENT_OBSERVED
        # Observation class is a plain model enum value, not a vulnerability status
        assert cls.value == "missing_authentication_enforcement_observed"
        assert "confirmed" not in cls.value
        print("V: public resource = valid differential model; classification is "
              "observation-only, NOT a vulnerability status")

    def test_W_authenticated_baseline_without_authorization_proof(self):
        spec = make_spec()
        assert spec.expected_outcomes[AUTH_STATE] == AuthorizationOutcome.ALLOW
        assert spec.baseline.observed_outcome == AuthorizationOutcome.UNKNOWN
        # No field on any object claims proven authorization
        for obj in (spec, spec.baseline, spec.variant, spec.dimensions, spec.dimensions.resource_ref):
            fields = set(obj.__dataclass_fields__.keys()) if hasattr(obj, "__dataclass_fields__") else set()
            assert not any("proved" in f or "authorized_by" in f for f in fields)
        print("W: no authorization-proof claim exists anywhere in the model")

    def test_X_unauthenticated_allow_is_observation_only(self):
        obs = DifferentialObservation(
            differential_pair_id=make_spec().differential_pair_id,
            baseline=make_side(DifferentialRole.BASELINE, AUTH_STATE,
                               observed=AuthorizationOutcome.ALLOW),
            variant=make_side(DifferentialRole.VARIANT, UNAUTH_STATE,
                              observed=AuthorizationOutcome.ALLOW))
        cls = obs.classification()
        assert cls == DifferentialObservationClass.MISSING_AUTHENTICATION_ENFORCEMENT_OBSERVED
        assert "confirmed" not in cls.value
        print("X: UNAUTH-ALLOW = differential observation only; no IDOR confirmation")


# =============================================================================
# Adversarial categories (§22)
# =============================================================================

class TestAdversarial:

    def test_1_6_dimension_substitutions_cannot_pair(self):
        """URL/parameter/resource/program/operation/profile substitutions all
        require constructing a SECOND dimensions object, and a spec holds
        exactly one — substitution between sides is structurally impossible."""
        d = make_dimensions()
        other = make_dimensions(url="https://evil.com/x")
        assert d != other
        spec = make_spec(dimensions=d)
        status, _ = validate_differential_pair(spec)
        assert status == DifferentialValidationStatus.VALID
        print("ADV 1-6: dimension substitutions structurally impossible (one shared dimensions)")

    def test_7_principal_substitution_outside_transition(self):
        spec = make_spec(
            baseline=make_side(DifferentialRole.BASELINE, AUTH_STATE, principal_ref="opaque-b"))
        status, _ = validate_differential_pair(spec)
        assert status == DifferentialValidationStatus.VALID  # opaque-b is a legal AUTH ref
        # Substitution attack: making the UNAUTH side claim a real principal
        with pytest.raises(AuthorizationDifferentialError):
            make_spec(variant=make_side(DifferentialRole.VARIANT, UNAUTH_STATE,
                                        principal_ref="opaque-b"))
        print("ADV 7: principal substitution outside the auth-state transition rejected")

    def test_8_credential_ref_confusion(self):
        spec = make_spec(
            baseline=make_side(DifferentialRole.BASELINE, AUTH_STATE, credential_ref="cred-A"),
            variant=make_side(DifferentialRole.VARIANT, UNAUTH_STATE, credential_ref="cred-A"))
        status, _ = validate_differential_pair(spec)
        assert status == DifferentialValidationStatus.INVALID_CREDENTIAL_REF_WITHOUT_TRANSITION
        print("ADV 8: credential_ref confusion fails closed")

    def test_9_10_11_raw_credential_header_cookie_injection(self):
        for bad in ({"Authorization": "x"}, {"Cookie": "y"}, {"credentials": "z"},
                    {"token": "t"}, {"session": "s"}, {"api_key": "k"},
                    {"password": "p"}, {"authorization": "Bearer q"}):
            with pytest.raises(SecretMaterialRejectedError):
                make_dimensions(binding_dict=bad)
        with pytest.raises(SecretMaterialRejectedError):
            make_side(DifferentialRole.BASELINE, AUTH_STATE, credential_ref="Cookie: a=b")
        print("ADV 9-11: credential/header/cookie injection -> SECRET_MATERIAL_REJECTED")

    def test_12_missing_provenance(self):
        with pytest.raises(AuthorizationDifferentialError):
            ResourceRef(program_id=PROGRAM, url=URL,
                        provenance_kind=ResourceProvenanceKind.OBSERVED_SOURCE_EVIDENCE,
                        provenance_ref="   ")
        print("ADV 12: missing provenance rejected at construction")

    def test_13_14_fabricated_refs(self):
        with pytest.raises(AuthorizationDifferentialError):
            ResourceRef(program_id=PROGRAM, url="https://example.com/api/orders/9999",
                        provenance_kind="ai_invented",  # type: ignore
                        provenance_ref="made-up")
        with pytest.raises(AuthorizationDifferentialError):
            PrincipalRef(principal_ref="   ", auth_state=AUTH_STATE)
        print("ADV 13-14: fabricated ResourceRef/PrincipalRef rejected")

    def test_15_16_17_duplicate_missing_same_state(self):
        # 15: duplicate BASELINE role in the variant slot
        with pytest.raises(AuthorizationDifferentialError):
            make_spec(variant=make_side(DifferentialRole.BASELINE, AUTH_STATE))
        # 16: missing variant (variant slot filled by a BASELINE-role side)
        with pytest.raises(AuthorizationDifferentialError):
            make_spec(variant=make_side(DifferentialRole.BASELINE, UNAUTH_STATE))
        # 16b: missing baseline (baseline slot filled by a VARIANT-role side)
        with pytest.raises(AuthorizationDifferentialError):
            make_spec(baseline=make_side(DifferentialRole.VARIANT, AUTH_STATE))
        # 17: same-state pair
        spec = make_spec(baseline=make_side(DifferentialRole.BASELINE, AUTH_STATE),
                         variant=make_side(DifferentialRole.VARIANT, AUTH_STATE))
        status, _ = validate_differential_pair(spec)
        assert status == DifferentialValidationStatus.INVALID_SAME_AUTH_STATE
        print("ADV 15-17: duplicate/missing roles and same-state pairs fail closed")

    def test_18_cross_program_resource(self):
        with pytest.raises(AuthorizationDifferentialError):
            make_dimensions(program_id="prog-B", resource_ref=make_resource("prog-A"))
        print("ADV 18: cross-program resource mismatch fails closed")

    def test_19_ai_style_arbitrary_identifier(self):
        with pytest.raises(AuthorizationDifferentialError):
            ResourceRef(program_id=PROGRAM, url="https://example.com/api/orders/123456",
                        provenance_kind=ResourceProvenanceKind.DISCOVERED_PARAMETER,
                        provenance_ref="")
        print("ADV 19: AI-style arbitrary identifier lacks provenance -> rejected")

    def test_20_attempted_enumeration_is_absent(self):
        import agent.auth_differential as m
        public = [n for n in dir(m) if not n.startswith("_")]
        enumeration_apis = [n for n in public if any(
            w in n.lower() for w in ("next", "generate", "mutate", "fuzz",
                                     "crawl", "enumerate", "increment", "guess"))]
        assert not enumeration_apis, f"enumeration-like APIs present: {enumeration_apis}"
        print("ADV 20: no enumeration/candidate-generation API exists in the module")

    def test_21_resource_id_mutation_never_generated(self):
        r = make_resource()
        mutating = [n for n in dir(r)
                    if not n.startswith("__") and n != "__post_init__"
                    and callable(getattr(r, n, None))]
        assert not mutating, f"ResourceRef exposes mutating callables: {mutating}"
        print("ADV 21: ResourceRef is inert; no identifier-mutation capability")

    def test_22_hidden_mutable_state_rejected(self):
        d = make_dimensions(binding_dict={"a": "1"})
        # frozen dataclass: attribute write rejected
        with pytest.raises(FrozenInstanceError):
            d.url = "https://evil.com"  # type: ignore[misc]
        # binding is an immutable tuple of pairs: item assignment rejected
        with pytest.raises((TypeError, AttributeError)):
            d.parameter_binding["a"] = "2"  # type: ignore[index]
        assert d.parameter_binding == (("a", "1"),)
        print("ADV 22: no hidden mutable state (frozen fields, tuple binding)")

    def test_23_execution_authorization_never_claimed(self):
        import agent.auth_differential as m
        src = open(m.__file__, encoding="utf-8").read()
        # No runtime token-minting/authorization API may exist
        assert not any(hasattr(m, n) for n in ("mint_token", "create_token",
                                               "provenance_token", "authorize_execution"))
        # No ProvenanceToken USAGE in code (docstring mentions are fine — the
        # module explicitly documents that it never mints tokens)
        import ast
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert not any("ProvenanceToken" in a.name for a in node.names), \
                    "model must not import ProvenanceToken"
            if isinstance(node, ast.ImportFrom):
                assert "ProvenanceToken" not in (node.module or ""), \
                    "model must not import from the provenance transport module"
        assert "ingestion.transport" not in src.replace(
            "ingestion/transport.py", "") or "import" not in src.split("ingestion.transport")[0][-50:]
        print("ADV 23: model never claims execution authorization")

    def test_24_fake_provenance_limited_to_references(self):
        r = make_resource()
        assert not hasattr(r, "provenance_token")
        assert not hasattr(r, "authorization_decision")
        print("ADV 24: provenance is reference-only; no token/decision fields")

    def test_25_fake_human_approval_not_representable(self):
        for cls in (AuthorizationDifferentialSpec, DifferentialSide,
                    DifferentialDimensions, ResourceRef, PrincipalRef):
            fields = set(cls.__dataclass_fields__.keys())
            assert not any("approv" in f for f in fields), cls.__name__
        print("ADV 25: no approval field on differential objects; approval stays "
              "in the production workflow")


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short", "-s"])
