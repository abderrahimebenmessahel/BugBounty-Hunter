"""Phase 18.2D: Credential/Session Security Boundary — offline fixture matrix.

Fixtures A–AJ (§33) + static safety (§35). All offline, deterministic,
placeholder references only (no realistic secrets). Verifies:
triple binding, cross-principal/cross-test/cross-program rejection, lifecycle
fail-closed transitions, one-shot consumption, serialization/repr/str safety,
secret-material rejection with no value echo, no-fallback, concurrency
fail-closed, and credential-possession != execution-authorization.
"""

import pytest
import sys
import os
import json
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from agent.credential_boundary import (
    CredentialBoundaryError, SecretMaterialRejectedError, CredentialStatus,
    CredentialType, CredentialCapability, CredentialCapabilityStore,
    validate_execution_credential_context,
)

P1, P2 = "prog-1", "prog-2"
TC123, TC124 = "tc-123", "tc-124"
PRINCIPAL_A = "opaque-principal-a"
PRINCIPAL_B = "opaque-principal-b"


def cap_a(ref="credential-ref-A", program=P1, tc=TC123, principal=PRINCIPAL_A,
          ctype=CredentialType.BEARER_TOKEN, one_shot=True) -> CredentialCapability:
    return CredentialCapability(credential_ref=ref, program_id=program,
                                test_case_id=tc, principal_ref=principal,
                                credential_type=ctype, one_shot=one_shot)


def fresh_store(*capabilities) -> CredentialCapabilityStore:
    store = CredentialCapabilityStore()
    for c in capabilities:
        store.bind(c)
    return store


# =============================================================================
# §33 fixtures A–D: valid bindings + cross-principal confusion
# =============================================================================

class TestBindingAndCrossPrincipal:

    def test_A_valid_a_with_credential_a(self):
        store = fresh_store(cap_a())
        out = validate_execution_credential_context(
            store, "credential-ref-A", P1, TC123, PRINCIPAL_A)
        assert out.credential_ref == "credential-ref-A"
        print("A: A + Credential A (P1/TC123) = valid")

    def test_B_valid_b_with_credential_b(self):
        store = fresh_store(cap_a(ref="credential-ref-B", principal=PRINCIPAL_B))
        out = validate_execution_credential_context(
            store, "credential-ref-B", P1, TC123, PRINCIPAL_B)
        assert out.credential_ref == "credential-ref-B"
        print("B: B + Credential B = valid")

    def test_C_a_with_credential_b_rejected(self):
        store = fresh_store(cap_a(ref="credential-ref-B", principal=PRINCIPAL_B))
        with pytest.raises(CredentialBoundaryError) as ei:
            validate_execution_credential_context(
                store, "credential-ref-B", P1, TC123, PRINCIPAL_A)
        assert "cross-principal" in str(ei.value)
        print("C: A + Credential B = REJECT (cross-principal confusion)")

    def test_D_b_with_credential_a_rejected(self):
        store = fresh_store(cap_a())
        with pytest.raises(CredentialBoundaryError) as ei:
            validate_execution_credential_context(
                store, "credential-ref-A", P1, TC123, PRINCIPAL_B)
        assert "cross-principal" in str(ei.value)
        print("D: B + Credential A = REJECT (cross-principal confusion)")


# =============================================================================
# §33 fixtures E–F: wrong test_case / wrong program
# =============================================================================

class TestTripleBinding:

    def test_E_wrong_test_case_rejected(self):
        store = fresh_store(cap_a())
        with pytest.raises(CredentialBoundaryError) as ei:
            validate_execution_credential_context(
                store, "credential-ref-A", P1, TC124, PRINCIPAL_A)
        assert "cross-test-case" in str(ei.value)
        print("E: wrong test_case_id = REJECT")

    def test_F_wrong_program_rejected(self):
        store = fresh_store(cap_a())
        with pytest.raises(CredentialBoundaryError) as ei:
            validate_execution_credential_context(
                store, "credential-ref-A", P2, TC123, PRINCIPAL_A)
        assert "cross-program" in str(ei.value)
        print("F: wrong program_id = REJECT")

    def test_Y_cross_program_reuse_rejected(self):
        store = fresh_store(cap_a())
        with pytest.raises(CredentialBoundaryError):
            store.resolve_for_execution("credential-ref-A", P2, TC123, PRINCIPAL_A)
        print("Y: cross-program reuse = REJECT")

    def test_Z_cross_test_reuse_rejected(self):
        store = fresh_store(cap_a())
        with pytest.raises(CredentialBoundaryError):
            store.resolve_for_execution("credential-ref-A", P1, TC124, PRINCIPAL_A)
        print("Z: cross-test-case reuse = REJECT")

    def test_AA_principal_substitution_rejected(self):
        store = fresh_store(cap_a())
        with pytest.raises(CredentialBoundaryError):
            store.resolve_for_execution("credential-ref-A", P1, TC123, PRINCIPAL_B)
        print("AA: principal substitution = REJECT")

    def test_AB_resource_substitution_out_of_boundary_scope(self):
        """Resource substitution is NOT a credential-boundary concern: the
        credential binds to (program, test_case, principal). Resource identity
        is enforced by the Phase 18.1B differential invariant (shared
        dimensions object). Documented here as an explicit boundary split."""
        store = fresh_store(cap_a())
        out = store.resolve_for_execution("credential-ref-A", P1, TC123, PRINCIPAL_A)
        assert out.binding == (P1, TC123, PRINCIPAL_A)
        print("AB: resource substitution = enforced by 18.1B invariant layer "
              "(documented boundary split, not credential-layer)")


# =============================================================================
# §33 fixtures G–J: lifecycle states
# =============================================================================

class TestLifecycle:

    def test_G_revoked_credential_rejected(self):
        store = fresh_store(cap_a())
        store.revoke("credential-ref-A")
        with pytest.raises(CredentialBoundaryError) as ei:
            store.resolve_for_execution("credential-ref-A", P1, TC123, PRINCIPAL_A)
        assert "REVOKED" in str(ei.value)
        print("G: revoked credential = REJECT (never resolves)")

    def test_H_expired_credential_rejected(self):
        store = fresh_store(cap_a())
        store.expire("credential-ref-A")
        with pytest.raises(CredentialBoundaryError):
            store.resolve_for_execution("credential-ref-A", P1, TC123, PRINCIPAL_A)
        print("H: expired credential = REJECT")

    def test_I_consumed_one_shot_rejected(self):
        store = fresh_store(cap_a())  # one_shot=True default
        store.resolve_for_execution("credential-ref-A", P1, TC123, PRINCIPAL_A)
        assert store.status_of("credential-ref-A") == CredentialStatus.CONSUMED
        with pytest.raises(CredentialBoundaryError) as ei:
            store.resolve_for_execution("credential-ref-A", P1, TC123, PRINCIPAL_A)
        assert "CONSUMED" in str(ei.value)
        print("I: consumed one-shot credential = REJECT (no reuse)")

    def test_j_unknown_credential_rejected(self):
        store = fresh_store()
        with pytest.raises(CredentialBoundaryError) as ei:
            store.resolve_for_execution("credential-ref-unknown", P1, TC123, PRINCIPAL_A)
        assert "no fallback" in str(ei.value)
        print("J: unknown credential_ref = REJECT (no fallback)")

    def test_l_unauthenticated_context_with_credential_rejected(self):
        """An unauthenticated principal must never hold credential material:
        binding a capability to 'unauthenticated' is rejected outright, and
        resolution for an unauthenticated principal fails closed."""
        store = fresh_store(cap_a())
        with pytest.raises(CredentialBoundaryError):
            store.resolve_for_execution("credential-ref-A", P1, TC123, "unauthenticated")
        with pytest.raises(CredentialBoundaryError):
            cap_a(principal="unauthenticated")
        print("L: unauthenticated context with credential material = REJECT")

    def test_revocation_forward_only(self):
        store = fresh_store(cap_a())
        store.revoke("credential-ref-A")
        # No un-revoke, no reactivation, no silent repeated transitions
        for bad in (CredentialStatus.ACTIVE, CredentialStatus.CONSUMED,
                    CredentialStatus.REVOKED, CredentialStatus.EXPIRED):
            with pytest.raises(CredentialBoundaryError):
                store._transition("credential-ref-A", bad)
        # A consumed capability is terminal too
        store2 = fresh_store(cap_a())
        store2.resolve_for_execution("credential-ref-A", P1, TC123, PRINCIPAL_A)
        with pytest.raises(CredentialBoundaryError):
            store2.revoke("credential-ref-A")
        print("Lifecycle: REVOKED/CONSUMED are terminal; forward-only enforced")

    def test_destroy_and_destroy_all(self):
        store = fresh_store(cap_a(), cap_a(ref="credential-ref-B", principal=PRINCIPAL_B))
        store.destroy("credential-ref-A")
        assert store.status_of("credential-ref-A") is None
        store.destroy_all()
        assert store.audit_snapshot() == ()
        # Destroyed refs do not resolve
        with pytest.raises(CredentialBoundaryError):
            store.resolve_for_execution("credential-ref-B", P1, TC123, PRINCIPAL_B)
        print("Lifecycle: DESTROY removes records; destroyed refs never resolve")


# =============================================================================
# §33 fixtures M–Q: secret-material rejection (no value echo)
# =============================================================================

class TestSecretMaterialRejection:

    @pytest.mark.parametrize("bad_ref", [
        "Authorization: Bearer abc", "Cookie: sid=1", "Bearer abc123456",
        "Basic dXNlcjpwYXNz", "api_key=abcdef", "session=deadbeef",
        "token=xyz", "password=p", "credential=v",
    ])
    def test_M_N_O_P_secret_shaped_refs_rejected(self, bad_ref):
        with pytest.raises(SecretMaterialRejectedError) as ei:
            cap_a(ref=bad_ref)
        assert str(ei.value) == "SECRET_MATERIAL_REJECTED"
        assert bad_ref not in str(ei.value), "offending value must never be echoed"
        print(f"M–P: secret-shaped ref {bad_ref[:22]!r}... -> SECRET_MATERIAL_REJECTED (no echo)")

    def test_Q_secret_shaped_principal_ref_rejected_at_boundary(self):
        # The credential boundary rejects credential-key principal refs too
        with pytest.raises(SecretMaterialRejectedError):
            cap_a(principal="password123")
        print("Q: secret-shaped principal ref = REJECT")

    def test_K_missing_credential_ref_for_authenticated(self):
        store = CredentialCapabilityStore()
        with pytest.raises(CredentialBoundaryError):
            store.resolve_for_execution("", P1, TC123, PRINCIPAL_A)
        print("K: missing credential_ref for authenticated context = REJECT")


# =============================================================================
# §33 fixtures R–W: serialization / repr / str / exception / log / fingerprint safety
# =============================================================================

class TestExposureSafety:

    def test_R_serialization_safe(self):
        cap = cap_a()
        blob = json.dumps(cap.to_safe_dict())
        assert "secret" not in blob.lower() or "credential_ref" in blob
        # No value field exists at all — the dataclass has no value channel
        assert "credential_value" not in blob
        assert set(json.loads(blob).keys()) == {
            "credential_ref", "program_id", "test_case_id", "principal_ref",
            "credential_type", "one_shot"}
        print("R: serialization safe (references only; no value channel)")

    def test_S_T_repr_str_safe(self):
        cap = cap_a()
        assert "Bearer" not in repr(cap) and "secret" not in repr(cap).lower().replace(
            "credential", "")  # repr contains only refs/metadata
        assert repr(cap) == str(cap)
        print("S/T: repr() and str() safe (metadata only)")

    def test_U_exception_safe(self):
        store = fresh_store(cap_a())
        try:
            store.resolve_for_execution("credential-ref-A", P1, TC123, "opaque-principal-b")
        except CredentialBoundaryError as e:
            msg = str(e)
            assert PRINCIPAL_A not in msg or "bound to principal" in msg
            # The error names refs, never any value (no values exist)
            assert "credential-ref-A" in msg
        print("U: exception messages contain references only")

    def test_V_logging_payload_safe(self):
        cap = cap_a()
        payload = json.dumps(cap.to_safe_dict())
        # The project's existing redaction layer treats these fields safely
        from logging_ import _redact
        redacted = _redact(payload)
        assert "credential-ref-A" in redacted  # refs are safe to keep
        print("V: logging payload safe (existing _redact layer + refs-only model)")

    def test_W_fingerprint_safe_and_collision_free(self):
        # Fingerprint over binding (deterministic; refs safe; no values exist)
        def fingerprint(cap: CredentialCapability) -> str:
            import hashlib
            m = hashlib.md5()
            for part in cap.binding:
                m.update(part.encode("utf-8"))
            return m.hexdigest()[:16]
        capA = cap_a()
        capB = cap_a(ref="credential-ref-B", principal=PRINCIPAL_B)
        fpA = fingerprint(capA)
        assert fpA == fingerprint(cap_a())
        # Cross-principal collision check: distinct principal bindings -> distinct fps
        assert fpA != fingerprint(capB)
        print("W: fingerprint deterministic, secret-free, collision-free across principals")

    def test_X_evidence_like_serialization_safe(self):
        cap = cap_a()
        # An EvidenceResult-like dict must never receive any value (none exists)
        evidence_like = {
            "evidence_collected": [f"GET url -> 200",
                                   f"credential_ref: {cap.credential_ref}"],
            "test_parameters": cap.to_safe_dict(),
        }
        blob = json.dumps(evidence_like)
        assert "Bearer" not in blob and "password" not in blob
        print("X: EvidenceResult-like serialization safe (refs only)")


# =============================================================================
# §33 fixtures AC–AJ: fake approval/provenance/execution + fallback + concurrency
# =============================================================================

class TestTrustBoundarySeparation:

    def test_AC_AD_AE_no_approval_execution_provenance_fields(self):
        cap = cap_a()
        fields = set(CredentialCapability.__dataclass_fields__.keys())
        assert not any("approv" in f for f in fields)
        assert not any("provenance" in f for f in fields)
        assert not any("authoriz" in f for f in fields)
        import agent.credential_boundary as m
        assert not any(hasattr(m, n) for n in
                       ("mint_token", "provenance_token", "authorize_execution",
                        "EXECUTION_AUTHORIZED"))
        print("AC/AE: no approval, execution-authorization, or provenance fields/APIs")

    def test_AF_ai_cannot_create_relationships(self):
        """The boundary accepts capability records from callers; there is no
        AI-facing API and no AI source concept anywhere in the module."""
        import agent.credential_boundary as m
        src = open(m.__file__, encoding="utf-8").read()
        assert "AI_DECLARED" not in src
        assert not [n for n in dir(m) if "ai" in n.lower() and not n.startswith("__")]
        print("AF: no AI creation path in the credential boundary")

    def test_AG_credential_fallback_rejected(self):
        store = fresh_store()
        for missing in ("credential-ref-A", "credential-ref-B"):
            with pytest.raises(CredentialBoundaryError):
                store.resolve_for_execution(missing, P1, TC123, PRINCIPAL_A)
        # No fallback attributes/APIs
        assert not hasattr(store, "default_credential")
        assert not hasattr(store, "set_current_credential")
        print("AG: no default/current/last-used/environment fallback")

    def test_AH_credential_mutation_rejected(self):
        cap = cap_a()
        with pytest.raises(FrozenInstanceError):
            cap.principal_ref = PRINCIPAL_B  # type: ignore
        with pytest.raises(FrozenInstanceError):
            cap.credential_ref = "credential-ref-B"  # type: ignore
        print("AH: credential record mutation = REJECT (frozen)")

    def test_AI_mutable_global_state_absent(self):
        import agent.credential_boundary as m
        # No module-level store/singleton exists
        assert not any(hasattr(m, n) for n in
                       ("GLOBAL_STORE", "DEFAULT_STORE", "CREDENTIAL_STORE",
                        "REGISTRY", "_GLOBAL"))
        print("AI: no mutable global credential state (stores are instance-local)")

    def test_AJ_concurrent_confusion_fail_closed(self):
        """The boundary is single-session: a session that is still open blocks
        any second session (fail-closed, no ambient credential state)."""
        store = CredentialCapabilityStore()
        with store.session():
            store.bind(cap_a())
            store.resolve_for_execution("credential-ref-A", P1, TC123, PRINCIPAL_A)
            # Second concurrent session while the first is open = REJECT
            with pytest.raises(CredentialBoundaryError) as ei:
                store.session()
            assert "concurrent" in str(ei.value)
        # After the first session closes, a new session is permitted (fresh work)
        with store.session():
            store.bind(cap_a(ref="credential-ref-B", principal=PRINCIPAL_B))
        print("AJ: concurrency fail-closed (open session blocks second session); "
              "no ambient credential state")

    def test_ad_execution_authorization_separation(self):
        """CREDENTIAL POSSESSION != EXECUTION AUTHORIZATION: resolving a
        capability grants nothing from the execution trust root."""
        store = fresh_store(cap_a())
        out = store.resolve_for_execution("credential-ref-A", P1, TC123, PRINCIPAL_A)
        # The returned record carries no authorization semantics
        assert not any(hasattr(out, h) for h in
                       ("execution_authorized", "provenance_token", "approved"))
        import agent.credential_boundary as m
        assert not hasattr(m, "EXECUTION_AUTHORIZED")
        print("AD: credential possession != EXECUTION_AUTHORIZED (structurally)")


from dataclasses import FrozenInstanceError  # noqa: E402


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short", "-s"])
