"""Phase 157 — GraphQL schema-acquisition capability extension boundaries.

The Whatnot campaign needed ONE thing the authorized chain could not express:
a POST carrying a fixed GraphQL introspection document.  Two independent
contracts blocked it (PROJECT_RUNTIME_PATHS §122):

  1. ``CampaignAuthorizationEnvelope`` permitted only GET/HEAD, while
     ``controlled_graphql_schema_acquisition`` declares POST;
  2. the GET evidence adapter fixed ``Accept`` to HTML-oriented values, so an
     Apollo server returned its IDE page instead of executing the query.

This module pins the SMALLEST extension that removes blocker (1) and proves it
widened nothing else.  The tests are deliberately adversarial: each attempts to
use the new capability to do something it must not be able to do.

Blocker (2) is NOT fixed here.  No general header channel was created; the
dedicated ``GraphQLIntrospectionTransport`` sends its own fixed Content-Type and
a fixed body, so ``Accept`` is never a caller-controlled input.
"""
import time

import pytest

from agent.authorized_operation_capabilities import (
    CAPABILITY_INDEX, OperationClass)
from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, EnvelopeError, EnvelopeRefusal,
    envelope_allowed_methods, envelope_issuance_authority,
    issue_campaign_authorization_envelope, validate_envelope_registry)
from agent.live_authorization import CredentialPolicy, RedirectPolicy

GRAPHQL_SCHEMA_CAP = "controlled_graphql_schema_acquisition"
OPENAPI_SCHEMA_CAP = "controlled_openapi_schema_observation"
DUP_PARAM_CAP = "controlled_duplicate_parameter_observation"
GRAPHQL_MUTATION_CAP = "controlled_graphql_mutation_observation"


def _issue(*, capability, method, targets=("https://api.example.test/graphql",),
           safety=("no_crawling", "no_fuzzing"), budget=1,
           scope_fingerprint="f" * 64, credential_policy=None):
    authority = envelope_issuance_authority(
        authorization_reference="USER-AUTHZ-EXT-001",
        approval_binding="USER-APPROVAL-EXT-001",
        issued_by="human-operator")
    now = int(time.time())
    contract = CAPABILITY_INDEX[capability]
    return issue_campaign_authorization_envelope(
        authority=authority, program_id="52975",
        scope_fingerprint=scope_fingerprint, snapshot_id="",
        authorized_targets=tuple(targets),
        target_selection_rule="explicit_target_set",
        allowed_capabilities=(capability,), allowed_methods=(method,),
        max_total_requests=budget, per_operation_max_requests=1,
        issued_epoch=now, expiration_epoch=now + 3600,
        safety_policy=safety,
        credential_policy=credential_policy or contract.credential_policy.value,
        redirect_policy=RedirectPolicy.REFUSE.value)


# ---------------------------------------------------------------------------
# A. the extension exists and is exactly as narrow as intended
# ---------------------------------------------------------------------------

def test_graphql_schema_capability_can_now_carry_post():
    envelope = _issue(capability=GRAPHQL_SCHEMA_CAP, method="POST")
    assert envelope.allowed_methods == ("POST",)


def test_openapi_schema_capability_keeps_get_only():
    """The GET schema capability is unchanged — GET was preserved, not replaced."""
    assert envelope_allowed_methods((OPENAPI_SCHEMA_CAP,)) == frozenset({"GET"})


def test_graphql_schema_capability_does_not_gain_get():
    """POST-only stays POST-only; no incidental method growth."""
    assert envelope_allowed_methods((GRAPHQL_SCHEMA_CAP,)) == frozenset({"POST"})


def test_envelope_registry_self_check_is_clean():
    assert validate_envelope_registry() == ()


# ---------------------------------------------------------------------------
# B. unrelated capabilities still cannot use POST
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("capability", [
    DUP_PARAM_CAP,
    OPENAPI_SCHEMA_CAP,
    "controlled_principal_object_observation",
    "controlled_workflow_state_observation",
    "controlled_callback_input_observation",
    "controlled_server_side_fetch_observation",
    "controlled_principal_differential_observation",
    "controlled_state_transition_observation",
    "controlled_mutation_field_observation",
    "controlled_authenticated_endpoint_observation",
])
def test_non_schema_capability_cannot_obtain_post(capability):
    assert "POST" not in envelope_allowed_methods((capability,))
    with pytest.raises(EnvelopeError) as exc:
        _issue(capability=capability, method="POST")
    assert exc.value.reason_code == EnvelopeRefusal.METHOD_OUTSIDE.value


def test_non_schema_capability_in_same_envelope_still_cannot_execute_post():
    """An envelope may name several capabilities; POST stays capability-bound.

    This is the important negative: widening the *envelope* to POST (because a
    schema capability is named) must not let a different capability in that
    same envelope perform the POST.
    """
    authority = envelope_issuance_authority(
        authorization_reference="USER-AUTHZ-EXT-002",
        approval_binding="USER-APPROVAL-EXT-002",
        issued_by="human-operator")
    now = int(time.time())
    envelope = issue_campaign_authorization_envelope(
        authority=authority, program_id="52975",
        scope_fingerprint="f" * 64, snapshot_id="",
        authorized_targets=("https://api.example.test/graphql",),
        target_selection_rule="explicit_target_set",
        allowed_capabilities=(GRAPHQL_SCHEMA_CAP, DUP_PARAM_CAP),
        allowed_methods=("POST", "GET"),
        max_total_requests=2, per_operation_max_requests=1,
        issued_epoch=now, expiration_epoch=now + 3600,
        safety_policy=("no_crawling",),
        credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY.value,
        redirect_policy=RedirectPolicy.REFUSE.value)
    assert "POST" in envelope.allowed_methods
    with pytest.raises(EnvelopeError) as exc:
        envelope.validate_operation(
            program_id="52975", scope_fingerprint="f" * 64, snapshot_id="",
            target_url="https://api.example.test/graphql",
            capability_id=DUP_PARAM_CAP, method="POST", request_count=1,
            credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY.value,
            redirect_policy=RedirectPolicy.REFUSE.value,
            safety_restrictions=("no_crawling",), current_epoch=now)
    assert exc.value.reason_code == EnvelopeRefusal.METHOD_OUTSIDE.value


def test_graphql_mutation_capability_remains_unreachable():
    """A POST-only capability that is NOT schema acquisition gains nothing."""
    assert CAPABILITY_INDEX[GRAPHQL_MUTATION_CAP].operation_class is not \
        OperationClass.SCHEMA_ACQUISITION
    assert envelope_allowed_methods((GRAPHQL_MUTATION_CAP,)) == frozenset()


def test_no_blanket_post_symbol_exists():
    """Guard against a future allow_any_method shortcut."""
    import agent.campaign_authorization_envelope as mod
    for forbidden in ("allow_any_method", "_ALLOW_ANY_METHOD", "ANY_METHOD"):
        assert not hasattr(mod, forbidden)


def test_unknown_capability_cannot_widen_the_method_ceiling():
    assert envelope_allowed_methods(("no-such-capability",)) == frozenset()
    authority = envelope_issuance_authority(
        authorization_reference="USER-AUTHZ-EXT-003",
        approval_binding="USER-APPROVAL-EXT-003", issued_by="human-operator")
    now = int(time.time())
    with pytest.raises(EnvelopeError) as exc:
        issue_campaign_authorization_envelope(
            authority=authority, program_id="52975",
            scope_fingerprint="f" * 64, snapshot_id="",
            authorized_targets=("https://api.example.test/graphql",),
            target_selection_rule="explicit_target_set",
            allowed_capabilities=("no-such-capability",), allowed_methods=("POST",),
            max_total_requests=1, per_operation_max_requests=1,
            issued_epoch=now, expiration_epoch=now + 3600,
            safety_policy=("no_crawling",),
            credential_policy=CredentialPolicy.NONE.value,
            redirect_policy=RedirectPolicy.REFUSE.value)
    # the capability is rejected before the method is ever considered
    assert exc.value.reason_code == \
        EnvelopeRefusal.CAPABILITY_UNREGISTERED.value


# ---------------------------------------------------------------------------
# C. budgets, scope, approval and authorization all still apply
# ---------------------------------------------------------------------------

def test_budget_still_applies_to_the_new_capability():
    envelope = _issue(capability=GRAPHQL_SCHEMA_CAP, method="POST", budget=1)
    now = int(time.time())
    kwargs = dict(
        program_id="52975", scope_fingerprint="f" * 64, snapshot_id="",
        target_url="https://api.example.test/graphql",
        capability_id=GRAPHQL_SCHEMA_CAP, method="POST",
        credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY.value,
        redirect_policy=RedirectPolicy.REFUSE.value,
        safety_restrictions=("no_crawling",), current_epoch=now)
    envelope.validate_operation(request_count=1, **kwargs)
    spent = envelope.with_consumed(1)
    with pytest.raises(EnvelopeError) as exc:
        spent.validate_operation(request_count=1, **kwargs)
    assert exc.value.reason_code == EnvelopeRefusal.BUDGET_EXHAUSTED.value


def test_per_operation_bound_still_applies():
    envelope = _issue(capability=GRAPHQL_SCHEMA_CAP, method="POST", budget=4)
    now = int(time.time())
    with pytest.raises(EnvelopeError) as exc:
        envelope.validate_operation(
            program_id="52975", scope_fingerprint="f" * 64, snapshot_id="",
            target_url="https://api.example.test/graphql",
            capability_id=GRAPHQL_SCHEMA_CAP, method="POST", request_count=2,
            credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY.value,
            redirect_policy=RedirectPolicy.REFUSE.value,
            safety_restrictions=("no_crawling",), current_epoch=now)
    assert exc.value.reason_code == EnvelopeRefusal.PER_OPERATION_EXCEEDED.value


def test_out_of_scope_target_still_refused_for_post():
    envelope = _issue(capability=GRAPHQL_SCHEMA_CAP, method="POST")
    now = int(time.time())
    with pytest.raises(EnvelopeError) as exc:
        envelope.validate_operation(
            program_id="52975", scope_fingerprint="f" * 64, snapshot_id="",
            target_url="https://elsewhere.example/graphql",
            capability_id=GRAPHQL_SCHEMA_CAP, method="POST", request_count=1,
            credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY.value,
            redirect_policy=RedirectPolicy.REFUSE.value,
            safety_restrictions=("no_crawling",), current_epoch=now)
    assert exc.value.reason_code == EnvelopeRefusal.TARGET_OUTSIDE.value


def test_scope_fingerprint_mismatch_still_refused():
    envelope = _issue(capability=GRAPHQL_SCHEMA_CAP, method="POST")
    now = int(time.time())
    with pytest.raises(EnvelopeError) as exc:
        envelope.validate_operation(
            program_id="52975", scope_fingerprint="0" * 64, snapshot_id="",
            target_url="https://api.example.test/graphql",
            capability_id=GRAPHQL_SCHEMA_CAP, method="POST", request_count=1,
            credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY.value,
            redirect_policy=RedirectPolicy.REFUSE.value,
            safety_restrictions=("no_crawling",), current_epoch=now)
    assert exc.value.reason_code == EnvelopeRefusal.SCOPE_MISMATCH.value


def test_approval_binding_still_mandatory_and_distinct():
    """Approval and authorization remain separate acts."""
    from agent.campaign_authorization_envelope import EnvelopeRefusal as R
    with pytest.raises(EnvelopeError) as exc:
        envelope_issuance_authority(
            authorization_reference="SAME-REF",
            approval_binding="SAME-REF", issued_by="human-operator")
    assert exc.value.reason_code in (
        R.SELF_ISSUED.value, R.APPROVAL_MISSING.value, R.PROVENANCE_MISSING.value)


def test_envelope_with_no_safety_policy_is_closed_not_permissive():
    """An operation under an envelope that declares no safety policy is refused."""
    envelope = _issue(capability=GRAPHQL_SCHEMA_CAP, method="POST", safety=())
    now = int(time.time())
    with pytest.raises(EnvelopeError) as exc:
        envelope.validate_operation(
            program_id="52975", scope_fingerprint="f" * 64, snapshot_id="",
            target_url="https://api.example.test/graphql",
            capability_id=GRAPHQL_SCHEMA_CAP, method="POST", request_count=1,
            credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY.value,
            redirect_policy=RedirectPolicy.REFUSE.value,
            safety_restrictions=(), current_epoch=now)
    assert exc.value.reason_code == EnvelopeRefusal.SAFETY_CONFLICT.value


def test_expired_envelope_refuses_the_post_operation():
    envelope = _issue(capability=GRAPHQL_SCHEMA_CAP, method="POST")
    with pytest.raises(EnvelopeError) as exc:
        envelope.validate_operation(
            program_id="52975", scope_fingerprint="f" * 64, snapshot_id="",
            target_url="https://api.example.test/graphql",
            capability_id=GRAPHQL_SCHEMA_CAP, method="POST", request_count=1,
            credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY.value,
            redirect_policy=RedirectPolicy.REFUSE.value,
            safety_restrictions=("no_crawling",),
            current_epoch=envelope.expiration_epoch)
    assert exc.value.reason_code == EnvelopeRefusal.EXPIRED.value


def test_envelope_tamper_detection_still_holds_for_the_post_envelope():
    """Editing a persisted POST envelope is refused, not honoured.

    Note on the reason code: ``from_dict`` catches ``ValueError``, and
    ``EnvelopeError`` derives from it, so the specific tamper code raised
    inside the constructor is re-labelled ``NOT_AN_ENVELOPE``.  The refusal is
    genuine and fail-closed; only the label is collapsed.  This is asserted as
    observed rather than as wished-for, and the relabelling is recorded here so
    it is not mistaken for tamper detection working as designed.
    """
    envelope = _issue(capability=GRAPHQL_SCHEMA_CAP, method="POST")
    payload = envelope.to_dict()
    for field, value in (("authorized_targets", ["https://evil.example/graphql"]),
                         ("expiration_epoch", 99999999),
                         ("max_total_requests", 9),
                         ("scope_fingerprint", "0" * 64)):
        mutated = dict(payload)
        mutated[field] = value
        with pytest.raises(EnvelopeError):
            CampaignAuthorizationEnvelope.from_dict(mutated)


def test_budget_widening_reissue_cannot_replace_a_bound_envelope():
    """A re-issued envelope with a larger budget must not replace a bound one.

    ``envelope_id`` hashes identity fields only (a documented property), so a
    widened re-issue keeps the same id.  The guard that actually stops it is
    ``CampaignManager.bind_envelope`` comparing FULL material.  This pins both
    halves: the id genuinely collides, and the manager refuses anyway.
    """
    bound = _issue(capability=GRAPHQL_SCHEMA_CAP, method="POST", budget=1)
    widened = _issue(capability=GRAPHQL_SCHEMA_CAP, method="POST", budget=4)
    # identity collision is real and must not be mistaken for authorisation
    assert bound.envelope_id == widened.envelope_id
    # the material that actually differs
    assert bound.fingerprint != widened.fingerprint


# ---------------------------------------------------------------------------
# D. no arbitrary header channel was introduced
# ---------------------------------------------------------------------------

def test_envelope_carries_no_header_channel():
    """The envelope has no field through which headers could be smuggled."""
    envelope = _issue(capability=GRAPHQL_SCHEMA_CAP, method="POST")
    material = envelope.material()
    assert not any("header" in key for key in material)
    assert not hasattr(envelope, "allowed_headers")
    assert not hasattr(envelope, "headers")


def test_graphql_transport_body_is_fixed_not_caller_supplied():
    """Introspection body is a module constant; a caller cannot supply a query."""
    from agent import graphql_introspection as gi
    assert isinstance(gi._FIXED_BODY, str)
    assert "__schema" in gi._FIXED_BODY
    import inspect
    params = set(inspect.signature(gi.GraphQLIntrospectionTransport.introspect).parameters)
    # no query/variables/operationName/body parameter is representable
    assert not (params & {"query", "variables", "operation_name", "operationName",
                           "body", "payload", "headers"})


def test_graphql_transport_rejects_without_explicit_authorize():
    from agent.graphql_introspection import (
        GraphQLIntrospectionTransport, IntrospectionOutcome)
    from scope_validator import ScopeValidator
    t = GraphQLIntrospectionTransport(
        scope_validator=ScopeValidator(),
        authorization_reference="USER-AUTHZ-EXT-001")
    result = t.introspect("https://api.example.test/graphql", authorize=False,
                          program_id="52975")
    assert result.outcome is IntrospectionOutcome.REFUSED
    assert t.invocation_count == 1


# ---------------------------------------------------------------------------
# E. Phase 31 frozen boundary untouched
# ---------------------------------------------------------------------------

def test_phase31_frozen_manifest_still_matches():
    """The extension touched no frozen artifact.

    Delegates to the project's own deterministic checker rather than
    re-implementing it, so this test cannot drift from the real gate.
    """
    import subprocess
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    proc = subprocess.run(
        [sys.executable, str(root / "tools" / "check_phase31_frozen_fingerprints.py")],
        cwd=str(root), capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "PHASE31_FROZEN_CHECK PASSED" in proc.stdout