"""Registration test for the authenticated GET schema-observation capability.

The authenticated Bearer path (AuthenticatedExecutionContext, the human-supplied
credential source, the fixed Bearer transport, the Phase 31 authenticated branch
and the evidence adapter's redaction) existed and was accepted offline, but no
capability could travel it: the registry invariant binds AUTHORIZED_INPUT_ONLY
credentials to the SCHEMA_ACQUISITION class, and the only such capability was
the POST-only GraphQL acquisition, while the campaign envelope mints GET/HEAD
only.  The intersection was empty for every program.

``controlled_openapi_schema_observation`` is the GET counterpart.  This file
proves the registration, proves the contracts that made the gap were NOT
weakened to let it through, and proves the capability is compatible with the
envelope and the authenticated Phase 31 route.

No test in this file sends a request: the transport is mocked and socket/DNS
primitives are hard-refused, so the suite can never become external I/O.
"""
from __future__ import annotations

import json
import socket
import time
from unittest import mock

import pytest

from agent.authorized_operation_capabilities import (
    CAPABILITIES, CAPABILITY_INDEX, AuthorizedOperationCapability, OperationClass,
    capability_for_semantic_type, requirement_for_semantic_type,
    validate_capabilities)
from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, EnvelopeError, EnvelopeOperationRequest,
    EnvelopeRefusal, _ALLOWED_METHODS, validate_campaign_envelope)
from agent.live_authorization import CredentialPolicy, RedirectPolicy
from agent.research_intelligence_core import PATTERN_LIBRARY
from agent.semantic_vocabulary_contract import (
    ProducerStatus, TypeClassification, VOCABULARY_INDEX, validate_vocabulary)

CAPABILITY_ID = "controlled_openapi_schema_observation"
SEMANTIC_TYPE = "openapi_schema_document"
PATTERN_NAME = "openapi_schema"

_PROGRAM, _SCOPE, _SNAPSHOT = "prog-schema-observation", "scope-fingerprint-1", "snap-1"
_TARGET = "https://in-scope.test/openapi.json"
_SECRET = "FAKE_SCHEMA_OBSERVATION_TEST_ONLY"
_SECRET_REF = "opaque-ref-schema-observation"


# ---------------------------------------------------------------------------
# 1. the registered contract
# ---------------------------------------------------------------------------

def test_the_capability_is_registered_with_the_required_semantics():
    capability = CAPABILITY_INDEX[CAPABILITY_ID]
    assert isinstance(capability, AuthorizedOperationCapability)
    assert capability.operation_class is OperationClass.SCHEMA_ACQUISITION
    assert capability.methods == ("GET",)
    assert capability.credential_policy is CredentialPolicy.AUTHORIZED_INPUT_ONLY
    assert capability.max_requests == 1
    assert capability.establishes == (SEMANTIC_TYPE,)
    # No redirect, no second endpoint, no widened scope: the acquisition is one
    # authorized read of one documented resource.
    assert capability.redirect_policy is RedirectPolicy.REFUSE


def test_the_registry_and_the_vocabulary_still_self_validate():
    assert validate_capabilities() == ()
    assert validate_vocabulary() == ()


def test_the_established_type_is_contract_bound_to_the_capability():
    entry = VOCABULARY_INDEX[SEMANTIC_TYPE]
    assert entry.operation_capability == CAPABILITY_ID
    assert entry.producer_status is ProducerStatus.EVIDENCE_REQUIRED
    assert entry.classification is TypeClassification.C_OPERATION
    assert entry.live_operation_required is True
    # The single owner of the type is the registered capability; the ownership
    # stays unambiguous so a requirement can never resolve to two contracts.
    assert capability_for_semantic_type(SEMANTIC_TYPE).capability_id == CAPABILITY_ID


def test_the_pattern_consumer_exists_and_names_the_type():
    patterns = {name: required for name, _, required in PATTERN_LIBRARY}
    assert patterns[PATTERN_NAME] == (SEMANTIC_TYPE,)
    assert set(CAPABILITY_INDEX[CAPABILITY_ID].anchored_patterns) == {PATTERN_NAME}


def test_the_evidence_requirement_carries_get_and_the_credential_policy():
    requirement = requirement_for_semantic_type(SEMANTIC_TYPE, PATTERN_NAME)
    assert requirement is not None
    assert requirement.methods == ("GET",)
    assert requirement.credential_policy == CredentialPolicy.AUTHORIZED_INPUT_ONLY.value
    assert requirement.capability_id == CAPABILITY_ID
    assert requirement.max_requests == 1


def test_the_capability_forbids_autonomous_introspection_and_probing():
    capability = CAPABILITY_INDEX[CAPABILITY_ID]
    forbidden = " ".join(capability.forbidden)
    assert "must not autonomously introspect" in forbidden
    assert "must not probe paths" in forbidden
    # The common fail-closed clauses ride along, including the one that makes a
    # leaked Bearer invalidate the whole observation.
    fail_closed = " ".join(capability.fail_closed_conditions)
    assert "any credential material in retained evidence invalidates the observation" in fail_closed


# ---------------------------------------------------------------------------
# 2. the historical gap, as a frozen contract regression test
# ---------------------------------------------------------------------------

def test_the_credential_invariant_still_binds_credentials_to_read_only_classes():
    """The gap was never closed by relaxing the invariant that caused it.

    The guard was widened from schema-acquisition-only to the read-only
    authenticated classes when the hunt needed an own-account read primitive;
    the widening admits no side-effecting or fetch-effect class, which is the
    invariant that actually keeps a supplied credential read-only.
    """
    from agent.authorized_operation_capabilities import _cap
    template = CAPABILITY_INDEX[CAPABILITY_ID]
    with pytest.raises(ValueError) as caught:
        _cap(capability_id="probe-invariant", operation_class=OperationClass.FETCH_EFFECT,
             establishes=[SEMANTIC_TYPE], purpose="probe", max_requests=1, methods=["GET"],
             evidence_contract=("one",), approval_requirements=("one",),
             authorization_requirements=("one",), anchored_patterns=[PATTERN_NAME],
             credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY,
             forbidden=("must not autonomously introspect arbitrary targets",))
    assert "authorized input credentials require a read-only authenticated " \
        "operation class" in str(caught.value)


def test_an_authenticated_get_capability_now_exists_where_none_did():
    """The computed intersection of envelope-mintable and credential-carrying
    capabilities.  Before this registration the intersection was empty; the
    assertion is computed, so a future removal of either capability fails here
    rather than silently restoring the gap."""
    from agent.authorized_operation_capabilities import (
        _AUTHENTICATED_CLASSES)
    intersection = [item.capability_id for item in CAPABILITIES
                    if set(item.methods) <= set(_ALLOWED_METHODS)
                    and item.credential_policy is CredentialPolicy.AUTHORIZED_INPUT_ONLY]
    assert CAPABILITY_ID in intersection
    assert "controlled_authenticated_endpoint_observation" in intersection
    # Every credential-carrying capability stays inside the read-only
    # authenticated classes; none can widen into a mutation or fetch effect.
    for item in CAPABILITIES:
        if item.credential_policy is CredentialPolicy.AUTHORIZED_INPUT_ONLY:
            assert item.operation_class in _AUTHENTICATED_CLASSES


def test_the_envelope_still_mints_only_get_and_head():
    assert _ALLOWED_METHODS == frozenset({"GET", "HEAD"})


# ---------------------------------------------------------------------------
# 3. envelope compatibility
# ---------------------------------------------------------------------------

def _envelope(*, allowed_methods=("GET",), credential_policy=None,
              allowed_capabilities=(CAPABILITY_ID,)):
    return CampaignAuthorizationEnvelope(
        envelope_id="env-schema-observation",
        program_id=_PROGRAM,
        scope_fingerprint=_SCOPE,
        snapshot_id=_SNAPSHOT,
        authorized_targets=(_TARGET,),
        target_selection_rule="explicit_target_set",
        allowed_capabilities=allowed_capabilities,
        allowed_methods=allowed_methods,
        max_total_requests=1,
        per_operation_max_requests=1,
        credential_policy=(credential_policy or CredentialPolicy.AUTHORIZED_INPUT_ONLY).value,
        redirect_policy=RedirectPolicy.REFUSE.value,
        safety_policy=("no_scope_expansion",),
        expiration_epoch=int(time.time()) + 3600,
        authorization_provenance="authorization-authority-1",
        approval_binding="operator-approval-1",
        operation_identity="operation-identity-1",
        issued_epoch=int(time.time()),
    )


def _operation(**changes):
    data = dict(program_id=_PROGRAM, scope_fingerprint=_SCOPE, snapshot_id=_SNAPSHOT,
                target_url=_TARGET, capability_id=CAPABILITY_ID, method="GET",
                request_count=1,
                credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY.value,
                redirect_policy=RedirectPolicy.REFUSE.value)
    data.update(changes)
    return EnvelopeOperationRequest(**data)


def test_the_envelope_accepts_the_authenticated_get_operation():
    envelope = _envelope()
    validate_campaign_envelope(envelope, _operation())


def test_the_envelope_refuses_a_post_for_the_same_capability():
    """The registration opened the GET route only; POST is still outside the
    envelope's method set and must refuse, not degrade."""
    envelope = _envelope()
    with pytest.raises(EnvelopeError) as caught:
        validate_campaign_envelope(envelope, _operation(method="POST"))
    assert caught.value.reason_code == EnvelopeRefusal.METHOD_OUTSIDE.value


def test_the_envelope_refuses_a_credential_mismatch():
    envelope = _envelope(credential_policy=CredentialPolicy.NONE)
    with pytest.raises(EnvelopeError) as caught:
        validate_campaign_envelope(envelope, _operation())
    assert caught.value.reason_code == EnvelopeRefusal.CREDENTIAL_MISMATCH.value


def test_the_envelope_refuses_an_unregistered_capability_reference():
    with pytest.raises(EnvelopeError) as caught:
        _envelope(allowed_capabilities=("controlled_invented_capability",))
    assert caught.value.reason_code == EnvelopeRefusal.CAPABILITY_UNREGISTERED.value


def test_the_envelope_refuses_a_target_outside_the_pinned_set():
    envelope = _envelope()
    with pytest.raises(EnvelopeError) as caught:
        validate_campaign_envelope(envelope, _operation(
            target_url="https://out-of-scope.test/openapi.json"))
    assert caught.value.reason_code == EnvelopeRefusal.TARGET_OUTSIDE.value


# ---------------------------------------------------------------------------
# 4. the authenticated Phase 31 route (offline, mocked transport)
# ---------------------------------------------------------------------------

def test_the_authenticated_lease_accepts_only_the_get_acquisition():
    from agent.authenticated_execution_context import AuthenticatedExecutionContext
    from agent.credential_source_production import HumanSuppliedCredentialSource
    source = HumanSuppliedCredentialSource({_SECRET_REF: _SECRET})
    common = dict(program_id=_PROGRAM, mission_id="mission-1",
                  authorization_id="authorization-1", request_id="request-1",
                  canonical_url_digest=AuthenticatedExecutionContext.url_digest(_TARGET),
                  credential_reference=_SECRET_REF,
                  expires_epoch=int(time.time()) + 120, source=source)
    lease = AuthenticatedExecutionContext(method="GET", **common)
    assert lease.state == "active"
    with pytest.raises(Exception) as caught:
        AuthenticatedExecutionContext(method="POST", **common)
    assert "authenticated lease permits GET only" in str(caught.value)


def test_the_phase31_authenticated_path_carries_the_credential_and_redacts_it():
    """The new capability's policy routes through the existing authenticated
    branch unchanged: one mocked GET, a fixed Bearer header, and no credential
    material anywhere in the retained evidence or audit."""
    from tests.test_phase31_authenticated_bearer import (
        PROGRAM, URL, _Response, _auth, _executor, _lease, _mission, _request)
    from agent.credential_source_production import HumanSuppliedCredentialSource
    from agent.live_validation import LiveValidationRunner, LiveValidationStatus

    auth = _auth(credential_reference=_SECRET_REF)
    request, mission, executor = _request(), _mission(auth), _executor()
    source = HumanSuppliedCredentialSource({_SECRET_REF: _SECRET})
    lease = _lease(auth, mission, request, credential_reference=_SECRET_REF,
                   source=source)
    with mock.patch("agent.http_get_evidence_adapter.requests.get",
                    return_value=_Response()) as get, \
         mock.patch.object(socket, "getaddrinfo",
                           side_effect=AssertionError("DNS forbidden")), \
         mock.patch.object(socket, "create_connection",
                           side_effect=AssertionError("socket forbidden")):
        status, evidence, audit = LiveValidationRunner(auth).run(
            URL, mission_state=mission, controlled_request=request,
            evidence_executor=executor, authenticated_execution=lease)

    assert status == LiveValidationStatus.VERIFIED_LIVE.value
    get.assert_called_once()
    assert get.call_args.kwargs["headers"]["Authorization"] == "Bearer " + _SECRET
    assert source.exhausted and lease.state == "consumed"
    for artifact in (repr(lease), json.dumps(evidence.to_dict()),
                     json.dumps(audit.to_dict()),
                     json.dumps(executor.last_evidence_result.to_dict())):
        assert _SECRET not in artifact
