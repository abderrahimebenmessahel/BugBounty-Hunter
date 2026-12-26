"""Phase 82B: consumer-boundary enforcement + real-production-path wiring.

Every test here is offline.  The only transport touched is
``agent.http_get_evidence_adapter.requests.get``, which is replaced by
``unittest.mock``; there is no DNS, no target contact, no HackerOne call, no
credential, and no target authorization.  Hosts are synthetic ``.test`` names.

The suite proves, against the REAL production chain:

* the Phase 79B repair survives persistence and reload (links inside the 16 KiB
  carrier become durable; links beyond it do not);
* a persisted set CANNOT be replayed into a different program or a different
  scope snapshot;
* an observed link never becomes authorization, and is still refused by the
  frozen Phase 31 gate;
* an observed ``http://`` link is never manufactured into ``https://``.
"""

from __future__ import annotations

import hashlib
import json
import time
from unittest import mock

import pytest

from agent.approval_gate import AuthorizationDecision, DecisionType
from agent.controlled_evidence import (
    BoundedDiscoveryInput, ControlledEvidenceExecutor, StructuredBodyObservations)
from agent.controlled_execution import (
    ControlledOperationCategory, ControlledResearchRequest)
from agent.discovery.confidence_scorer import ConfidenceScorer
from agent.discovery.deduplicator import DeterministicDeduplicator
from agent.discovery.normalizer import ParameterNormalizer
from agent.discovery.prioritizer import CandidatePrioritizer
from agent.dynamic_discovery import (
    DiscoveryObservation, DynamicDiscoveryEngine, NavigationPolicy,
    SessionLifecyclePolicy, SingleActiveSessionGuard, separate_candidates)
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
from agent.live_authorization import validate_live_authorization
from agent.live_dynamic_discovery import (
    LiveDynamicDiscoveryError, LiveDynamicDiscoveryRunner)
from agent.live_scope_gate import validate_live_request
from agent.live_validation import LiveValidationRunner, LiveValidationStatus
from agent.mission_control import (
    MissionPlan, MissionProvenance, MissionStateEnum, create_live_mission_state,
    derive_mission_id, transition_mission_state)
from agent.mission_execution_ledger import MissionExecutionLedger
from agent.observed_link_consumer import (
    ObservedLinkConsumerError, ObservedLinkConsumption, consume_observed_links,
    persist_observed_links, validate_observed_link_set_for_consumer)
from agent.observed_links import (
    ObservedLinkObservation, ObservedLinkSet, ObservedLinkStore,
    build_observed_link_set)
from agent.research_planning import EvidenceReference, EvidenceType
from ingestion.transport import PROVENANCE_TOKEN_FACTORY
from models.scope import SCOPE_SEMANTICS_WILDCARD_V2, Scope, ScopeAsset
from scope_validator import ScopeValidator

PROGRAM_A = "phase82b-program-a"
PROGRAM_B = "phase82b-program-b"
HOST_A = "alpha.test"
HOST_B = "beta.test"
SOURCE_URL = f"https://{HOST_A}/approved"
SESSION = "phase82b-session"
PRINCIPAL = "phase82b-principal"


# --------------------------------------------------------------------------- #
# Scope helpers (v2 semantics: only these carry a snapshot fingerprint)
# --------------------------------------------------------------------------- #

def make_validator(program_id: str, hosts, *, semantics=SCOPE_SEMANTICS_WILDCARD_V2):
    validator = ScopeValidator()
    validator.load_scope(Scope(
        program_id=program_id,
        in_scope=[ScopeAsset(value=host) for host in hosts],
        semantics_version=semantics))
    return validator


def fingerprint_of(validator, program_id, host):
    match = validator.match(program_id, host)
    return match.scope_snapshot_fingerprint if match else None


# --------------------------------------------------------------------------- #
# Direct record construction (for boundary tests that need no transport)
# --------------------------------------------------------------------------- #

SRC_DIGEST = hashlib.sha256(b"res-phase82b").hexdigest()
SRC_URL_DIGEST = hashlib.sha256(SOURCE_URL.encode("utf-8")).hexdigest()


def make_set(*, program_id=PROGRAM_A, scope_fingerprint=None, urls=(),
             source_url_digest=SRC_URL_DIGEST, source_result_digest=SRC_DIGEST,
             truncated=False):
    if scope_fingerprint is None:
        scope_fingerprint = fingerprint_of(
            make_validator(PROGRAM_A, [HOST_A]), PROGRAM_A, HOST_A)
    shared = dict(
        program_id=program_id, scope_fingerprint=scope_fingerprint,
        source_result_id="res-phase82b", source_result_digest=source_result_digest,
        source_url_digest=source_url_digest, controlled_request_id="req-phase82b",
        bounded_plan_id="plan-phase82b", mission_id="msn-phase82b",
        authorization_id="auth-phase82b")
    observations = tuple(
        ObservedLinkObservation(observed_url=url, link_kind="html_href",
                                observation_index=index, **shared)
        for index, url in enumerate(urls))
    return ObservedLinkSet(observations=observations, truncated=truncated, **shared)


# ========================================================================== #
# STAGE 1 -- module contract
# ========================================================================== #

def test_01_module_exports_the_enforcement_boundary():
    import agent.observed_link_consumer as mod
    assert set(mod.__all__) == {
        "ObservedLinkConsumerError", "ObservedLinkConsumption",
        "validate_observed_link_set_for_consumer", "consume_observed_links",
        "persist_observed_links"}


def test_02_module_performs_no_network_access():
    import agent.observed_link_consumer as mod
    source = open(mod.__file__, encoding="utf-8").read()
    for forbidden in ("import requests", "import socket", "import http.client",
                      "urlopen", "requests.get", "socket."):
        assert forbidden not in source, forbidden


def test_03_consumption_is_structurally_non_authorizing():
    validator = make_validator(PROGRAM_A, [HOST_A])
    result = consume_observed_links(
        make_set(urls=(f"https://{HOST_A}/apps/contacts",)),
        source_url=SOURCE_URL, program_id=PROGRAM_A, scope_validator=validator,
        session_id=SESSION, principal_id=PRINCIPAL)
    payload = result.to_dict()
    assert payload["approval_required"] is True
    assert payload["test_authorized"] is False
    assert payload["authorization_implied"] is False
    assert not any(key in payload for key in
                   ("decision", "authorized", "authorization", "granted", "allow"))


# ========================================================================== #
# STAGE 2 -- cross-PROGRAM isolation
# ========================================================================== #

def test_04_positive_control_matching_program_is_admitted():
    validator = make_validator(PROGRAM_A, [HOST_A])
    fingerprint = validate_observed_link_set_for_consumer(
        make_set(), source_url=SOURCE_URL, program_id=PROGRAM_A,
        scope_validator=validator)
    assert fingerprint == fingerprint_of(validator, PROGRAM_A, HOST_A)


def test_05_record_from_another_program_is_refused():
    # The record self-identifies as PROGRAM_A; the ACTIVE program is PROGRAM_B.
    validator = make_validator(PROGRAM_B, [HOST_A])
    with pytest.raises(ObservedLinkConsumerError, match="cross-program replay"):
        validate_observed_link_set_for_consumer(
            make_set(program_id=PROGRAM_A), source_url=SOURCE_URL,
            program_id=PROGRAM_B, scope_validator=validator)


def test_06_consume_also_refuses_cross_program_replay():
    validator = make_validator(PROGRAM_B, [HOST_A])
    with pytest.raises(ObservedLinkConsumerError, match="cross-program replay"):
        consume_observed_links(
            make_set(program_id=PROGRAM_A, urls=(f"https://{HOST_A}/apps/x",)),
            source_url=SOURCE_URL, program_id=PROGRAM_B,
            scope_validator=validator, session_id=SESSION, principal_id=PRINCIPAL)


@pytest.mark.parametrize("bad_program", ["", None, 123])
def test_07_missing_active_program_is_refused(bad_program):
    with pytest.raises(ObservedLinkConsumerError):
        validate_observed_link_set_for_consumer(
            make_set(), source_url=SOURCE_URL, program_id=bad_program,
            scope_validator=make_validator(PROGRAM_A, [HOST_A]))


def test_08_hand_rolled_lookalike_record_is_refused():
    """A duck-typed impostor never passed ObservedLinkSet's tamper validation."""
    class _Impostor:
        program_id = PROGRAM_A
        scope_fingerprint = fingerprint_of(
            make_validator(PROGRAM_A, [HOST_A]), PROGRAM_A, HOST_A)
        source_result_id = "res-phase82b"
        source_result_digest = SRC_DIGEST
        source_url_digest = SRC_URL_DIGEST
        controlled_request_id = "req-phase82b"
        bounded_plan_id = "plan-phase82b"
        mission_id = "msn-phase82b"
        authorization_id = "auth-phase82b"
        observations = ()
        truncated = False

    with pytest.raises(ObservedLinkConsumerError, match="requires an ObservedLinkSet"):
        validate_observed_link_set_for_consumer(
            _Impostor(), source_url=SOURCE_URL, program_id=PROGRAM_A,
            scope_validator=make_validator(PROGRAM_A, [HOST_A]))


# ========================================================================== #
# STAGE 3 -- cross-SCOPE isolation (derived from the LIVE validator)
# ========================================================================== #

def test_09_scope_snapshot_widened_since_observation_is_refused():
    observed_under = make_validator(PROGRAM_A, [HOST_A])
    link_set = make_set(
        scope_fingerprint=fingerprint_of(observed_under, PROGRAM_A, HOST_A))
    # Scope later gains an asset -> different snapshot -> different fingerprint.
    widened = make_validator(PROGRAM_A, [HOST_A, "extra.test"])
    assert fingerprint_of(widened, PROGRAM_A, HOST_A) != link_set.scope_fingerprint
    with pytest.raises(ObservedLinkConsumerError, match="cross-scope replay"):
        validate_observed_link_set_for_consumer(
            link_set, source_url=SOURCE_URL, program_id=PROGRAM_A,
            scope_validator=widened)


def test_10_scope_snapshot_narrowed_since_observation_is_refused():
    observed_under = make_validator(PROGRAM_A, [HOST_A, "extra.test"])
    link_set = make_set(
        scope_fingerprint=fingerprint_of(observed_under, PROGRAM_A, HOST_A))
    narrowed = make_validator(PROGRAM_A, [HOST_A])
    with pytest.raises(ObservedLinkConsumerError, match="cross-scope replay"):
        validate_observed_link_set_for_consumer(
            link_set, source_url=SOURCE_URL, program_id=PROGRAM_A,
            scope_validator=narrowed)


def test_11_legacy_v1_scope_is_refused_rather_than_compared_vacuously():
    """v1 yields an EMPTY fingerprint; '' == '' would admit every replay."""
    legacy = make_validator(PROGRAM_A, [HOST_A], semantics=1)
    assert fingerprint_of(legacy, PROGRAM_A, HOST_A) == ""
    with pytest.raises(ObservedLinkConsumerError, match="legacy scope semantics"):
        validate_observed_link_set_for_consumer(
            make_set(), source_url=SOURCE_URL, program_id=PROGRAM_A,
            scope_validator=legacy)


def test_12_source_host_outside_the_active_scope_is_refused():
    validator = make_validator(PROGRAM_A, [HOST_B])  # HOST_A no longer in scope
    with pytest.raises(ObservedLinkConsumerError, match="outside the currently active scope"):
        validate_observed_link_set_for_consumer(
            make_set(), source_url=SOURCE_URL, program_id=PROGRAM_A,
            scope_validator=validator)


def test_13_scope_validator_for_a_different_program_is_refused():
    """Right fingerprint shape, wrong program loaded -> match() returns None."""
    other = make_validator(PROGRAM_B, [HOST_A])
    with pytest.raises(ObservedLinkConsumerError):
        validate_observed_link_set_for_consumer(
            make_set(), source_url=SOURCE_URL, program_id=PROGRAM_A,
            scope_validator=other)


def test_14_expected_fingerprint_cannot_be_supplied_by_the_caller():
    """The API has no expected_scope_fingerprint parameter, by design."""
    import inspect
    params = inspect.signature(validate_observed_link_set_for_consumer).parameters
    assert "expected_scope_fingerprint" not in params
    assert "scope_validator" in params


# ========================================================================== #
# STAGE 4 -- record / source substitution
# ========================================================================== #

def test_15_source_result_digest_mismatch_is_refused():
    other = hashlib.sha256(b"another-result").hexdigest()
    with pytest.raises(ObservedLinkConsumerError, match="record substitution"):
        validate_observed_link_set_for_consumer(
            make_set(), source_url=SOURCE_URL, program_id=PROGRAM_A,
            scope_validator=make_validator(PROGRAM_A, [HOST_A]),
            expected_source_result_digest=other)


def test_16_malformed_expected_digest_is_refused():
    with pytest.raises(ObservedLinkConsumerError, match="sha256 hex digest"):
        validate_observed_link_set_for_consumer(
            make_set(), source_url=SOURCE_URL, program_id=PROGRAM_A,
            scope_validator=make_validator(PROGRAM_A, [HOST_A]),
            expected_source_result_digest="not-a-digest")


def test_17_source_url_provenance_mismatch_is_refused():
    """The record was bound to SOURCE_URL; the consumer claims another URL."""
    with pytest.raises(ObservedLinkConsumerError, match="source URL provenance mismatch"):
        validate_observed_link_set_for_consumer(
            make_set(), source_url=f"https://{HOST_A}/different",
            program_id=PROGRAM_A,
            scope_validator=make_validator(PROGRAM_A, [HOST_A]))


@pytest.mark.parametrize("bad_url", [
    "", "javascript:alert(1)", "file:///etc/passwd",
    f"https://user:pw@{HOST_A}/approved", f"https://{HOST_A}\\evil.test/a"])
def test_18_unsafe_source_url_is_refused(bad_url):
    with pytest.raises(ObservedLinkConsumerError):
        validate_observed_link_set_for_consumer(
            make_set(), source_url=bad_url, program_id=PROGRAM_A,
            scope_validator=make_validator(PROGRAM_A, [HOST_A]))


# ========================================================================== #
# STAGE 5 -- per-link enforcement against the CURRENT context
# ========================================================================== #

def _consume(urls, validator=None, program_id=PROGRAM_A, **kwargs):
    validator = validator or make_validator(PROGRAM_A, [HOST_A])
    return consume_observed_links(
        make_set(urls=urls, **kwargs), source_url=SOURCE_URL,
        program_id=program_id, scope_validator=validator,
        session_id=SESSION, principal_id=PRINCIPAL)


def test_19_positive_control_in_scope_same_origin_link_is_accepted():
    result = _consume((f"https://{HOST_A}/apps/contacts",))
    assert [o.normalized_url for o in result.accepted] == [
        f"https://{HOST_A}/apps/contacts"]
    assert result.ignored == ()


def test_20_observed_http_link_is_ignored_not_upgraded():
    """Phase 80 case: http:// observed on an https:// page."""
    downgrade = f"http://{HOST_A}/apps/example"
    result = _consume((downgrade,))
    assert result.accepted == ()
    assert result.ignored == ((downgrade, "protocol_downgrade"),)
    # It was refused, NOT rewritten: no https form was manufactured anywhere.
    assert "https://alpha.test/apps/example" not in json.dumps(result.to_dict())


def test_21_external_host_link_is_ignored():
    result = _consume((f"https://{HOST_B}/apps/x",))
    assert result.accepted == ()
    assert result.ignored == ((f"https://{HOST_B}/apps/x", "external_url"),)


def test_22_port_mismatch_link_is_ignored():
    result = _consume((f"https://{HOST_A}:8443/apps/x",))
    assert result.accepted == ()
    assert result.ignored == ((f"https://{HOST_A}:8443/apps/x", "port_mismatch"),)


def test_23_default_port_is_origin_equivalent():
    """https://host:443 IS the same origin as https://host -- not a mismatch."""
    result = _consume((f"https://{HOST_A}:443/apps/x",))
    assert len(result.accepted) == 1
    assert result.ignored == ()


def test_24_source_excluded_from_scope_refuses_the_whole_set():
    """An out-of-scope exclusion on the source host refuses at the SOURCE check.

    Named for what it actually proves.  A per-link ``url_outside_scope`` outcome
    is NOT reachable for same-origin links: the same-origin rule forces the link
    host to equal the source host, which has already matched.  That branch is
    documented defense-in-depth, not an independent control.
    """
    validator = ScopeValidator()
    validator.load_scope(Scope(
        program_id=PROGRAM_A, in_scope=[ScopeAsset(value=HOST_A)],
        out_of_scope=[ScopeAsset(value=HOST_A)],
        semantics_version=SCOPE_SEMANTICS_WILDCARD_V2))
    assert validator.match(PROGRAM_A, HOST_A) is None
    with pytest.raises(ObservedLinkConsumerError,
                       match="outside the currently active scope"):
        consume_observed_links(
            make_set(urls=(f"https://{HOST_A}/apps/kept",)), source_url=SOURCE_URL,
            program_id=PROGRAM_A, scope_validator=validator,
            session_id=SESSION, principal_id=PRINCIPAL)


def test_25_query_parameter_names_survive_values_do_not():
    result = _consume((f"https://{HOST_A}/items?page&sort",))
    assert result.accepted[0].parameter_names == ("page", "sort")
    assert "=" not in result.accepted[0].normalized_url


@pytest.mark.parametrize("bad_identity", [("", PRINCIPAL), (SESSION, "")])
def test_26_session_and_principal_identity_are_required(bad_identity):
    session_id, principal_id = bad_identity
    with pytest.raises(ObservedLinkConsumerError):
        consume_observed_links(
            make_set(urls=(f"https://{HOST_A}/apps/x",)), source_url=SOURCE_URL,
            program_id=PROGRAM_A, scope_validator=make_validator(PROGRAM_A, [HOST_A]),
            session_id=session_id, principal_id=principal_id)


def test_27_truncation_flag_is_carried_through_honestly():
    result = _consume((f"https://{HOST_A}/apps/x",), truncated=True)
    assert result.truncated is True
    assert result.to_dict()["truncated"] is True


# ========================================================================== #
# STAGE 6 -- authorization confusion remains impossible
# ========================================================================== #

def test_28_accepted_observation_carries_no_authorization_field():
    result = _consume((f"https://{HOST_A}/apps/contacts",))
    observation = result.accepted[0]
    assert isinstance(observation, DiscoveryObservation)
    payload = observation.to_safe_dict()
    assert not any(key in payload for key in
                   ("authorization", "authorized", "decision", "auth_id",
                    "allowed_paths", "granted"))
    assert not hasattr(observation, "auth_id")


def test_29_accepted_link_is_still_refused_by_the_frozen_phase31_gate():
    result = _consume((f"https://{HOST_A}/apps/contacts",))
    url = result.accepted[0].normalized_url
    auth = validate_live_authorization(
        program_id=PROGRAM_A, test_case_id="tc-b", capability="http_get_evidence_check",
        hostname=HOST_A, authorization_reference="approval-b",
        allowed_paths=("/approved",), human_approval_recorded=True, max_requests=1,
        expiration_epoch=int(time.time()) + 300)

    decision = validate_live_request(auth, url, "GET")
    assert decision.authorized is False
    assert "path" in decision.reason

    # POSITIVE CONTROL: the gate is not simply refusing everything.
    legal = validate_live_request(auth, SOURCE_URL, "GET")
    assert legal.authorized is True


def test_30_consumption_cannot_be_used_as_a_live_authorization():
    """Assert the SPECIFIC refusal, so this cannot pass for an unrelated error."""
    from agent.live_scope_gate import LiveScopeGateError
    result = _consume((f"https://{HOST_A}/apps/contacts",))
    for impostor in (result, result.accepted[0]):
        with pytest.raises(LiveScopeGateError, match="must be a LiveAuthorization"):
            validate_live_request(impostor, SOURCE_URL, "GET")


def test_31_separate_candidates_still_requires_human_approval():
    result = _consume((f"https://{HOST_A}/items?page",))
    candidates = separate_candidates(
        result.accepted, program_id=PROGRAM_A, normalizer=ParameterNormalizer(),
        deduplicator=DeterministicDeduplicator(), scorer=ConfidenceScorer(),
        prioritizer=CandidatePrioritizer(), session_id=SESSION)
    assert candidates["approval_required"] is True
    assert candidates["test_authorized"] is False
    assert candidates["extracted"] == 1


# ========================================================================== #
# STAGE 7 -- the REAL production path, end to end
# ========================================================================== #

class _Response:
    status_code = 200
    headers = {"Content-Type": "text/html; charset=utf-8"}
    url = SOURCE_URL
    history = ()
    encoding = "utf-8"
    reason = "OK"
    elapsed = None

    def __init__(self, body):
        self.body = body
        self.content = body
        self.text = body.decode("utf-8", "replace")

    def iter_content(self, chunk_size=8192):
        for start in range(0, len(self.body), chunk_size):
            yield self.body[start:start + chunk_size]

    def close(self):
        return None


def _live_authorization():
    return validate_live_authorization(
        program_id=PROGRAM_A, test_case_id="tc-e2e",
        capability="http_get_evidence_check", hostname=HOST_A,
        authorization_reference="approval-e2e", allowed_paths=("/approved",),
        human_approval_recorded=True, max_requests=1,
        expiration_epoch=int(time.time()) + 300)


def _mission_state(auth):
    plan = MissionPlan(
        derive_mission_id(PROGRAM_A, SOURCE_URL, MissionProvenance.LIVE_REAL),
        PROGRAM_A, SOURCE_URL, f"exact {HOST_A} scope", MissionProvenance.LIVE_REAL,
        {"max_requests": auth.max_requests}, ("operator stop",), "operator")
    state = create_live_mission_state(plan)
    for step in (MissionStateEnum.APPROVAL_REQUIRED, MissionStateEnum.APPROVED,
                 MissionStateEnum.AUTHORIZATION_REQUIRED,
                 MissionStateEnum.AUTHORIZED, MissionStateEnum.EXECUTABLE):
        state = transition_mission_state(state, step, "fixture")
    return state


def _controlled_request():
    return ControlledResearchRequest(
        request_id="req-e2e", bounded_plan_id="plan-e2e", program_id=PROGRAM_A,
        decision=DecisionType.APPROVED, reviewer="operator",
        decision_rationale="ok", authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="ok", title="e2e", description="read only",
        category="security_test_execution", priority="low", rationale="fixture",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={"test_case_id": "tc-e2e"},
        evidence_references=[
            EvidenceReference(EvidenceType.SOURCE_FACT, "url", SOURCE_URL, PROGRAM_A)],
        authorized_scope_summary=f"https://{HOST_A}",
        applicable_restrictions=["read only"],
        provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "e2e"))


def _real_chain(tmp_path, validator):
    """Run the genuine pipeline with ONLY requests.get mocked."""
    inside = f'<a href="https://{HOST_A}/apps/INSIDE">i</a>'.encode()
    downgrade = f'<a href="http://{HOST_A}/apps/DOWNGRADE">d</a>'.encode()
    # The carrier window now equals the transport accept window, so any body
    # the transport accepts is carried whole: there is no "acquired but
    # truncated" regime left to exercise.  Keep the body comfortably inside
    # the accept window and past the legacy 2 KiB preview -- the boundary the
    # consumer tests actually care about.
    body = (b"<html><body><!--" + b"P" * 3000 + b"-->" + inside + downgrade
            + b"z" * 4096)

    # Assert the offsets rather than assuming them.
    assert body.index(b"/apps/INSIDE") > 2048          # past the legacy 2 KiB preview
    assert len(body) < HttpGetEvidenceAdapter.MAX_RESPONSE_SIZE

    executor = ControlledEvidenceExecutor(
        [HttpGetEvidenceAdapter(scope_validator=validator)])
    auth, request = _live_authorization(), _controlled_request()
    with mock.patch("agent.http_get_evidence_adapter.requests.get",
                    return_value=_Response(body)) as get:
        status, _evidence, _audit = LiveValidationRunner(auth).run(
            SOURCE_URL, mission_state=_mission_state(auth),
            controlled_request=request, evidence_executor=executor)
    assert status == LiveValidationStatus.VERIFIED_LIVE.value
    assert get.call_count == 1

    result = executor.last_evidence_result
    mission = _mission_state(auth)
    structured = executor.retain_bounded_input(
        result, request, mission_id=mission.plan.mission_id,
        authorization_id=auth.auth_id)
    source_result_digest = hashlib.sha256(
        result.result_id.encode("utf-8")).hexdigest()
    store = ObservedLinkStore(str(tmp_path / "observed_links"))
    link_set = persist_observed_links(
        structured, source_result_digest=source_result_digest,
        source_url=SOURCE_URL, program_id=PROGRAM_A, scope_validator=validator,
        store=store)
    return executor, structured, store, link_set, source_result_digest, body


def test_32_real_path_persists_links_and_destroys_the_carrier(tmp_path):
    validator = make_validator(PROGRAM_A, [HOST_A])
    executor, structured, _store, link_set, _digest, body = _real_chain(
        tmp_path, validator)
    assert isinstance(structured, StructuredBodyObservations)
    # The carrier is gone once decomposed.
    assert executor.last_evidence_result.discovery_input is None
    assert f"https://{HOST_A}/apps/INSIDE" in link_set.observed_urls
    assert f"http://{HOST_A}/apps/DOWNGRADE" in link_set.observed_urls
    assert len(body) > 2048


def test_33_real_path_binds_the_live_scope_fingerprint(tmp_path):
    validator = make_validator(PROGRAM_A, [HOST_A])
    _executor, _structured, _store, link_set, _digest, _body = _real_chain(
        tmp_path, validator)
    assert link_set.scope_fingerprint == fingerprint_of(validator, PROGRAM_A, HOST_A)
    assert link_set.program_id == PROGRAM_A


def test_34_real_path_reload_then_consume_yields_candidates(tmp_path):
    import gc
    validator = make_validator(PROGRAM_A, [HOST_A])
    executor, structured, store, link_set, digest, _body = _real_chain(
        tmp_path, validator)
    expected = link_set.observed_urls

    # Destroy every in-memory handle: only the durable record remains.
    del executor, structured, link_set
    gc.collect()

    reloaded = store.load(digest)
    assert reloaded is not None
    assert reloaded.observed_urls == expected

    consumption = consume_observed_links(
        reloaded, source_url=SOURCE_URL, program_id=PROGRAM_A,
        scope_validator=validator, session_id=SESSION, principal_id=PRINCIPAL,
        expected_source_result_digest=digest)
    # The durable set carries both links; only the same-origin https one is
    # admitted.  The http:// link is refused, not rewritten.
    assert [o.normalized_url for o in consumption.accepted] == [
        f"https://{HOST_A}/apps/INSIDE"]
    assert consumption.ignored == (
        (f"http://{HOST_A}/apps/DOWNGRADE", "protocol_downgrade"),)

    candidates = separate_candidates(
        consumption.accepted, program_id=PROGRAM_A, normalizer=ParameterNormalizer(),
        deduplicator=DeterministicDeduplicator(), scorer=ConfidenceScorer(),
        prioritizer=CandidatePrioritizer(), session_id=SESSION)
    assert candidates["approval_required"] is True
    assert candidates["test_authorized"] is False


def test_35_real_path_record_contains_no_raw_response_material(tmp_path):
    validator = make_validator(PROGRAM_A, [HOST_A])
    _executor, _structured, store, _link_set, digest, _body = _real_chain(
        tmp_path, validator)
    on_disk = open(store.path_for(digest), encoding="utf-8").read()
    for needle in ("<a href", "<html", "-->", "P" * 64, "z" * 64):
        assert needle not in on_disk, needle


def test_36_real_path_record_cannot_be_replayed_into_another_program(tmp_path):
    validator = make_validator(PROGRAM_A, [HOST_A])
    _executor, _structured, store, _link_set, digest, _body = _real_chain(
        tmp_path, validator)
    reloaded = store.load(digest)

    # An attacker-or-mistake consumer running PROGRAM_B with its own valid scope.
    other = make_validator(PROGRAM_B, [HOST_A])
    with pytest.raises(ObservedLinkConsumerError, match="cross-program replay"):
        consume_observed_links(
            reloaded, source_url=SOURCE_URL, program_id=PROGRAM_B,
            scope_validator=other, session_id=SESSION, principal_id=PRINCIPAL)


def test_37_real_path_record_cannot_be_replayed_into_another_scope(tmp_path):
    validator = make_validator(PROGRAM_A, [HOST_A])
    _executor, _structured, store, _link_set, digest, _body = _real_chain(
        tmp_path, validator)
    reloaded = store.load(digest)

    changed = make_validator(PROGRAM_A, [HOST_A, "newly-added.test"])
    with pytest.raises(ObservedLinkConsumerError, match="cross-scope replay"):
        consume_observed_links(
            reloaded, source_url=SOURCE_URL, program_id=PROGRAM_A,
            scope_validator=changed, session_id=SESSION, principal_id=PRINCIPAL)


def test_38_real_path_reloaded_link_is_still_refused_by_phase31(tmp_path):
    validator = make_validator(PROGRAM_A, [HOST_A])
    _executor, _structured, store, _link_set, digest, _body = _real_chain(
        tmp_path, validator)
    consumption = consume_observed_links(
        store.load(digest), source_url=SOURCE_URL, program_id=PROGRAM_A,
        scope_validator=validator, session_id=SESSION, principal_id=PRINCIPAL)
    auth = _live_authorization()
    for observation in consumption.accepted:
        decision = validate_live_request(auth, observation.normalized_url, "GET")
        assert decision.authorized is False
    assert validate_live_request(auth, SOURCE_URL, "GET").authorized is True


# ========================================================================== #
# STAGE 8 -- write-side (persistence) enforcement
# ========================================================================== #

class _Structured:
    source_result_id = "res-phase82b"
    controlled_request_id = "req-phase82b"
    bounded_plan_id = "plan-phase82b"
    program_id = PROGRAM_A
    mission_id = "msn-phase82b"
    authorization_id = "auth-phase82b"
    source_url_digest = SRC_URL_DIGEST
    links = ()
    xhr_references = ()


def test_39_persist_refuses_a_decomposition_from_another_program(tmp_path):
    with pytest.raises(ObservedLinkConsumerError, match="cross-program persistence"):
        persist_observed_links(
            _Structured(), source_result_digest=SRC_DIGEST, source_url=SOURCE_URL,
            program_id=PROGRAM_B, scope_validator=make_validator(PROGRAM_B, [HOST_A]),
            store=ObservedLinkStore(str(tmp_path)))


def test_40_persist_refuses_a_legacy_v1_scope(tmp_path):
    with pytest.raises(ObservedLinkConsumerError, match="legacy scope semantics"):
        persist_observed_links(
            _Structured(), source_result_digest=SRC_DIGEST, source_url=SOURCE_URL,
            program_id=PROGRAM_A,
            scope_validator=make_validator(PROGRAM_A, [HOST_A], semantics=1),
            store=ObservedLinkStore(str(tmp_path)))


def test_41_persist_refuses_a_source_url_provenance_mismatch(tmp_path):
    with pytest.raises(ObservedLinkConsumerError, match="source URL provenance mismatch"):
        persist_observed_links(
            _Structured(), source_result_digest=SRC_DIGEST,
            source_url=f"https://{HOST_A}/different", program_id=PROGRAM_A,
            scope_validator=make_validator(PROGRAM_A, [HOST_A]),
            store=ObservedLinkStore(str(tmp_path)))


def test_42_persist_refuses_a_source_outside_the_active_scope(tmp_path):
    with pytest.raises(ObservedLinkConsumerError, match="outside the currently active scope"):
        persist_observed_links(
            _Structured(), source_result_digest=SRC_DIGEST, source_url=SOURCE_URL,
            program_id=PROGRAM_A, scope_validator=make_validator(PROGRAM_A, [HOST_B]),
            store=ObservedLinkStore(str(tmp_path)))


def test_43_persist_records_an_empty_set_truthfully(tmp_path):
    store = ObservedLinkStore(str(tmp_path))
    link_set = persist_observed_links(
        _Structured(), source_result_digest=SRC_DIGEST, source_url=SOURCE_URL,
        program_id=PROGRAM_A, scope_validator=make_validator(PROGRAM_A, [HOST_A]),
        store=store)
    assert link_set.observations == ()
    assert store.load(SRC_DIGEST).observations == ()


def test_44_persist_binds_the_live_fingerprint_not_a_caller_supplied_one(tmp_path):
    validator = make_validator(PROGRAM_A, [HOST_A])
    link_set = persist_observed_links(
        _Structured(), source_result_digest=SRC_DIGEST, source_url=SOURCE_URL,
        program_id=PROGRAM_A, scope_validator=validator,
        store=ObservedLinkStore(str(tmp_path)))
    assert link_set.scope_fingerprint == fingerprint_of(validator, PROGRAM_A, HOST_A)
    import inspect
    assert "scope_fingerprint" not in inspect.signature(persist_observed_links).parameters


# ========================================================================== #
# STAGE 9 -- HTTP safety through the REAL path (Phase 80 case)
# ========================================================================== #

def test_45_real_path_preserves_observed_http_verbatim_on_disk(tmp_path):
    validator = make_validator(PROGRAM_A, [HOST_A])
    _executor, _structured, store, link_set, digest, _body = _real_chain(
        tmp_path, validator)
    downgrade = f"http://{HOST_A}/apps/DOWNGRADE"
    assert downgrade in link_set.observed_urls, link_set.observed_urls
    on_disk = open(store.path_for(digest), encoding="utf-8").read()
    assert downgrade in on_disk
    # No https form of that path was ever manufactured.
    assert f"https://{HOST_A}/apps/DOWNGRADE" not in on_disk


def test_46_real_path_consumer_refuses_the_downgrade_without_rewriting_it(tmp_path):
    validator = make_validator(PROGRAM_A, [HOST_A])
    _executor, _structured, store, _link_set, digest, _body = _real_chain(
        tmp_path, validator)
    consumption = consume_observed_links(
        store.load(digest), source_url=SOURCE_URL, program_id=PROGRAM_A,
        scope_validator=validator, session_id=SESSION, principal_id=PRINCIPAL)

    accepted = [o.normalized_url for o in consumption.accepted]
    assert f"https://{HOST_A}/apps/INSIDE" in accepted
    assert (f"http://{HOST_A}/apps/DOWNGRADE", "protocol_downgrade") in consumption.ignored
    # The downgrade was refused, never upgraded into an admitted candidate.
    assert f"https://{HOST_A}/apps/DOWNGRADE" not in accepted


def test_47_real_path_downgrade_is_also_refused_by_the_frozen_phase31_gate(tmp_path):
    validator = make_validator(PROGRAM_A, [HOST_A])
    _executor, _structured, _store, link_set, _digest, _body = _real_chain(
        tmp_path, validator)
    auth = validate_live_authorization(
        program_id=PROGRAM_A, test_case_id="tc-dg",
        capability="http_get_evidence_check", hostname=HOST_A,
        authorization_reference="approval-dg", allowed_paths=("/apps",),
        human_approval_recorded=True, max_requests=1,
        expiration_epoch=int(time.time()) + 300)
    decision = validate_live_request(auth, f"http://{HOST_A}/apps/DOWNGRADE", "GET")
    assert decision.authorized is False
    assert "scheme" in decision.reason
    # POSITIVE CONTROL: the same gate admits the https form under this auth.
    assert validate_live_request(
        auth, f"https://{HOST_A}/apps/INSIDE", "GET").authorized is True


# --------------------------------------------------------------------------- #
# Stage 10: PRODUCTION WIRING -- agent/live_dynamic_discovery.py
#
# LiveDynamicDiscoveryRunner is the real production runner that drives bounded,
# pre-approved discovery through the frozen Phase 31 path.  Before Phase 82B it
# returned links it observed but could not fetch as BARE, TRANSIENT STRINGS
# (``skipped_unapproved_urls``); they were lost when the run object was
# discarded.  That is the Phase 79B persistence gap inside the live runner.
#
# These tests prove the sink is genuinely wired, is opt-in, is fail-closed, and
# grants no authorization whatsoever.
# --------------------------------------------------------------------------- #

UNAPPROVED = f"https://{HOST_A}/apps/UNAPPROVED"


def _wired_body():
    """A response whose body exposes a link with NO pre-approved request."""
    anchor = '<a href="' + UNAPPROVED + '">u</a>'
    return (b"<html><body><!--" + b"P" * 3000 + b"-->" + anchor.encode()
            + b"z" * 1024 + b"</body></html>")


def _runner(tmp_path, validator, *, store=None, scope_validator=None):
    auth, request = _live_authorization(), _controlled_request()
    executor = ControlledEvidenceExecutor(
        [HttpGetEvidenceAdapter(scope_validator=validator)])
    engine = DynamicDiscoveryEngine(
        program_id=PROGRAM_A, scope_validator=validator,
        navigation_policy=NavigationPolicy(frozenset({HOST_A})),
        lifecycle_policy=SessionLifecyclePolicy(1, 1, 1, 3, 3, 3, 10),
        session_guard=SingleActiveSessionGuard())
    runner = LiveDynamicDiscoveryRunner(
        auth, engine, _mission_state(auth), executor, (request,),
        MissionExecutionLedger(tmp_path),
        observed_link_store=store, scope_validator=scope_validator)
    return runner, auth


def _run(runner, body=None):
    with mock.patch("agent.http_get_evidence_adapter.requests.get",
                    return_value=_Response(body or _wired_body())) as get:
        run = runner.run(session_id=SESSION, principal_id=PRINCIPAL,
                         seed_url=SOURCE_URL)
    return run, get


def test_48_sink_is_opt_in_and_default_off_changes_nothing(tmp_path):
    """With no store configured the runner behaves exactly as before."""
    validator = make_validator(PROGRAM_A, [HOST_A])
    runner, _auth = _runner(tmp_path, validator)
    run, get = _run(runner)
    assert get.call_count == 1
    assert runner.persisted_observed_links == ()
    # The unapproved link is still observed-and-skipped, still only a string.
    assert UNAPPROVED in run.skipped_unapproved_urls
    assert all(isinstance(u, str) for u in run.skipped_unapproved_urls)


@pytest.mark.parametrize("with_store,with_validator", [
    (True, False),   # store without the live scope validator
    (False, True),   # validator without a store
])
def test_49_half_configured_sink_is_refused_fail_closed(
        tmp_path, with_store, with_validator):
    """A store without the LIVE validator could only stamp an unprovable scope."""
    validator = make_validator(PROGRAM_A, [HOST_A])
    store = ObservedLinkStore(str(tmp_path / "wired_links"))
    with pytest.raises(LiveDynamicDiscoveryError, match="requires BOTH"):
        _runner(tmp_path, validator,
                store=store if with_store else None,
                scope_validator=validator if with_validator else None)


def test_50_sink_rejects_a_non_store_and_a_non_validator(tmp_path):
    validator = make_validator(PROGRAM_A, [HOST_A])
    with pytest.raises(LiveDynamicDiscoveryError, match="ObservedLinkStore"):
        _runner(tmp_path, validator, store=object(), scope_validator=validator)
    store = ObservedLinkStore(str(tmp_path / "wired_links"))
    with pytest.raises(LiveDynamicDiscoveryError, match="match"):
        _runner(tmp_path, validator, store=store, scope_validator=object())


def test_51_wired_runner_durably_persists_the_observed_link(tmp_path):
    """THE WIRING PROOF: the link the run could NOT fetch survives the run."""
    validator = make_validator(PROGRAM_A, [HOST_A])
    store = ObservedLinkStore(str(tmp_path / "wired_links"))
    runner, _auth = _runner(tmp_path, validator, store=store,
                            scope_validator=validator)
    run, get = _run(runner)
    assert get.call_count == 1

    assert len(runner.persisted_observed_links) == 1
    link_set = runner.persisted_observed_links[0]
    assert UNAPPROVED in link_set.observed_urls
    # It was skipped as unapproved AND durably recorded -- both, not either.
    assert UNAPPROVED in run.skipped_unapproved_urls

    # Reload from disk through a FRESH store: the record is genuinely durable.
    digest = hashlib.sha256(
        link_set.source_result_id.encode("utf-8")).hexdigest()
    reloaded = ObservedLinkStore(str(tmp_path / "wired_links")).load(digest)
    assert reloaded is not None
    assert UNAPPROVED in reloaded.observed_urls


def test_52_wired_record_binds_the_live_program_and_scope(tmp_path):
    validator = make_validator(PROGRAM_A, [HOST_A])
    store = ObservedLinkStore(str(tmp_path / "wired_links"))
    runner, auth = _runner(tmp_path, validator, store=store,
                           scope_validator=validator)
    _run(runner)
    link_set = runner.persisted_observed_links[0]
    # Program comes from the LIVE authorization, scope from the LIVE validator.
    assert link_set.program_id == auth.program_id == PROGRAM_A
    assert link_set.scope_fingerprint == fingerprint_of(
        validator, PROGRAM_A, HOST_A)


def test_53_wired_record_is_consumable_but_not_replayable(tmp_path):
    """The production-written record enforces isolation on the way back in."""
    validator = make_validator(PROGRAM_A, [HOST_A])
    store = ObservedLinkStore(str(tmp_path / "wired_links"))
    runner, _auth = _runner(tmp_path, validator, store=store,
                            scope_validator=validator)
    _run(runner)
    link_set = runner.persisted_observed_links[0]

    # Legitimate consumption under the SAME program and scope succeeds.
    consumption = consume_observed_links(
        link_set, source_url=SOURCE_URL, program_id=PROGRAM_A,
        scope_validator=validator, session_id=SESSION, principal_id=PRINCIPAL)
    assert UNAPPROVED in [o.normalized_url for o in consumption.accepted]

    # Cross-program replay of a production-written record is refused.
    other = make_validator(PROGRAM_B, [HOST_A])
    with pytest.raises(ObservedLinkConsumerError, match="cross-program replay"):
        consume_observed_links(
            link_set, source_url=SOURCE_URL, program_id=PROGRAM_B,
            scope_validator=other, session_id=SESSION, principal_id=PRINCIPAL)

    # Cross-scope replay (same program, different scope snapshot) is refused.
    widened = make_validator(PROGRAM_A, [HOST_A, HOST_B])
    with pytest.raises(ObservedLinkConsumerError, match="cross-scope replay"):
        consume_observed_links(
            link_set, source_url=SOURCE_URL, program_id=PROGRAM_A,
            scope_validator=widened, session_id=SESSION, principal_id=PRINCIPAL)


def test_54_persisting_never_authorizes_or_fetches_the_link(tmp_path):
    """OBSERVED LINK != AUTHORIZATION, through the production runner."""
    validator = make_validator(PROGRAM_A, [HOST_A])
    store = ObservedLinkStore(str(tmp_path / "wired_links"))
    runner, auth = _runner(tmp_path, validator, store=store,
                           scope_validator=validator)
    run, get = _run(runner)

    # Exactly ONE transport call: persisting did not cause a second fetch.
    assert get.call_count == 1
    # The link remains unapproved and unvisited.
    assert UNAPPROVED in run.skipped_unapproved_urls
    assert UNAPPROVED not in [o.normalized_url for o in run.observations]
    # The consumption view states non-authorization structurally.
    payload = consume_observed_links(
        runner.persisted_observed_links[0], source_url=SOURCE_URL,
        program_id=PROGRAM_A, scope_validator=validator,
        session_id=SESSION, principal_id=PRINCIPAL).to_dict()
    assert payload["approval_required"] is True
    assert payload["test_authorized"] is False
    assert payload["authorization_implied"] is False
    # The frozen Phase 31 gate still refuses the persisted URL under the run's
    # own authorization (allowed_paths=("/approved",)).
    assert validate_live_request(auth, UNAPPROVED, "GET").authorized is False
    # POSITIVE CONTROL: the same gate admits the genuinely authorized URL.
    assert validate_live_request(auth, SOURCE_URL, "GET").authorized is True


def test_55_wired_sink_refuses_a_legacy_v1_scope_before_any_request(tmp_path):
    """A scope whose identity cannot be proven must be refused PRE-FLIGHT.

    ``DynamicDiscoveryEngine._fetch`` converts any exception raised by a
    transport into an opaque ``__transport_error__`` code, so a refusal raised
    mid-transport would be invisible to the operator.  The sink therefore
    refuses an unprovable scope at construction, before a request can be made.
    """
    v1 = make_validator(PROGRAM_A, [HOST_A], semantics=1)
    assert fingerprint_of(v1, PROGRAM_A, HOST_A) == ""
    store = ObservedLinkStore(str(tmp_path / "wired_links"))
    with mock.patch("agent.http_get_evidence_adapter.requests.get") as get:
        with pytest.raises(LiveDynamicDiscoveryError,
                           match="legacy scope semantics refused"):
            _runner(tmp_path, v1, store=store, scope_validator=v1)
    # Refused before any transport call whatsoever.
    assert get.call_count == 0
    # POSITIVE CONTROL: the identical construction succeeds under a v2 scope.
    v2 = make_validator(PROGRAM_A, [HOST_A])
    runner, _auth = _runner(tmp_path, v2, store=store, scope_validator=v2)
    assert runner.persisted_observed_links == ()


def test_55b_wired_sink_refuses_a_scope_missing_the_authorized_host(tmp_path):
    """Pre-flight also refuses when the authorized host is not in scope."""
    other = make_validator(PROGRAM_A, [HOST_B])
    store = ObservedLinkStore(str(tmp_path / "wired_links"))
    with pytest.raises(LiveDynamicDiscoveryError, match="outside the live scope"):
        _runner(tmp_path, other, store=store, scope_validator=other)


def test_55c_persistence_failure_cannot_be_hidden_as_a_transport_error(tmp_path):
    """Enforcement runs OUTSIDE the engine's exception-swallowing boundary.

    Positive control for the placement decision: if the persistence call were
    made inside ``_canonical_transport``, ``_fetch`` would swallow this refusal
    and ``run`` would return normally with nothing written.  It must raise.
    """
    validator = make_validator(PROGRAM_A, [HOST_A])
    store = ObservedLinkStore(str(tmp_path / "wired_links"))
    runner, _auth = _runner(tmp_path, validator, store=store,
                            scope_validator=validator)
    boom = ObservedLinkConsumerError("synthetic persistence refusal")
    with mock.patch("agent.live_dynamic_discovery.persist_observed_links",
                    side_effect=boom):
        with pytest.raises(ObservedLinkConsumerError,
                           match="synthetic persistence refusal"):
            _run(runner)
    assert runner.persisted_observed_links == ()


def test_56_wired_sink_carries_no_raw_body_and_no_second_fetch(tmp_path):
    validator = make_validator(PROGRAM_A, [HOST_A])
    store = ObservedLinkStore(str(tmp_path / "wired_links"))
    runner, _auth = _runner(tmp_path, validator, store=store,
                            scope_validator=validator)
    _run(runner)
    digest = hashlib.sha256(
        runner.persisted_observed_links[0].source_result_id.encode(
            "utf-8")).hexdigest()
    raw = (tmp_path / "wired_links" / f"{digest}.json").read_text(
        encoding="utf-8")
    for forbidden in ("<a href", "<html", "PPPP", "zzzz", "-->"):
        assert forbidden not in raw
    # The carrier is destroyed after the run; only the durable record remains.
    assert runner.executor.last_evidence_result.discovery_input is None


def _staged(program_id):
    return StructuredBodyObservations(
        source_result_id="res-foreign", controlled_request_id="req-foreign",
        bounded_plan_id="plan-foreign", program_id=program_id,
        mission_id="msn-foreign", authorization_id="auth-foreign",
        source_url_digest=hashlib.sha256(
            SOURCE_URL.encode("utf-8")).hexdigest(),
        links=(), xhr_references=())


def test_57_drain_refuses_a_foreign_program_decomposition(tmp_path):
    """The active program comes from the LIVE authorization, not the record.

    This control is unreachable through the production path -- the carrier's
    program is already pinned to the approved request's -- so it is exercised
    directly rather than counted as reachable defense.  Were the program read
    from the record instead of from ``self.auth``, the comparison would be
    self-referential and this foreign decomposition would be written.
    """
    validator = make_validator(PROGRAM_A, [HOST_A])
    store = ObservedLinkStore(str(tmp_path / "wired_links"))
    runner, auth = _runner(tmp_path, validator, store=store,
                           scope_validator=validator)

    runner._pending_observations.append((SOURCE_URL, _staged(PROGRAM_B)))
    with pytest.raises(ObservedLinkConsumerError,
                       match="cross-program persistence"):
        runner._drain_observed_links()
    assert runner.persisted_observed_links == ()

    # POSITIVE CONTROL: identical staging under the ACTIVE program is written,
    # so the refusal above is about the program and not about the fixture.
    runner._pending_observations.append(
        (SOURCE_URL, _staged(auth.program_id)))
    runner._drain_observed_links()
    assert len(runner.persisted_observed_links) == 1
    assert runner.persisted_observed_links[0].program_id == PROGRAM_A
